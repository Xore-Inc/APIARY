//! Analyzer readiness from the host probe (#4031).
//!
//! The analyzer catalog used to call a route "ready" as soon as its request
//! spool existed and was writable. That says nothing about whether anything
//! consumes the spool, whether the guest VM is up, or whether the Rev·Deck API
//! base is set, so a request could be queued and never answered.
//!
//! The backend container cannot see systemd or libvirt, so the host runs
//! `scripts/analyzer-readiness-probe.py` on a timer. It writes one JSON
//! report to the dashboard state volume, and this module reads it. A route is
//! ready only when its spool check passes AND the fresh probe says it is
//! ready. A missing or stale report is "not ready", never "ready".

use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::collections::HashMap;
use std::time::Duration;

pub const READINESS_FILE_ENV: &str = "ANALYZER_READINESS_FILE";
pub const DEFAULT_READINESS_FILE: &str = "/state/analyzer-readiness.json";

/// A report older than this is treated as no report. The probe runs every 60s,
/// so five minutes means several missed cycles.
pub const MAX_PROBE_AGE: Duration = Duration::from_secs(300);

/// Routes the host probe reports on. Ghidra is not probed: its spool worker
/// already publishes a status file that `spool_status_stale` reads.
pub const PROBED_ROUTES: &[&str] = &["linux-sandbox", "windows-sandbox", "windows-ghosts", "revdeck", "cape"];

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct RouteProbe {
    pub ready: bool,
    #[serde(default)]
    pub reason: String,
}

#[derive(Deserialize, Clone, Debug)]
pub struct ReadinessReport {
    pub probed_at: String,
    #[serde(default)]
    pub routes: HashMap<String, RouteProbe>,
}

/// Reads the report from `ANALYZER_READINESS_FILE` (or the default path).
/// Absent, unreadable, or malformed all come back as `None`, and the caller
/// reports "no probe report" for every probed route.
pub fn load() -> Option<ReadinessReport> {
    let path = std::env::var(READINESS_FILE_ENV)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_READINESS_FILE.to_string());
    let body = std::fs::read(path).ok()?;
    serde_json::from_slice(&body).ok()
}

/// What one route's probe says, or why there is no usable answer.
pub fn probe_for(
    route: &str,
    report: Option<&ReadinessReport>,
    now: DateTime<Utc>,
) -> Result<RouteProbe, String> {
    let Some(report) = report else {
        return Err("readiness probe has not reported on this host".into());
    };
    let probed_at = DateTime::parse_from_rfc3339(&report.probed_at)
        .map(|at| at.with_timezone(&Utc))
        .map_err(|_| "readiness probe report has an unreadable timestamp".to_string())?;
    let age = now.signed_duration_since(probed_at);
    if age > chrono::Duration::from_std(MAX_PROBE_AGE).unwrap_or_default() || age < chrono::Duration::zero() {
        return Err(format!(
            "readiness probe is stale (last report {} min ago)",
            age.num_minutes().max(0)
        ));
    }
    report
        .routes
        .get(route)
        .cloned()
        .ok_or_else(|| "readiness probe has no entry for this route".to_string())
}

/// Combines a route's spool check with its probe into (available, reason).
/// `spool_reason` is what to say when the spool is not configured or not
/// writable. `probe` is the result of `probe_for`.
pub fn verdict(spool_usable: bool, spool_reason: &str, probe: Result<RouteProbe, String>) -> (bool, String) {
    if !spool_usable {
        return (false, spool_reason.to_string());
    }
    match probe {
        Err(reason) => (false, reason),
        Ok(probe) if probe.ready => (true, "ready".to_string()),
        Ok(probe) if probe.reason.trim().is_empty() => (false, "not ready".to_string()),
        Ok(probe) => (false, probe.reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 29, 7, 0, 0).unwrap()
    }

    fn report_at(probed_at: &str, routes: &[(&str, bool, &str)]) -> ReadinessReport {
        ReadinessReport {
            probed_at: probed_at.into(),
            routes: routes
                .iter()
                .map(|(name, ready, reason)| {
                    ((*name).to_string(), RouteProbe { ready: *ready, reason: (*reason).to_string() })
                })
                .collect(),
        }
    }

    #[test]
    fn spool_not_usable_is_unavailable_whatever_the_probe_says() {
        let probe = Ok(RouteProbe { ready: true, reason: String::new() });
        assert_eq!(
            verdict(false, "CAPE spool is not configured", probe),
            (false, "CAPE spool is not configured".to_string())
        );
    }

    #[test]
    fn no_report_is_unavailable() {
        let result = probe_for("linux-sandbox", None, now());
        assert_eq!(
            verdict(true, "spool missing", result),
            (false, "readiness probe has not reported on this host".to_string())
        );
    }

    #[test]
    fn stale_report_is_unavailable() {
        let report = report_at("2026-11-29T06:40:00Z", &[("linux-sandbox", true, "")]);
        let result = probe_for("linux-sandbox", Some(&report), now());
        let (available, reason) = verdict(true, "spool missing", result);
        assert!(!available);
        assert!(reason.starts_with("readiness probe is stale"), "{reason}");
    }

    #[test]
    fn report_from_the_future_is_not_trusted() {
        let report = report_at("2026-11-29T08:00:00Z", &[("linux-sandbox", true, "")]);
        let result = probe_for("linux-sandbox", Some(&report), now());
        assert!(result.is_err());
    }

    #[test]
    fn unreadable_timestamp_is_unavailable() {
        let report = report_at("not-a-time", &[("linux-sandbox", true, "")]);
        let result = probe_for("linux-sandbox", Some(&report), now());
        assert_eq!(result, Err("readiness probe report has an unreadable timestamp".to_string()));
    }

    #[test]
    fn route_missing_from_fresh_report_is_unavailable() {
        let report = report_at("2026-11-29T06:59:00Z", &[("cape", true, "")]);
        let result = probe_for("linux-sandbox", Some(&report), now());
        assert_eq!(verdict(true, "spool missing", result), (false, "readiness probe has no entry for this route".to_string()));
    }

    #[test]
    fn probe_not_ready_carries_its_reason() {
        let report = report_at(
            "2026-11-29T06:59:00Z",
            &[("windows-ghosts", false, "VM win11-ghosts is shut off")],
        );
        let result = probe_for("windows-ghosts", Some(&report), now());
        assert_eq!(verdict(true, "spool missing", result), (false, "VM win11-ghosts is shut off".to_string()));
    }

    #[test]
    fn probe_not_ready_without_reason_still_says_so() {
        let report = report_at("2026-11-29T06:59:00Z", &[("revdeck", false, "")]);
        let result = probe_for("revdeck", Some(&report), now());
        assert_eq!(verdict(true, "spool missing", result), (false, "not ready".to_string()));
    }

    #[test]
    fn fresh_ready_probe_with_usable_spool_is_available() {
        let report = report_at("2026-11-29T06:59:30Z", &[("revdeck", true, "")]);
        let result = probe_for("revdeck", Some(&report), now());
        assert_eq!(verdict(true, "spool missing", result), (true, "ready".to_string()));
    }

    #[test]
    fn report_file_round_trips_from_the_probe_shape() {
        let body = br#"{"probed_at":"2026-11-29T06:59:00Z","routes":{"linux-sandbox":{"ready":false,"reason":"Linux runner is not installed"}}}"#;
        let report: ReadinessReport = serde_json::from_slice(body).expect("probe shape parses");
        let result = probe_for("linux-sandbox", Some(&report), now());
        assert_eq!(
            verdict(true, "spool missing", result),
            (false, "Linux runner is not installed".to_string())
        );
    }
}
