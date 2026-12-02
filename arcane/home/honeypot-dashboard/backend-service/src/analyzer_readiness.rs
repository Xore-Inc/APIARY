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
pub const PROBED_ROUTES: &[&str] = &["linux-sandbox", "windows-sandbox", "windows-ghosts", "revdeck", "cape", "statictools"];

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct RouteProbe {
    pub ready: bool,
    #[serde(default)]
    pub reason: String,
}

/// Packets a detonation bridge's host table dropped since it was loaded
/// (#4047, #4048), by chain. `arp` is the ARP input drop count.
#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
pub struct BridgeDrops {
    #[serde(default)]
    pub input: u64,
    #[serde(default)]
    pub forward: u64,
    #[serde(default)]
    pub output: u64,
    #[serde(default)]
    pub arp: u64,
}

/// One detonation bridge as the host probe saw it: whether its isolation
/// gate passed, and whether a drop counter that should stay at zero did not
/// (the probe decides which chains alert; see analyzer-readiness-probe.py).
#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
pub struct BridgeIsolation {
    #[serde(default)]
    pub route: String,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub failures: Vec<String>,
    #[serde(default)]
    pub drops: BridgeDrops,
    #[serde(default)]
    pub alert: bool,
    #[serde(default)]
    pub reason: String,
}

#[derive(Deserialize, Clone, Debug)]
pub struct ReadinessReport {
    pub probed_at: String,
    #[serde(default)]
    pub routes: HashMap<String, RouteProbe>,
    /// Keyed by bridge name. Absent from a probe older than #4047.
    #[serde(default)]
    pub isolation: HashMap<String, BridgeIsolation>,
    /// Per route, per network mode (#4102 phase 3): whether the host's gate and
    /// first-use probe have passed. Absent from a probe older than phase 3.
    #[serde(default)]
    pub network_modes: HashMap<String, HashMap<String, RouteProbe>>,
    /// Per route, per guest image (#4227): whether the host has a verified
    /// golden image for it. Absent from a probe older than #4227, and only
    /// routes with more than one image (the Windows sandbox) are listed.
    #[serde(default)]
    pub guest_images: HashMap<String, HashMap<String, RouteProbe>>,
    /// Per route, per guest image (#4224): what the golden image really
    /// contains, as the inventory written at image build time says
    /// (sandbox/image-inventory.py). Absent from a probe older than #4224 and
    /// for an image whose build wrote no inventory.
    #[serde(default)]
    pub image_inventory: HashMap<String, HashMap<String, ImageInventory>>,
}

/// One application installed in a golden image.
#[derive(Deserialize, serde::Serialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct InventoryApp {
    pub name: String,
    pub version: String,
    pub publisher: String,
}

/// One update (hot fix) installed in a golden image.
#[derive(Deserialize, serde::Serialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct InventoryHotfix {
    pub id: String,
    pub description: String,
}

/// A browser the image has, with the id run options use (edge, chrome,
/// firefox, ie).
#[derive(Deserialize, serde::Serialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct InventoryBrowser {
    pub id: String,
    pub label: String,
    pub version: String,
}

/// A golden image's inventory (#4224), generated when the image is built.
#[derive(Deserialize, serde::Serialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct ImageInventory {
    pub image: String,
    pub generated_at: String,
    /// SHA-256 of the golden image file the inventory was read from; the
    /// probe lists an inventory only while it matches the image on disk.
    pub image_sha256: String,
    pub os: String,
    pub os_version: String,
    pub arch: String,
    /// Installed display languages (e.g. en-US).
    pub locales: Vec<String>,
    /// Named software sets the image offers (one per image today).
    pub software_sets: Vec<String>,
    pub browsers: Vec<InventoryBrowser>,
    pub applications: Vec<InventoryApp>,
    pub hotfixes: Vec<InventoryHotfix>,
}

/// The inventory of one route's image, while the report is fresh.
pub fn inventory_for<'a>(
    report: Option<&'a ReadinessReport>,
    route: &str,
    image: &str,
    now: DateTime<Utc>,
) -> Option<&'a ImageInventory> {
    let report = report.filter(|r| is_fresh(r, now))?;
    report.image_inventory.get(route)?.get(image)
}

/// True when the report is younger than `MAX_PROBE_AGE` and not from the
/// future. The same freshness rule `probe_for` applies to a route.
pub fn is_fresh(report: &ReadinessReport, now: DateTime<Utc>) -> bool {
    let Ok(probed_at) = DateTime::parse_from_rfc3339(&report.probed_at) else {
        return false;
    };
    let age = now.signed_duration_since(probed_at.with_timezone(&Utc));
    age >= chrono::Duration::zero() && age <= chrono::Duration::from_std(MAX_PROBE_AGE).unwrap_or_default()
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
            isolation: HashMap::new(),
            network_modes: HashMap::new(),
            guest_images: HashMap::new(),
            image_inventory: HashMap::new(),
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
        assert!(report.guest_images.is_empty(), "a probe older than #4227 has no guest images");
    }

    #[test]
    fn guest_images_and_windows_network_modes_parse_from_the_probe_shape() {
        let body = br#"{"probed_at":"2026-11-29T06:59:00Z","routes":{"windows-sandbox":{"ready":true}},
            "network_modes":{"windows-sandbox":{"fakenet":{"ready":true,"reason":""}}},
            "guest_images":{"windows-sandbox":{"win11":{"ready":true,"reason":""},
                "win10":{"ready":false,"reason":"golden image win10-sandbox.qcow2 is not built"}}}}"#;
        let report: ReadinessReport = serde_json::from_slice(body).expect("probe shape parses");
        let images = &report.guest_images["windows-sandbox"];
        assert!(images["win11"].ready);
        assert_eq!(images["win10"].reason, "golden image win10-sandbox.qcow2 is not built");
        assert!(report.network_modes["windows-sandbox"]["fakenet"].ready);
    }
}
