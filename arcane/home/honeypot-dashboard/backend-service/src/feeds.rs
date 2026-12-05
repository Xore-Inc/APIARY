//! Upstream feed freshness (#4339): one row per source the scheduled sync
//! touches (CVE/ATT&CK/KEV/NVD/EPSS knowledge, abuse.ch IOC exports, the
//! reputation feeds and lookup services of feeds-2 with their quota, the
//! YARA and Sigma sources, the active YARA/Sigma sets, the Sigma run, the VPS
//! Suricata rules), read from `apiary-knowledge-meta-v1`, where
//! `scripts/upstream-knowledge-sync.py load` writes each source's manifest
//! and status file.
//!
//! A source is `stale` when its last successful sync (`synced_at`; an
//! unchanged upstream counts as a sync) is older than its own
//! `stale_after_hours`, `failed` when the last attempt failed but it is still
//! inside its window, `disabled` when it cannot run by design (abuse.ch
//! without an Auth-Key), else `fresh`. The same rule drives the hourly
//! `feed-stale-alarm` issue (`scripts/feed-freshness-watch.py`).

use axum::{extract::State, http::StatusCode, Json};
use serde::Serialize;
use serde_json::{json, Value};

use crate::AppState;

pub const META_INDEX: &str = "apiary-knowledge-meta-v1";

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct FeedRow {
    pub source: String,
    /// knowledge, yara-source, yara-active, sigma-source, sigma-active,
    /// sigma-run, ids-rules, ioc (indicator feeds) or lookup (reputation
    /// services, with a quota).
    pub kind: String,
    pub upstream: String,
    pub version: String,
    pub upstream_release: String,
    pub upstream_published_at: String,
    /// Last successful sync.
    pub synced_at: String,
    pub last_attempt_at: String,
    /// What the last attempt reported: ok, unchanged, failed, disabled.
    pub status: String,
    pub last_error: String,
    pub schedule: String,
    pub stale_after_hours: f64,
    /// Hours since `synced_at`; None when it never synced.
    pub age_hours: Option<f64>,
    /// fresh, failed, stale or disabled (see the module doc).
    pub state: String,
    pub licence: String,
    pub licence_url: String,
    pub rows: Option<u64>,
    pub counts: Value,
    /// Lookup services: the budget we allow ourselves and what is used of it
    /// (window, limit, used, remaining, backoff_until, provider_limit).
    /// Empty for feeds that are downloads.
    pub quota: Value,
}

#[derive(Serialize, Debug, Default)]
pub struct Feeds {
    pub checked_at: String,
    pub sources: Vec<FeedRow>,
    /// Sources in state `stale`.
    pub stale: Vec<String>,
    /// false when the meta index could not be read.
    pub available: bool,
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

fn kind_of(source: &str, given: &str) -> String {
    if !given.is_empty() {
        return given.to_string();
    }
    match source {
        "urlhaus" | "threatfox" | "malwarebazaar" | "feodo-tracker" | "sslbl" | "spamhaus-drop" | "firehol-level1" | "et-compromised" | "blocklist-de" | "cins-army"
        | "tor-exit" | "dshield" | "openphish" | "misp-circl" | "misp-botvrij" => "ioc",
        "abuseipdb" | "otx" | "crowdsec" | "greynoise" | "virustotal" | "hybrid-analysis" | "malshare" | "pulsedive" | "urlscan" | "internetdb" => "lookup",
        _ => "knowledge",
    }
    .to_string()
}

/// Default windows for rows written before the status fields existed.
fn default_window(source: &str) -> f64 {
    match source {
        "cisa-kev" | "epss" | "mitre-attack" | "urlhaus" | "threatfox" | "malwarebazaar" | "yara-forge" | "yara-active" | "feodo-tracker" | "sslbl" | "spamhaus-drop"
        | "firehol-level1" | "et-compromised" | "blocklist-de" | "cins-army" | "tor-exit" | "dshield" | "openphish" | "misp-circl" | "misp-botvrij" => 36.0,
        "abuseipdb" | "otx" | "crowdsec" | "greynoise" | "virustotal" | "hybrid-analysis" | "malshare" | "pulsedive" | "urlscan" | "internetdb" => 6.0,
        "sigma-run" => 2.0,
        "suricata-et-open" => 18.0,
        _ => 204.0,
    }
}

/// One source's row and state, pure so the truth table is testable.
pub fn feed_row(src: &Value, now: chrono::DateTime<chrono::Utc>) -> FeedRow {
    let source = text(&src["source"]);
    let synced_at = Some(text(&src["synced_at"])).filter(|s| !s.is_empty()).unwrap_or_else(|| text(&src["retrieved_at"]));
    let window = src["stale_after_hours"].as_f64().unwrap_or_else(|| default_window(&source));
    let status = Some(text(&src["status"])).filter(|s| !s.is_empty()).unwrap_or_else(|| "ok".into());
    let age_hours = chrono::DateTime::parse_from_rfc3339(&synced_at)
        .ok()
        .map(|t| ((now - t.with_timezone(&chrono::Utc)).num_seconds().max(0) as f64 / 3600.0 * 10.0).round() / 10.0);
    let state = if status == "disabled" {
        "disabled"
    } else {
        match age_hours {
            Some(age) if age > window => "stale",
            None if status == "failed" => "stale",
            _ if status == "failed" => "failed",
            _ => "fresh",
        }
    };
    FeedRow {
        kind: kind_of(&source, src["kind"].as_str().unwrap_or("")),
        upstream: text(&src["upstream"]),
        version: text(&src["version"]),
        upstream_release: text(&src["upstream_release"]),
        upstream_published_at: text(&src["upstream_published_at"]),
        last_attempt_at: text(&src["last_attempt_at"]),
        last_error: text(&src["last_error"]),
        schedule: text(&src["schedule"]),
        licence: text(&src["licence"]["name"]),
        licence_url: text(&src["licence"]["url"]),
        rows: src["loaded_rows"].as_u64(),
        counts: if src["counts"].is_object() { src["counts"].clone() } else { json!({}) },
        quota: if src["quota"].is_object() { src["quota"].clone() } else { json!({}) },
        stale_after_hours: window,
        state: state.to_string(),
        status,
        synced_at,
        age_hours,
        source,
    }
}

pub fn feeds_from(result: &Value, now: chrono::DateTime<chrono::Utc>) -> Feeds {
    let mut sources: Vec<FeedRow> = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|h| feed_row(&h["_source"], now))
        .filter(|r| !r.source.is_empty())
        .collect();
    sources.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.source.cmp(&b.source)));
    let stale = sources.iter().filter(|r| r.state == "stale").map(|r| r.source.clone()).collect();
    Feeds { checked_at: now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true), sources, stale, available: true }
}

pub fn meta_body() -> Value {
    json!({"size": 100, "_source": {"excludes": ["files", "urls", "unavailable"]}})
}

/// The freshness rows, or `available: false` when the index cannot be read
/// (never an error: the callers render or report the rest).
pub async fn load(state: &AppState) -> Feeds {
    match state.es.search_index(&[META_INDEX], meta_body()).await {
        Ok(result) => feeds_from(&result, chrono::Utc::now()),
        Err(error) => {
            tracing::debug!(%error, "feed freshness unreadable");
            Feeds { checked_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true), ..Feeds::default() }
        }
    }
}

#[utoipa::path(get, path = "/api/v1/feeds", summary = "Freshness of every upstream rule and knowledge feed (#4339): version, age, last sync, status per source.",
    responses(
        (status = 200, description = "{checked_at, available, stale: [source], sources: [{source, kind, upstream, version, upstream_release, upstream_published_at, synced_at, last_attempt_at, status, last_error, schedule, stale_after_hours, age_hours, state (fresh|failed|stale|disabled), licence, licence_url, rows, counts, quota}]}", body = inline(serde_json::Value), content_type = "application/json"),
    ), security(("serviceToken" = [])))]
pub async fn feeds(State(state): State<AppState>) -> Result<Json<Feeds>, (StatusCode, String)> {
    Ok(Json(load(&state).await))
}

/// The compact per-source line /readyz carries (detail only, never a
/// readiness verdict: a stale feed degrades detection, it does not make the
/// backend unable to serve).
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct FeedReady {
    pub source: String,
    pub version: String,
    pub synced_at: String,
    pub age_hours: Option<f64>,
    pub status: String,
    pub state: String,
}

pub fn ready_rows(feeds: &Feeds) -> Vec<FeedReady> {
    feeds
        .sources
        .iter()
        .map(|r| FeedReady { source: r.source.clone(), version: r.version.clone(), synced_at: r.synced_at.clone(), age_hours: r.age_hours, status: r.status.clone(), state: r.state.clone() })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&chrono::Utc)
    }

    #[test]
    fn state_follows_the_window_status_and_disabled_sources() {
        let now = at("2026-12-05T12:00:00Z");
        let row = |v: Value| feed_row(&v, now);
        assert_eq!(row(json!({"source": "cisa-kev", "synced_at": "2026-12-05T05:30:00Z", "stale_after_hours": 36, "status": "ok"})).state, "fresh");
        let stale = row(json!({"source": "cisa-kev", "synced_at": "2026-12-03T05:30:00Z", "stale_after_hours": 36, "status": "ok"}));
        assert_eq!((stale.state.as_str(), stale.age_hours), ("stale", Some(54.5)));
        assert_eq!(row(json!({"source": "epss", "synced_at": "2026-12-05T05:30:00Z", "status": "failed", "last_error": "HTTP 503"})).state, "failed");
        assert_eq!(row(json!({"source": "sigmahq", "status": "failed"})).state, "stale", "never synced and failing");
        assert_eq!(row(json!({"source": "urlhaus", "status": "disabled"})).state, "disabled");
        let legacy = row(json!({"source": "nvd", "retrieved_at": "2026-12-04T13:06:48Z", "version": "2026-12-04", "licence": {"name": "NVD terms of use"}}));
        assert_eq!((legacy.state.as_str(), legacy.stale_after_hours, legacy.kind.as_str(), legacy.licence.as_str()), ("fresh", 204.0, "knowledge", "NVD terms of use"));
    }

    #[test]
    fn lookup_services_carry_their_quota_and_their_own_window() {
        let now = at("2026-12-05T12:00:00Z");
        let row = feed_row(
            &json!({"source": "virustotal", "synced_at": "2026-12-05T11:50:00Z", "status": "ok", "version": "v3",
                    "quota": {"window": "day", "limit": 480, "used": 12, "remaining": 468}}),
            now,
        );
        assert_eq!((row.kind.as_str(), row.state.as_str(), row.stale_after_hours, row.quota["used"].as_u64()), ("lookup", "fresh", 6.0, Some(12)));
        let stale = feed_row(&json!({"source": "abuseipdb", "synced_at": "2026-12-05T04:00:00Z", "status": "ok"}), now);
        assert_eq!((stale.state.as_str(), stale.quota.is_object()), ("stale", true), "no pass for 8 h: the stale alarm covers lookup services");
        assert_eq!(feed_row(&json!({"source": "malshare", "status": "failed", "synced_at": "2026-12-05T11:00:00Z", "last_error": "key rejected"}), now).state, "failed");
        assert_eq!(feed_row(&json!({"source": "feodo-tracker", "synced_at": "2026-12-05T05:30:00Z"}), now).kind, "ioc");
    }

    #[test]
    fn the_answer_lists_stale_sources_and_sorts_by_kind() {
        let now = at("2026-12-05T12:00:00Z");
        let result = json!({"hits": {"hits": [
            {"_source": {"source": "yara-active", "kind": "yara-active", "synced_at": "2026-12-01T00:00:00Z", "stale_after_hours": 36}},
            {"_source": {"source": "cisa-kev", "synced_at": "2026-12-05T05:30:00Z", "stale_after_hours": 36}},
        ]}});
        let feeds = feeds_from(&result, now);
        assert_eq!(feeds.stale, vec!["yara-active".to_string()]);
        assert_eq!(feeds.sources[0].source, "cisa-kev");
        assert_eq!(ready_rows(&feeds)[1].state, "stale");
    }
}
