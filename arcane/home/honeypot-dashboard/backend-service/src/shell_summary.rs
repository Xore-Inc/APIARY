//! GET /api/v1/shell/summary (apiary-dashboard#578): what the dashboard's
//! shell shows on every page, in one answer.
//!
//! The shell used to ask for the whole settings aggregate (nine reads) to
//! learn two toast preferences, for the first hundred alert rows to count
//! the open ones itself, and for the full source-health reading to work
//! out what is wrong. Under the rule that the backend computes and the
//! dashboard displays, the shell now reads this: the open-alert count with
//! the bell's words, the caller's toast preferences, and the health
//! conditions the toasts announce (the shell only compares them with the
//! previous reading to see what changed).
//!
//! Identity: an operator read, like every read the shell makes; the
//! preferences are the verified caller's own.

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde_json::{json, Value};

use crate::display;
use crate::trust::VerifiedActor;
use crate::AppState;

/// The alert-state store (stores.rs `alerts`).
const ALERTS_INDEX: &str = "dashboard-alert-state-v1";

/// Health conditions move on the order of minutes, and every open tab asks
/// for the summary every minute and on navigations: the reading is shared
/// for this long instead of recomputed per call.
const HEALTH_TTL: Duration = Duration::from_secs(30);

/// The shortest toast interval: polling faster only adds requests.
const MIN_TOAST_SECONDS: i64 = 60;

/// One thing wrong right now, as the toast announces it.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Condition {
    pub key: String,
    pub message: String,
    /// `warning` or `danger`.
    pub severity: &'static str,
    /// Where the toast's link goes.
    pub to: &'static str,
}

fn condition(key: String, message: String, severity: &'static str, to: &'static str) -> Condition {
    Condition { key, message, severity, to }
}

/// A Filebeat pipeline verdict that means it is not delivering: disabled,
/// unreachable, or a 5xx status.
fn pipeline_stopped(state: &str) -> bool {
    state == "disabled" || state == "unreachable" || state.parse::<u16>().is_ok_and(|code| code >= 500)
}

/// What is wrong right now, according to a source-health reading (the
/// `/api/v1/source-health` document): silent sensors, stalled or slow
/// ingestion, a red cluster, a stopped pipeline, rejected documents, and
/// sandbox isolation alerts. The same conditions and words the dashboard
/// derived itself before (lib/healthConditions.ts).
pub fn conditions_from(health: &Value) -> Vec<Condition> {
    let text = |value: &Value| value.as_str().unwrap_or("").to_string();
    let mut conditions = Vec::new();
    for sensor in health["sensors"].as_array().into_iter().flatten() {
        // ACTIVE, QUIET and STALE are a sensor still reporting, if slowly.
        if !matches!(sensor["state"].as_str(), Some("ACTIVE" | "QUIET" | "STALE")) {
            let name = text(&sensor["sensor"]);
            conditions.push(condition(format!("sensor:{name}"), format!("{name} stopped reporting"), "warning", "/source-health"));
        }
    }
    match health["ingest"]["state"].as_str() {
        Some("healthy") => {}
        Some("delayed") => conditions.push(condition("ingest".into(), "Ingestion is falling behind".into(), "warning", "/source-health")),
        _ => conditions.push(condition(
            "ingest".into(),
            "Ingestion has stalled: no new events are being indexed".into(),
            "danger",
            "/source-health",
        )),
    }
    if health["cluster_status"].as_str() == Some("red") {
        conditions.push(condition(
            "cluster".into(),
            "Elasticsearch cluster is red: shards are unavailable".into(),
            "danger",
            "/source-health",
        ));
    }
    if pipeline_stopped(health["pipeline"]["state"].as_str().unwrap_or("")) {
        conditions.push(condition("pipeline".into(), "Filebeat is unreachable".into(), "danger", "/source-health"));
    }
    let rejected = health["ingest"]["recent_dead_letters"].as_u64().unwrap_or(0);
    if rejected > 0 {
        conditions.push(condition(
            "dead-letters".into(),
            format!("{} documents rejected by Elasticsearch", display::count(rejected)),
            "warning",
            "/dead-letters",
        ));
    }
    for bridge in health["sandbox_isolation"]["bridges"].as_array().into_iter().flatten() {
        if bridge["alert"].as_bool() == Some(true) {
            let name = text(&bridge["bridge"]);
            conditions.push(condition(
                format!("sandbox-isolation:{name}"),
                format!("Sandbox isolation alert on {name}: the host dropped sandbox packets"),
                "danger",
                "/source-health",
            ));
        }
    }
    conditions
}

/// The bell's words: its accessible name carries the badge's visible text
/// ("99+" past 99, WCAG 2.5.3) and the tooltip the exact count.
pub fn bell(open: u64) -> Value {
    if open == 0 {
        return json!({"label": "Alerts", "badge": "", "tooltip": "Alerts"});
    }
    let badge = if open > 99 { "99+".to_string() } else { open.to_string() };
    json!({
        "label": format!("Alerts, {badge} open"),
        "badge": badge,
        "tooltip": format!("Alerts, {} open", display::count(open)),
    })
}

/// The caller's toast preferences: on by default, every 60 s at the most.
pub fn toasts(preferences: &Value) -> Value {
    let enabled = preferences["live_toasts"].as_bool().unwrap_or(true);
    let seconds = preferences["live_toast_interval_seconds"].as_i64().unwrap_or(MIN_TOAST_SECONDS).max(MIN_TOAST_SECONDS);
    json!({"enabled": enabled, "interval_seconds": seconds})
}

/// Alerts nobody has acknowledged, counted by the store (every one, not a
/// page of them).
async fn open_alerts(state: &AppState) -> anyhow::Result<u64> {
    let body = json!({
        "size": 0,
        "track_total_hits": true,
        "query": {"bool": {"must_not": [{"term": {"Acknowledged": true}}]}},
    });
    let answer = state.es.search_index(&[ALERTS_INDEX], body).await?;
    Ok(answer["hits"]["total"]["value"].as_u64().unwrap_or(0))
}

type HealthCache = Mutex<Option<(Instant, Vec<Condition>)>>;

fn health_cache() -> &'static HealthCache {
    static CACHE: OnceLock<HealthCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// The current conditions: the shared reading while it is fresh, else a new
/// one. `None` when source health cannot be read: the dashboard failing to
/// read its own backend is the page's to show, not a toast.
async fn conditions(state: &AppState) -> Option<Vec<Condition>> {
    if let Ok(cache) = health_cache().lock() {
        if let Some((at, conditions)) = cache.as_ref() {
            if at.elapsed() < HEALTH_TTL {
                return Some(conditions.clone());
            }
        }
    }
    match crate::health::read_source_health(state).await {
        Ok(health) => {
            let conditions = conditions_from(&serde_json::to_value(&health).unwrap_or(Value::Null));
            if let Ok(mut cache) = health_cache().lock() {
                *cache = Some((Instant::now(), conditions.clone()));
            }
            Some(conditions)
        }
        Err((status, error)) => {
            tracing::warn!(%status, %error, "shell summary: source health unreadable");
            None
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/shell/summary",
    summary = "What the dashboard's shell shows on every page: the open-alert count and the bell's words, the caller's toast preferences, and the health conditions the toasts announce (apiary-dashboard#578).",
    responses(
        (status = 200, description = "Success. `open_alerts` and `bell` are null when the alert store did not answer; `conditions` is null when source health could not be read.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No valid service token.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn summary(State(state): State<AppState>, verified: Option<Extension<VerifiedActor>>) -> Result<Json<Value>, (StatusCode, String)> {
    let subject = verified.as_ref().map(|Extension(v)| v.subject.as_str());
    let (open, preferences, conditions) =
        tokio::join!(open_alerts(&state), crate::preferences::caller_preferences(&state, subject), conditions(&state));
    let open = match open {
        Ok(open) => Some(open),
        Err(error) => {
            tracing::warn!(error = %error, "shell summary: alert store unreadable");
            None
        }
    };
    Ok(Json(json!({
        "open_alerts": open,
        "bell": open.map(bell),
        "toasts": toasts(&preferences),
        "conditions": conditions,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_healthy_fleet_has_no_conditions() {
        let h = json!({"ingest": {"state": "healthy"}, "cluster_status": "green", "pipeline": {"state": "healthy"}, "sensors": [{"sensor": "cowrie", "state": "ACTIVE"}, {"sensor": "dionaea", "state": "QUIET"}, {"sensor": "conpot", "state": "STALE"}]});
        assert!(conditions_from(&h).is_empty());
    }

    #[test]
    fn every_condition_reads_as_the_dashboard_said_it() {
        let h = json!({
            "ingest": {"state": "unknown", "recent_dead_letters": 1234},
            "cluster_status": "red",
            "pipeline": {"state": "503"},
            "sensors": [{"sensor": "cowrie", "state": "SILENT"}],
            "sandbox_isolation": {"bridges": [{"bridge": "br-sbx", "alert": true}, {"bridge": "br-ok", "alert": false}]},
        });
        let found = conditions_from(&h);
        let keys: Vec<&str> = found.iter().map(|c| c.key.as_str()).collect();
        assert_eq!(keys, ["sensor:cowrie", "ingest", "cluster", "pipeline", "dead-letters", "sandbox-isolation:br-sbx"]);
        assert_eq!(found[0].message, "cowrie stopped reporting");
        assert_eq!(found[1].severity, "danger");
        assert_eq!(found[4].message, "1,234 documents rejected by Elasticsearch");
        assert_eq!(found[4].to, "/dead-letters");
    }

    #[test]
    fn delayed_ingest_is_a_warning_and_a_4xx_pipeline_is_not_stopped() {
        let h = json!({"ingest": {"state": "delayed"}, "pipeline": {"state": "404"}});
        let found = conditions_from(&h);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].key.as_str(), found[0].severity), ("ingest", "warning"));
        assert!(pipeline_stopped("disabled") && pipeline_stopped("unreachable") && pipeline_stopped("500"));
        assert!(!pipeline_stopped("healthy") && !pipeline_stopped("429"));
    }

    #[test]
    fn the_bell_says_99_plus_and_the_tooltip_the_exact_count() {
        assert_eq!(bell(0), json!({"label": "Alerts", "badge": "", "tooltip": "Alerts"}));
        assert_eq!(bell(7), json!({"label": "Alerts, 7 open", "badge": "7", "tooltip": "Alerts, 7 open"}));
        assert_eq!(bell(65715), json!({"label": "Alerts, 99+ open", "badge": "99+", "tooltip": "Alerts, 65,715 open"}));
    }

    #[test]
    fn toasts_default_on_and_never_poll_faster_than_a_minute() {
        assert_eq!(toasts(&Value::Null), json!({"enabled": true, "interval_seconds": 60}));
        assert_eq!(toasts(&json!({"live_toasts": false, "live_toast_interval_seconds": 15})), json!({"enabled": false, "interval_seconds": 60}));
        assert_eq!(toasts(&json!({"live_toast_interval_seconds": 300})), json!({"enabled": true, "interval_seconds": 300}));
    }
}
