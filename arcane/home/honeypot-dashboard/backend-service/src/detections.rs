//! /api/v1/detections (#4339): hits of the upstream Sigma rules (SigmaHQ
//! core+ and emerging threats, plus apiary/custom) that the scheduled run
//! (`scripts/upstream-rule-feeds.py sigma-run`) stores in
//! `apiary-detections-v1`, one document per rule and matching event, with the
//! rule's metadata (title, level, ATT&CK ids, author, licence, release) and a
//! pointer to the event (`event.index`, `event.id`, `session.id`).
//!
//! The list view reads the newest detections and the per-rule rollup; the
//! event and session pages filter by `event_id` / `session_id`.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::AppState;

pub const DETECTIONS_INDEX: &str = "apiary-detections-v1";
const MAX_SIZE: u64 = 500;

#[derive(Deserialize, Default)]
pub struct DetectionsQuery {
    pub range: Option<String>,
    pub session_id: Option<String>,
    pub event_id: Option<String>,
    pub event_index: Option<String>,
    pub rule_id: Option<String>,
    pub level: Option<String>,
    pub size: Option<u64>,
}

fn range(raw: Option<&str>) -> Result<String, (StatusCode, String)> {
    match raw.unwrap_or("7d") {
        r @ ("24h" | "7d" | "21d" | "30d" | "90d") => Ok(format!("now-{r}")),
        _ => Err((StatusCode::BAD_REQUEST, "range must be 24h, 7d, 21d, 30d or 90d".into())),
    }
}

/// An id-shaped filter value (session ids, ES document ids, rule UUIDs, index names).
fn id_param(name: &str, raw: &Option<String>) -> Result<Option<String>, (StatusCode, String)> {
    match raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) if v.len() <= 200 && v.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:+".contains(c)) => Ok(Some(v.to_string())),
        Some(_) => Err((StatusCode::BAD_REQUEST, format!("{name} has an unexpected shape"))),
    }
}

/// #5128: a detection whose event does not match the corrected rule query. It
/// stays stored, with `detection.withdrawn_reason`, and is not a detection.
pub fn withdrawn() -> Value {
    json!({"exists": {"field": "detection.withdrawn_at"}})
}

pub fn body(query: &DetectionsQuery) -> Result<Value, (StatusCode, String)> {
    let mut filters = vec![json!({"range": {"@timestamp": {"gte": range(query.range.as_deref())?}}})];
    for (field, name, value) in [
        ("session.id", "session_id", &query.session_id),
        ("event.id", "event_id", &query.event_id),
        ("event.index", "event_index", &query.event_index),
        ("rule.id", "rule_id", &query.rule_id),
    ] {
        if let Some(v) = id_param(name, value)? {
            filters.push(json!({"term": {field: v}}));
        }
    }
    if let Some(level) = query.level.as_deref().filter(|l| !l.is_empty()) {
        if !matches!(level, "informational" | "low" | "medium" | "high" | "critical") {
            return Err((StatusCode::BAD_REQUEST, "level must be informational, low, medium, high or critical".into()));
        }
        filters.push(json!({"term": {"rule.level": level}}));
    }
    let size = query.size.unwrap_or(100).min(MAX_SIZE);
    Ok(json!({
        "size": size,
        "track_total_hits": true,
        "sort": [{"@timestamp": "desc"}],
        "_source": {"excludes": ["detection.query"]},
        "query": {"bool": {"filter": filters, "must_not": [withdrawn()]}},
        "aggs": {
            "rules": {"terms": {"field": "rule.id", "size": 200, "order": {"_count": "desc"}},
                "aggs": {
                    "last": {"max": {"field": "@timestamp"}},
                    "sessions": {"cardinality": {"field": "session.id"}},
                    "sources": {"cardinality": {"field": "source.ip"}},
                    "top": {"top_hits": {"size": 1, "_source": {"includes": ["rule"]}}}
                }},
            "levels": {"terms": {"field": "rule.level", "size": 10}}
        }
    }))
}

pub fn shape(range_label: &str, result: &Value) -> Value {
    let rules: Vec<Value> = result["aggregations"]["rules"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|b| {
            let r = &b["top"]["hits"]["hits"][0]["_source"]["rule"];
            json!({
                "id": b["key"], "count": b["doc_count"], "last": b["last"]["value_as_string"],
                "sessions": b["sessions"]["value"], "sources": b["sources"]["value"],
                "title": r["title"], "level": r["level"], "status": r["status"], "attack": r["attack"],
                "author": r["author"], "license": r["license"], "source": r["source"], "package": r["package"],
                "release": r["release"], "description": r["description"], "references": r["references"],
            })
        })
        .collect();
    let detections: Vec<Value> = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|h| {
            let mut d = h["_source"].clone();
            d["id"] = h["_id"].clone();
            d
        })
        .collect();
    json!({
        "range": range_label,
        "total": result["hits"]["total"]["value"].as_u64().unwrap_or(0),
        "rules": rules,
        "levels": result["aggregations"]["levels"]["buckets"].as_array().cloned().unwrap_or_default()
            .into_iter().map(|b| json!({"key": b["key"], "count": b["doc_count"]})).collect::<Vec<_>>(),
        "detections": detections,
    })
}

#[utoipa::path(get, path = "/api/v1/detections", summary = "Upstream Sigma rule detections (#4339): newest hits with rule metadata and a per-rule rollup; filter by session, event or rule.",
    params(
        ("range" = inline(Option<String>), Query, description = "24h, 7d (default), 21d, 30d or 90d."),
        ("session_id" = inline(Option<String>), Query, description = "Only detections of this session."),
        ("event_id" = inline(Option<String>), Query, description = "Only detections of this event document id."),
        ("event_index" = inline(Option<String>), Query, description = "With event_id: the event's index."),
        ("rule_id" = inline(Option<String>), Query, description = "Only this Sigma rule id."),
        ("level" = inline(Option<String>), Query, description = "informational, low, medium, high or critical."),
        ("size" = inline(Option<u64>), Query, description = "Detections returned, default 100, at most 500."),
    ),
    responses(
        (status = 200, description = "{range, total, levels: [{key, count}], rules: [{id, title, level, status, attack, author, license, source, package, release, description, references, count, sessions, sources, last}], detections: [{id, @timestamp, detected_at, rule: {...}, event: {index, id, sensor, category}, session: {id}, source: {ip}, destination: {port}, network: {community_id}, excerpt: {...}, threat: {technique: {id}}, detection: {engine, target, release}}]}", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "A parameter has an unexpected value.", body = String),
        (status = 502, description = "Elasticsearch failed.", body = String)
    ), security(("serviceToken" = [])))]
pub async fn detections(State(state): State<AppState>, Query(query): Query<DetectionsQuery>) -> Result<Json<Value>, (StatusCode, String)> {
    let body = body(&query)?;
    let label = query.range.clone().unwrap_or_else(|| "7d".into());
    match state.es.search_index(&[DETECTIONS_INDEX], body).await {
        Ok(result) => Ok(Json(shape(&label, &result))),
        // Before the first Sigma run creates documents (or on a cluster
        // without the index yet) the answer is empty, not an error.
        Err(error) if error.to_string().contains("index_not_found") => Ok(Json(shape(&label, &Value::Null))),
        Err(error) => Err((StatusCode::BAD_GATEWAY, error.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_are_shaped_and_bounded() {
        let q = DetectionsQuery { session_id: Some("fabc0123".into()), level: Some("high".into()), size: Some(5000), ..Default::default() };
        let b = body(&q).unwrap();
        assert_eq!(b["size"], 500);
        let filters = b["query"]["bool"]["filter"].as_array().unwrap();
        assert!(filters.iter().any(|f| f["term"]["session.id"] == "fabc0123"));
        assert!(filters.iter().any(|f| f["term"]["rule.level"] == "high"));
        assert_eq!(b["query"]["bool"]["must_not"], json!([{"exists": {"field": "detection.withdrawn_at"}}]));
        assert!(body(&DetectionsQuery { session_id: Some("x\" OR *".into()), ..Default::default() }).is_err());
        assert!(body(&DetectionsQuery { range: Some("1y".into()), ..Default::default() }).is_err());
        assert!(body(&DetectionsQuery { level: Some("severe".into()), ..Default::default() }).is_err());
    }

    #[test]
    fn the_answer_rolls_up_rules_and_keeps_document_ids() {
        let result = json!({
            "hits": {"total": {"value": 2}, "hits": [{"_id": "d1", "_source": {"rule": {"id": "r1", "title": "Log4j"}, "event": {"id": "e1"}}}]},
            "aggregations": {
                "rules": {"buckets": [{"key": "r1", "doc_count": 2, "last": {"value_as_string": "2026-12-04T10:00:00Z"}, "sessions": {"value": 1}, "sources": {"value": 1},
                    "top": {"hits": {"hits": [{"_source": {"rule": {"title": "Log4j", "level": "critical", "attack": ["T1190"], "license": "DRL 1.1"}}}]}}}]},
                "levels": {"buckets": [{"key": "critical", "doc_count": 2}]}
            }
        });
        let v = shape("7d", &result);
        assert_eq!(v["total"], 2);
        assert_eq!(v["rules"][0]["title"], "Log4j");
        assert_eq!(v["rules"][0]["attack"][0], "T1190");
        assert_eq!(v["detections"][0]["id"], "d1");
        assert_eq!(shape("7d", &Value::Null)["total"], 0);
    }
}
