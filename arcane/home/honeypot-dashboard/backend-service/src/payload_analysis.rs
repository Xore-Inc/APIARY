//! The payload analysis page (`/payload-analysis/{hash}`), split into its
//! sub-pages (apiary-dashboard#579): each reads one endpoint here, and the
//! long lists are paged by cursor.
//!
//! - `GET /api/v1/payloads/{hash}/analysis`: the latest deterministic
//!   analysis (risk, facts, rule and YARA matches), the counts of the other
//!   sub-pages, and the note on the legacy static document;
//! - `GET /api/v1/payloads/{hash}/analysis/indicators`: that analysis's
//!   indicators, a page at a time;
//! - `GET /api/v1/payloads/{hash}/analysis/history`: the payload's
//!   deterministic runs, newest first, a page at a time.
//!
//! The analysis lives in the workbench run documents (the `deterministic`
//! child's `result`), as `payload_detail::workbench_static` reads it for the
//! payload page. Before this the dashboard read the payload page's whole
//! summary (about 320 KB for a large payload) and paged the indicators in
//! the browser. Visible to whoever may open the payload, as that card is.

use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::contract;
use crate::display::{self, TimeDisplay};
use crate::keyset_cursor;
use crate::trust::VerifiedActor;
use crate::AppState;

/// The most runs of one payload read for its history.
pub const MAX_RUNS: usize = 500;
/// Indicators per page unless the caller asks for another size.
pub const INDICATOR_PAGE: usize = 25;
/// History rows per page unless the caller asks for another size.
pub const HISTORY_PAGE: usize = 25;
pub const MAX_PAGE: usize = 200;

/// One deterministic run of the payload: the run, and its deterministic child.
#[derive(Debug, Clone, PartialEq)]
pub struct DeterministicRun {
    pub run_id: String,
    pub created_at: String,
    pub state: String,
    pub summary: String,
    pub result: Option<Value>,
}

/// The payload's deterministic runs, newest first, from a run search answer.
pub fn deterministic_runs(hits: &Value) -> Vec<DeterministicRun> {
    let mut runs: Vec<DeterministicRun> = hits["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|hit| {
            let run = &hit["_source"];
            let child = run["children"]
                .as_array()?
                .iter()
                .find(|c| c["analyzer_id"] == "deterministic")?;
            let text = |v: &Value| v.as_str().unwrap_or("").to_string();
            Some(DeterministicRun {
                run_id: text(&run["id"]),
                created_at: text(&run["created_at"]),
                state: crate::analysis_runs::run_state(child["state"].as_str().unwrap_or("")),
                summary: text(&child["summary"]),
                result: Some(child["result"].clone()).filter(|r| r.is_object()),
            })
        })
        .collect();
    runs.sort_by(|a, b| {
        epoch_ms(&b.created_at)
            .cmp(&epoch_ms(&a.created_at))
            .then_with(|| a.run_id.cmp(&b.run_id))
    });
    runs
}

fn epoch_ms(iso: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(iso.trim())
        .map(|t| t.timestamp_millis())
        .unwrap_or(0)
}

fn texts(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect()
}

/// The Token colour of a risk score, as the page has always shown it.
fn risk_color(score: f64) -> &'static str {
    if score > 70.0 {
        "red"
    } else if score > 40.0 {
        "orange"
    } else {
        "default"
    }
}

/// The run's line under the risk: run, time, size, entropy and flags.
fn facts_text(run: &DeterministicRun, result: &Value, time: &TimeDisplay) -> String {
    let size = result["size_bytes"].as_u64().unwrap_or(0);
    let entropy = result["entropy"].as_f64().unwrap_or(0.0);
    let mut text = format!(
        "Run {} · {} · {} bytes · entropy {entropy:.2}",
        run.run_id,
        time.date_time(&run.created_at),
        display::count(size)
    );
    if result["packed_likely"].as_bool().unwrap_or(false) {
        text.push_str(" · packed");
    }
    if result["truncated"].as_bool().unwrap_or(false) {
        text.push_str(" · read truncated");
    }
    text
}

/// The summary sub-page's answer: the newest deterministic run written out,
/// the other sub-pages' counts, and the legacy document's note.
pub fn summary_answer(
    hash: &str,
    runs: &[DeterministicRun],
    static_risk: Option<f64>,
    time: &TimeDisplay,
) -> Value {
    let latest = runs.first();
    let result = latest.and_then(|run| run.result.as_ref());
    let indicators = result.map(|r| texts(&r["iocs"]).len()).unwrap_or(0);
    let history = runs.len();
    let rules: Vec<Value> = result
        .and_then(|r| r["rules"].as_array())
        .into_iter()
        .flatten()
        .map(|rule| {
            json!({
                "id": rule["name"],
                "name": rule["name"],
                "severity": rule["severity"],
                "description": rule["description"],
            })
        })
        .collect();
    let yara = result
        .map(|r| texts(&r["yara_matches"]))
        .unwrap_or_default();
    let base = format!("/payload-analysis/{hash}");
    let tabs = json!([
        {"id": "summary", "label": "Latest analysis", "href": base, "count": null},
        {"id": "indicators", "label": "Indicators", "href": format!("{base}/indicators"), "count": indicators},
        {"id": "history", "label": "History", "href": format!("{base}/history"), "count": history},
    ]);
    let legacy = json!({
        "text": match static_risk {
            Some(score) => format!("Legacy static document (recorded before the workbench): score {}/100. It is not the current analysis.", score.round() as i64),
            None => "No legacy static document was recorded for this payload.".to_string(),
        },
        "href": format!("/payloads/{hash}/static"),
        "label": "Open the legacy static document",
    });
    let (state, text) = match (latest, result) {
        (None, _) => (
            "none",
            "No Workbench run has analysed this payload yet. Start one from Analysis results."
                .to_string(),
        ),
        (Some(run), None) => (
            "summary_only",
            format!(
                "Run {} ({}): {}. It was recorded before the full result was kept.",
                run.run_id,
                time.date_time(&run.created_at),
                run.summary
            ),
        ),
        (Some(_), Some(_)) => ("result", String::new()),
    };
    let risk = result.map(|r| {
        let score = r["risk_score"].as_f64().unwrap_or(0.0);
        json!({
            "label": format!("Risk {}/100 ({})", score.round() as i64, r["risk_level"].as_str().unwrap_or("unknown")),
            "color": risk_color(score),
        })
    });
    json!({
        "hash": hash,
        "state": state,
        "text": text,
        "run_id": latest.map(|run| run.run_id.clone()),
        "risk": risk,
        "facts_text": match (latest, result) {
            (Some(run), Some(r)) => facts_text(run, r, time),
            _ => String::new(),
        },
        "rules": rules,
        "rules_title": format!("Rule matches ({})", display::count(rules.len() as u64)),
        "rules_empty": "No rule matched.",
        "yara": yara,
        "yara_title": format!("YARA matches ({})", display::count(yara.len() as u64)),
        "indicators_text": match indicators {
            0 => "No indicators found.".to_string(),
            1 => "1 indicator. Open Indicators to read it.".to_string(),
            n => format!("{} indicators. Open Indicators to read them.", display::count(n as u64)),
        },
        "tabs": tabs,
        "legacy": legacy,
    })
}

/// One page of the newest analysis's indicators.
pub fn indicators_answer(
    runs: &[DeterministicRun],
    cursor: Option<&keyset_cursor::KeyCursor>,
    size: usize,
) -> Value {
    let latest = runs.first();
    let values = latest
        .and_then(|run| run.result.as_ref())
        .map(|r| texts(&r["iocs"]))
        .unwrap_or_default();
    let run_id = latest.map(|run| run.run_id.as_str()).unwrap_or("");
    let total = values.len();
    let w = keyset_cursor::window(total, size, cursor, None, |i| vec![json!(run_id), json!(i)]);
    let rows: Vec<Value> = values[w.start..w.end]
        .iter()
        .enumerate()
        .map(|(n, value)| json!({"id": format!("{}", w.start + n), "value": value}))
        .collect();
    json!({
        "rows": rows,
        "total": total,
        "size": size,
        "page": w.page(size),
        "next": w.next,
        "prev": w.prev,
        "range_text": keyset_cursor::range_text(w.start, rows.len(), total),
        "empty_text": if latest.is_none() { "No Workbench run has analysed this payload yet." } else { "No indicators found." },
    })
}

/// One page of the payload's deterministic runs, newest first.
pub fn history_answer(
    runs: &[DeterministicRun],
    cursor: Option<&keyset_cursor::KeyCursor>,
    size: usize,
    time: &TimeDisplay,
) -> Value {
    let total = runs.len();
    let w = keyset_cursor::window(total, size, cursor, None, |i| {
        vec![json!(epoch_ms(&runs[i].created_at)), json!(runs[i].run_id)]
    });
    let rows: Vec<Value> = runs[w.start..w.end]
        .iter()
        .enumerate()
        .map(|(n, run)| {
            let summary = if run.summary.is_empty() { "—".to_string() } else { run.summary.clone() };
            json!({
                "id": run.run_id,
                "run_id": run.run_id,
                "latest": w.start + n == 0,
                "created_display": time.date_time(&run.created_at),
                "created_title": time.absolute(&run.created_at),
                "state": run.state,
                "result_text": if run.result.is_some() { summary } else { format!("{summary} (summary only)") },
            })
        })
        .collect();
    json!({
        "rows": rows,
        "total": total,
        "size": size,
        "page": w.page(size),
        "next": w.next,
        "prev": w.prev,
        "range_text": keyset_cursor::range_text(w.start, rows.len(), total),
        "empty_text": "No deterministic run has analysed this payload yet.",
    })
}

/// The payload's runs that carry a deterministic child (any account's, as the
/// payload page shows them).
async fn read_runs(
    state: &AppState,
    hash: &str,
) -> Result<Vec<DeterministicRun>, (StatusCode, String)> {
    let body = json!({
        "size": MAX_RUNS,
        "_source": {"includes": ["id", "created_at", "children.analyzer_id", "children.state", "children.summary", "children.result"]},
        "sort": [{"created_at": {"order": "desc", "unmapped_type": "date"}}],
        "query": {"bool": {"filter": [{"match": {"payload_sha256": hash}}, {"term": {"children.analyzer_id": "deterministic"}}]}},
    });
    let hits = state
        .es
        .search_index(&[crate::workbench_es::RUNS_INDEX], body)
        .await
        .map_err(|error| {
            tracing::warn!(error = %error, "payload analysis: run search failed");
            (
                StatusCode::BAD_GATEWAY,
                "the payload's analysis runs could not be read".to_string(),
            )
        })?;
    Ok(deterministic_runs(&hits))
}

fn checked_hash(hash: &str) -> Result<String, (StatusCode, String)> {
    let hash = crate::payload_paths::canonical_key(hash);
    if crate::payload_paths::is_valid_hash(&hash) {
        Ok(hash)
    } else {
        Err((StatusCode::BAD_REQUEST, "invalid payload hash".into()))
    }
}

#[derive(Deserialize, Default, Debug)]
pub struct AnalysisQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub size: Option<usize>,
    #[serde(default)]
    pub tz: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads/{hash}/analysis",
    summary = "The payload analysis page's summary: the latest deterministic analysis written out, the sub-pages' counts and the legacy document's note (apiary-dashboard#579).",
    params(
        ("hash" = inline(contract::PayloadHash), Path, description = "Payload id: 32 or 64 lower-case hex characters."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
    ),
    responses(
        (status = 200, description = "Success: `{hash, state: result|summary_only|none, text, run_id, risk: {label, color}, facts_text, rules: [{id, name, severity, description}], rules_title, rules_empty, yara: [name], yara_title, indicators_text, tabs: [{id, label, href, count}], legacy: {text, href, label}}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "No captured payload, analysis or run has this hash.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn summary(
    State(state): State<AppState>,
    verified: Option<Extension<VerifiedActor>>,
    Path(hash): Path<String>,
    Query(q): Query<AnalysisQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let hash = checked_hash(&hash)?;
    let subject = verified.as_ref().map(|Extension(v)| v.subject.as_str());
    let exists = |index: &'static str, field: &'static str| {
        let body = json!({"size": 0, "track_total_hits": 1, "query": {"term": {field: hash}}});
        let es = &state.es;
        async move { es.search_index(&[index], body).await }
    };
    let (runs, legacy, inventory, bytes, time) = tokio::join!(
        read_runs(&state, &hash),
        state.es.search_index(
            &["dashboard-static-analysis-v1"],
            json!({"size": 1, "_source": {"includes": ["Analysis.StaticRiskScore"]}, "query": {"term": {"Fingerprint": hash}}}),
        ),
        exists("dashboard-payload-inventory-v1", "Hash"),
        exists("dashboard-payload-bytes-v1", "hash"),
        crate::preferences::time_display(&state, subject, q.tz.as_deref()),
    );
    let runs = runs?;
    let bad = |error: anyhow::Error| {
        tracing::warn!(error = %error, "payload analysis: search failed");
        (
            StatusCode::BAD_GATEWAY,
            "the payload's analysis could not be read".to_string(),
        )
    };
    let legacy = legacy.map_err(bad)?;
    let found = |answer: &Value| answer["hits"]["total"]["value"].as_u64().unwrap_or(0) > 0;
    let static_doc = legacy["hits"]["hits"]
        .as_array()
        .and_then(|h| h.first())
        .map(|h| h["_source"].clone());
    let static_risk = static_doc
        .as_ref()
        .map(|doc| doc["Analysis"]["StaticRiskScore"].as_f64().unwrap_or(0.0));
    if runs.is_empty()
        && static_doc.is_none()
        && !found(&inventory.map_err(bad)?)
        && !found(&bytes.map_err(bad)?)
    {
        return Err((StatusCode::NOT_FOUND, "no such payload".into()));
    }
    Ok(Json(summary_answer(&hash, &runs, static_risk, &time)))
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads/{hash}/analysis/indicators",
    summary = "One page of the latest deterministic analysis's indicators (apiary-dashboard#579).",
    params(
        ("hash" = inline(contract::PayloadHash), Path, description = "Payload id: 32 or 64 lower-case hex characters."),
        ("cursor" = inline(Option<String>), Query, description = "The `next` or `prev` cursor of an earlier answer. Cursors do not expire."),
        ("size" = inline(Option<contract::PositiveCount>), Query, description = "Indicators per page, default 25, at most 200."),
    ),
    responses(
        (status = 200, description = "Success: `{rows: [{id, value}], total, size, page, next, prev, range_text, empty_text}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn indicators(
    State(state): State<AppState>,
    Path(hash): Path<String>,
    Query(q): Query<AnalysisQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let hash = checked_hash(&hash)?;
    let cursor =
        keyset_cursor::decode(q.cursor.as_deref()).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    let size = q.size.unwrap_or(INDICATOR_PAGE).clamp(1, MAX_PAGE);
    let runs = read_runs(&state, &hash).await?;
    Ok(Json(indicators_answer(&runs, cursor.as_ref(), size)))
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads/{hash}/analysis/history",
    summary = "One page of the payload's deterministic runs, newest first, formatted for the caller (apiary-dashboard#579).",
    params(
        ("hash" = inline(contract::PayloadHash), Path, description = "Payload id: 32 or 64 lower-case hex characters."),
        ("cursor" = inline(Option<String>), Query, description = "The `next` or `prev` cursor of an earlier answer. Cursors do not expire."),
        ("size" = inline(Option<contract::PositiveCount>), Query, description = "Runs per page, default 25, at most 200."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
    ),
    responses(
        (status = 200, description = "Success: `{rows: [{id, run_id, latest, created_display, created_title, state, result_text}], total, size, page, next, prev, range_text, empty_text}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn history(
    State(state): State<AppState>,
    verified: Option<Extension<VerifiedActor>>,
    Path(hash): Path<String>,
    Query(q): Query<AnalysisQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let hash = checked_hash(&hash)?;
    let cursor =
        keyset_cursor::decode(q.cursor.as_deref()).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    let size = q.size.unwrap_or(HISTORY_PAGE).clamp(1, MAX_PAGE);
    let subject = verified.as_ref().map(|Extension(v)| v.subject.as_str());
    let (runs, time) = tokio::join!(
        read_runs(&state, &hash),
        crate::preferences::time_display(&state, subject, q.tz.as_deref())
    );
    Ok(Json(history_answer(&runs?, cursor.as_ref(), size, &time)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(id: &str, at: &str, child: Value) -> Value {
        json!({"_source": {"id": id, "created_at": at, "children": [{"analyzer_id": "yara"}, child]}})
    }

    fn result(iocs: usize) -> Value {
        json!({
            "size_bytes": 12345, "magic": "ELF", "entropy": 7.123, "packed_likely": true, "truncated": false,
            "iocs": (0..iocs).map(|i| format!("10.0.0.{i}")).collect::<Vec<_>>(),
            "rules": [{"name": "upx", "severity": "high", "description": "UPX packed"}],
            "yara_matches": ["Mirai"], "risk_score": 72, "risk_level": "high"
        })
    }

    fn runs() -> Vec<DeterministicRun> {
        let answer = json!({"hits": {"hits": [
            hit("run_old", "2026-12-01T10:00:00Z", json!({"analyzer_id": "deterministic", "state": "completed", "summary": "old"})),
            hit("run_new", "2026-12-12T10:00:00Z", json!({"analyzer_id": "deterministic", "state": "completed", "summary": "risk 72", "result": result(60)})),
            json!({"_source": {"id": "run_other", "created_at": "2026-12-13T10:00:00Z", "children": [{"analyzer_id": "cape"}]}}),
        ]}});
        deterministic_runs(&answer)
    }

    #[test]
    fn runs_without_a_deterministic_child_are_skipped_and_the_newest_comes_first() {
        let runs = runs();
        assert_eq!(
            runs.iter().map(|r| r.run_id.as_str()).collect::<Vec<_>>(),
            ["run_new", "run_old"]
        );
        assert!(runs[0].result.is_some() && runs[1].result.is_none());
    }

    #[test]
    fn the_summary_writes_the_latest_result_out_with_the_sub_page_counts() {
        let answer = summary_answer("abc", &runs(), Some(35.0), &TimeDisplay::absolute_utc());
        assert_eq!(answer["state"], "result");
        assert_eq!(
            answer["risk"],
            json!({"label": "Risk 72/100 (high)", "color": "red"})
        );
        assert_eq!(
            answer["facts_text"],
            "Run run_new · 12 Dec, 10:00:00 UTC · 12,345 bytes · entropy 7.12 · packed"
        );
        assert_eq!(answer["rules_title"], "Rule matches (1)");
        assert_eq!(answer["yara"], json!(["Mirai"]));
        assert_eq!(answer["tabs"][1]["count"], 60);
        assert_eq!(answer["tabs"][2]["count"], 2);
        assert_eq!(
            answer["tabs"][1]["href"],
            "/payload-analysis/abc/indicators"
        );
        assert_eq!(answer["legacy"]["text"], "Legacy static document (recorded before the workbench): score 35/100. It is not the current analysis.");
        assert_eq!(
            answer["indicators_text"],
            "60 indicators. Open Indicators to read them."
        );
    }

    #[test]
    fn a_summary_only_run_and_no_run_say_so() {
        let only_old: Vec<DeterministicRun> = runs().into_iter().skip(1).collect();
        let answer = summary_answer("abc", &only_old, None, &TimeDisplay::absolute_utc());
        assert_eq!(answer["state"], "summary_only");
        assert_eq!(answer["text"], "Run run_old (01 Dec, 10:00:00 UTC): old. It was recorded before the full result was kept.");
        assert!(answer["risk"].is_null());
        let none = summary_answer("abc", &[], None, &TimeDisplay::absolute_utc());
        assert_eq!(none["state"], "none");
        assert_eq!(
            none["legacy"]["text"],
            "No legacy static document was recorded for this payload."
        );
    }

    #[test]
    fn indicators_page_by_cursor() {
        let runs = runs();
        let first = indicators_answer(&runs, None, 25);
        assert_eq!(
            (
                first["rows"].as_array().unwrap().len(),
                first["total"].as_u64()
            ),
            (25, Some(60))
        );
        assert_eq!(first["range_text"], "1–25 of 60");
        let cursor = keyset_cursor::decode(first["next"].as_str()).unwrap();
        let second = indicators_answer(&runs, cursor.as_ref(), 25);
        assert_eq!(second["rows"][0]["value"], "10.0.0.25");
        assert_eq!(second["page"], 2);
        let back = indicators_answer(
            &runs,
            keyset_cursor::decode(second["prev"].as_str())
                .unwrap()
                .as_ref(),
            25,
        );
        assert_eq!(back["rows"][0]["value"], "10.0.0.0");
        assert_eq!(
            indicators_answer(&[], None, 25)["empty_text"],
            "No Workbench run has analysed this payload yet."
        );
    }

    #[test]
    fn history_lists_every_run_marking_summary_only_ones() {
        let answer = history_answer(&runs(), None, 25, &TimeDisplay::absolute_utc());
        assert_eq!(answer["total"], 2);
        assert_eq!(answer["rows"][0]["latest"], true);
        assert_eq!(answer["rows"][0]["result_text"], "risk 72");
        assert_eq!(answer["rows"][1]["result_text"], "old (summary only)");
        assert_eq!(answer["rows"][1]["created_display"], "01 Dec, 10:00:00 UTC");
        assert!(answer["next"].is_null());
    }
}
