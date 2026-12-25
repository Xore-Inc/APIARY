//! /api/v1/payloads/{hash} — one captured payload's full picture: the
//! inventory row, static analysis (dashboard-static-analysis-v1), YARA
//! results, and a bounded hex preview from dashboard-payload-bytes-v1
//! (the full artifact stays server-side; only the preview crosses the
//! wire, mirroring the legacy static-analysis page's posture).

use crate::contract;
use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};
use base64::Engine;
use serde::Serialize;
use serde_json::{json, Value};

use crate::AppState;

const PREVIEW_BYTES: usize = crate::canary_values::DUMPED;
/// Matches Go's payloadBytesRawCap (payload_bytes_es.go) — the same
/// dashboard-payload-bytes-v1 documents this crate's payload_bytes.rs
/// mirrors, capped at the same 32MB.
const RAW_CAP_BYTES: u64 = 32 << 20;

#[derive(Serialize)]
pub struct PayloadDetail {
    pub hash: String,
    pub inventory: Option<Value>,
    pub analysis: Option<Value>,
    pub yara: Vec<Value>,
    pub size_bytes: u64,
    /// classic hexdump rows of the first bytes ("00000000  4d 5a 90 …  |MZ..|").
    pub hex_preview: Vec<String>,
    /// The newest Workbench deterministic run for this payload, if any.
    pub workbench_static: Option<Value>,
    pub sandbox: Option<Value>,
    /// False when neither an inventory row nor mirrored bytes exist: the
    /// captured file is not in the store, and only analysis records remain
    /// (#4078). The record is still served; the page says the file is absent.
    pub sample_in_store: bool,
    /// Which analyses hold a record for this hash, in a fixed order:
    /// static, yara, workbench, sandbox, ghidra, revdeck, cape, github.
    pub analyses: Vec<&'static str>,
}

/// Which analyses have a record for the hash. The order is the page's tab
/// order, so a view with no captured file lists them the way the tabs read.
fn present_analyses<const N: usize>(flags: [(&'static str, bool); N]) -> Vec<&'static str> {
    flags.into_iter().filter_map(|(name, present)| present.then_some(name)).collect()
}

/// The Workbench result for the payload page: the newest run that carries a
/// deterministic child, shown with that child's state and summary, its full
/// result when the run kept one, and the payload's other deterministic runs
/// as `history`, newest first. The result lives in the run document
/// (dashboard-workbench-runs-v1), not in dashboard-static-analysis-v1, so
/// without this the page's static numbers stay at the legacy document's
/// zeros. `runs` is the search response. This is the one source of a
/// payload's latest analysis: the payload page, the analysis page and the
/// results list all read it.
fn workbench_static_from(runs: &Value) -> Option<Value> {
    let hits = runs["hits"]["hits"].as_array()?;
    let deterministic = |run: &Value| -> Option<Value> {
        run["children"]
            .as_array()?
            .iter()
            .find(|child| child["analyzer_id"] == "deterministic")
            .cloned()
    };
    let history: Vec<Value> = hits
        .iter()
        .filter_map(|hit| {
            let run = &hit["_source"];
            let child = deterministic(run)?;
            Some(json!({
                "run_id": run["id"],
                "state": child["state"],
                "summary": child["summary"],
                "created_at": run["created_at"],
                "has_result": !child["result"].is_null(),
            }))
        })
        .collect();
    let newest = hits.iter().find_map(|hit| {
        let run = &hit["_source"];
        let child = deterministic(run)?;
        Some((run, child))
    })?;
    let (run, child) = newest;
    Some(json!({
        "run_id": run["id"],
        "run_state": run["state"],
        "state": child["state"],
        "summary": child["summary"],
        "result_url": child["result_url"],
        "created_at": run["created_at"],
        "updated_at": child["updated_at"],
        "result": child["result"],
        "history": history,
    }))
}

/// Best-effort: an Elasticsearch error costs this card, not the page.
pub(crate) async fn workbench_static(state: &AppState, hash: &str) -> Option<Value> {
    let runs = state
        .es
        .search_index(
            &[crate::workbench_es::RUNS_INDEX],
            json!({"size": 5, "sort": [{"created_at": {"order": "desc"}}], "query": {"match": {"payload_sha256": hash}}}),
        )
        .await
        .ok()?;
    workbench_static_from(&runs)
}

/// Whether an analysis outside the static tab's own records knows `hash`:
/// the other results `detail` counts as the payload existing. A sandbox
/// result counts only within what the caller may see.
pub(crate) async fn has_other_analysis(
    state: &AppState,
    hash: &str,
    headers: &axum::http::HeaderMap,
    verified: Option<&crate::trust::VerifiedActor>,
) -> anyhow::Result<bool> {
    let (revdeck_id, cape_id, github_id) = (format!("revdeck:{hash}"), format!("cape:{hash}"), format!("github_analysis:{hash}"));
    let (revdeck, cape, github) = tokio::try_join!(
        state.es.get_doc("revdeck-analysis-v1", &revdeck_id),
        state.es.get_doc("cape-analysis-v1", &cape_id),
        state.es.get_doc("github-analysis-v1", &github_id),
    )?;
    if revdeck.is_some() || cape.is_some() || github.is_some() {
        return Ok(true);
    }
    let actor = crate::workbench_api::require_actor(headers).ok();
    let scope = actor.as_deref().map(|name| crate::workbench_api::run_list_scope(verified, name));
    Ok(crate::payload_sandbox::overview(state, hash, scope).await?.is_some())
}

/// The first bytes of a sample as lines, as the request being answered reads
/// them.
pub(crate) fn hexdump(bytes: &[u8]) -> Vec<String> {
    let bytes = crate::canary_values::head_now(bytes);
    bytes
        .chunks(16)
        .enumerate()
        .map(|(index, chunk)| {
            let hex: Vec<String> = chunk.iter().map(|byte| format!("{byte:02x}")).collect();
            let ascii: String = chunk
                .iter()
                .map(|byte| if byte.is_ascii_graphic() || *byte == b' ' { *byte as char } else { '.' })
                .collect();
            format!("{:08x}  {:<47}  |{}|", index * 16, hex.join(" "), ascii)
        })
        .collect()
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads/{hash}",
    summary = "One captured payload and its analysis.",
    params(
        ("hash" = inline(contract::PayloadHash), Path, description = "Payload id: 32 or 64 lower-case hex characters."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn detail(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    verified: Option<axum::Extension<crate::trust::VerifiedActor>>,
    Path(hash): Path<String>,
) -> Result<Json<PayloadDetail>, (StatusCode, String)> {
    let hash = crate::payload_paths::canonical_key(&hash);
    let bad_gateway = |error: anyhow::Error| (StatusCode::BAD_GATEWAY, error.to_string());
    let first_hit = |result: &Value| -> Option<Value> {
        result["hits"]["hits"].as_array().and_then(|hits| hits.first()).map(|hit| hit["_source"].clone())
    };

    let (ghidra_id, revdeck_id, cape_id, github_id) =
        (format!("ghidra:{hash}"), format!("revdeck:{hash}"), format!("cape:{hash}"), format!("github_analysis:{hash}"));
    let (inventory, analysis, yara, bytes, ghidra, revdeck, cape, github) = tokio::try_join!(
        state.es.search_index(
            &["dashboard-payload-inventory-v1"],
            json!({"size": 1, "query": {"term": {"Hash": hash}}}),
        ),
        state.es.search_index(
            &["dashboard-static-analysis-v1"],
            json!({"size": 1, "query": {"term": {"Fingerprint": hash}}}),
        ),
        state.es.search_index(
            &["yara-analysis-v1"],
            json!({"size": 10, "query": {"bool": {"should": [
                {"term": {"file.hash.sha256": hash}},
                {"term": {"file.hash.md5": hash}}
            ], "minimum_should_match": 1}}}),
        ),
        state.es.search_index(
            &["dashboard-payload-bytes-v1"],
            json!({"size": 1, "query": {"term": {"hash": hash}}}),
        ),
        // The analysis result indexes are keyed by the same hash and outlive
        // the captured file (#4078): a sample that was analysed and later left
        // the store still has its records, so these count as the payload
        // existing. Existence checks by document id; nothing here is served.
        state.es.get_doc("ghidra-analysis-v1", &ghidra_id),
        state.es.get_doc("revdeck-analysis-v1", &revdeck_id),
        state.es.get_doc("cape-analysis-v1", &cape_id),
        state.es.get_doc("github-analysis-v1", &github_id),
    )
    .map_err(bad_gateway)?;

    let mut bytes_source = first_hit(&bytes);
    if bytes_source.is_none() {
        // #1612 self-heal: this replica hasn't mirrored this hash yet —
        // mirror on demand from disk rather than serving an empty preview
        // until payload-inventory-worker's next scan cycle catches it.
        crate::payload_bytes::ensure_mirrored(&state, &hash).await;
        if let Ok(result) = state
            .es
            .search_index(&["dashboard-payload-bytes-v1"], json!({"size": 1, "query": {"term": {"hash": hash}}}))
            .await
        {
            bytes_source = first_hit(&result);
        }
    }
    let (size_bytes, hex_preview) = match &bytes_source {
        Some(source) => {
            let size = source["size_bytes"].as_u64().unwrap_or(0);
            let encoded = source["data_base64"].as_str().unwrap_or("");
            // Decode only enough base64 for the preview window.
            let prefix_len = (PREVIEW_BYTES * 4 / 3 + 4).min(encoded.len());
            let mut prefix = &encoded[..prefix_len];
            while !prefix.len().is_multiple_of(4) {
                prefix = &prefix[..prefix.len() - 1];
            }
            let decoded = base64::engine::general_purpose::STANDARD.decode(prefix).unwrap_or_default();
            (size, hexdump(&decoded[..decoded.len().min(PREVIEW_BYTES)]))
        }
        None => (0, Vec::new()),
    };

    let yara_rows: Vec<Value> = yara["hits"]["hits"]
        .as_array()
        .map(|hits| hits.iter().map(|hit| hit["_source"].clone()).collect())
        .unwrap_or_default();

    let inventory = first_hit(&inventory);
    let analysis = first_hit(&analysis);
    let actor = crate::workbench_api::require_actor(&headers).ok();
    let scope = actor
        .as_deref()
        .map(|name| crate::workbench_api::run_list_scope(verified.as_ref().map(|v| &v.0), name));
    let (workbench_static, result) = tokio::join!(
        workbench_static(&state, &hash),
        crate::payload_sandbox::overview(&state, &hash, scope)
    );
    let unavailable = result.is_err();
    let sandbox = result.unwrap_or_else(|error| {
        tracing::warn!(%error, "payload sandbox lookup failed");
        Some(json!({"display":"unavailable","tab":"sandbox"}))
    });
    let analyses = present_analyses([
        ("static", analysis.is_some()),
        ("yara", !yara_rows.is_empty()),
        ("workbench", workbench_static.is_some()),
        ("sandbox", !unavailable && sandbox.is_some()),
        ("ghidra", ghidra.is_some()),
        ("revdeck", revdeck.is_some()),
        ("cape", cape.is_some()),
        ("github", github.is_some()),
    ]);
    let sample_in_store = inventory.is_some() || bytes_source.is_some();
    if !sample_in_store && analyses.is_empty() {
        if unavailable {
            return Err((StatusCode::BAD_GATEWAY, "sandbox lookup unavailable".into()));
        }
        return Err((StatusCode::NOT_FOUND, "no such payload".into()));
    }

    Ok(Json(PayloadDetail {
        hash,
        inventory,
        analysis,
        yara: yara_rows,
        size_bytes,
        hex_preview,
        workbench_static,
        sandbox,
        sample_in_store,
        analyses,
    }))
}

#[cfg(test)]
mod analysis_only_tests {
    use super::*;

    #[test]
    fn lists_only_the_analyses_that_hold_a_record_in_tab_order() {
        let flags = [
            ("static", false),
            ("yara", false),
            ("workbench", false),
            ("ghidra", true),
            ("revdeck", true),
            ("cape", false),
            ("github", false),
        ];
        assert_eq!(present_analyses(flags), vec!["ghidra", "revdeck"]);
    }

    #[test]
    fn no_record_anywhere_lists_nothing_so_the_route_answers_not_found() {
        let flags = [("static", false), ("yara", false), ("workbench", false), ("ghidra", false), ("revdeck", false), ("cape", false), ("github", false)];
        assert!(present_analyses(flags).is_empty());
    }
}

#[cfg(test)]
mod workbench_static_tests {
    use super::*;

    #[test]
    fn picks_the_newest_run_with_a_deterministic_child() {
        let runs = json!({"hits": {"hits": [
            {"_source": {"id": "run_a", "state": "queued", "children": [{"analyzer_id": "ghidra", "state": "queued"}]}},
            {"_source": {"id": "run_b", "state": "completed", "children": [
                {"analyzer_id": "deterministic", "state": "completed", "summary": "risk 85/100 (critical); 83 IOC(s); 2 rule match(es)", "result_url": "/payload-analysis/x", "updated_at": "t1"}
            ]}}
        ]}});
        let card = workbench_static_from(&runs).expect("a deterministic child is present");
        assert_eq!(card["run_id"], "run_b");
        assert_eq!(card["run_state"], "completed");
        assert_eq!(card["state"], "completed");
        assert_eq!(card["summary"], "risk 85/100 (critical); 83 IOC(s); 2 rule match(es)");
        // A run from before the full result was kept has no result, and says so.
        assert!(card["result"].is_null());
        assert_eq!(card["history"].as_array().map(Vec::len), Some(1));
        assert_eq!(card["history"][0]["has_result"], false);
    }

    #[test]
    fn carries_the_kept_result_and_the_older_deterministic_runs() {
        let result = json!({"risk_score": 85, "risk_level": "critical", "iocs": ["1.2.3.4"], "rules": [], "yara_matches": []});
        let runs = json!({"hits": {"hits": [
            {"_source": {"id": "run_new", "state": "completed", "created_at": "t2", "children": [
                {"analyzer_id": "deterministic", "state": "completed", "summary": "risk 85/100 (critical)", "result_url": "/payload-analysis/x", "updated_at": "t2", "result": result}
            ]}},
            {"_source": {"id": "run_old", "state": "completed", "created_at": "t1", "children": [
                {"analyzer_id": "deterministic", "state": "completed", "summary": "risk 5/100 (low)", "updated_at": "t1"}
            ]}}
        ]}});
        let card = workbench_static_from(&runs).expect("a deterministic child is present");
        assert_eq!(card["result"]["risk_score"], 85);
        assert_eq!(card["history"].as_array().map(Vec::len), Some(2));
        assert_eq!(card["history"][0]["run_id"], "run_new");
        assert_eq!(card["history"][0]["has_result"], true);
        assert_eq!(card["history"][1]["has_result"], false);
    }

    #[test]
    fn no_runs_or_no_deterministic_child_gives_none() {
        assert!(workbench_static_from(&json!({"hits": {"hits": []}})).is_none());
        assert!(workbench_static_from(&json!({"hits": {"hits": [{"_source": {"id": "r", "children": [{"analyzer_id": "ghidra"}]}}]}})).is_none());
        assert!(workbench_static_from(&json!({})).is_none());
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads/{hash}/raw",
    summary = "One captured payload's bytes.",
    params(
        ("hash" = inline(contract::PayloadHash), Path, description = "Payload id: 32 or 64 lower-case hex characters."),
    ),
    responses(
        (status = 200, description = "The payload bytes.", body = inline(serde_json::Value), content_type = "application/octet-stream"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 413, description = "The stored artifact is larger than this endpoint will serve.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// GET /api/v1/payloads/{hash}/raw — streams the full captured binary,
/// ported from payloads_data.go's servePayload. Admin-gating happens at
/// the BFF (apiary-dashboard checks the session role before ever calling
/// this route) — this tier has no admin check of its own, same posture as
/// every other write/download action here.
pub async fn raw(
    State(state): State<AppState>,
    Path(hash): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let hash = crate::payload_paths::canonical_key(&hash);
    if !crate::payload_paths::is_valid_hash(&hash) {
        return Err((StatusCode::BAD_REQUEST, "invalid payload id".into()));
    }
    let bad_gateway = |error: anyhow::Error| (StatusCode::BAD_GATEWAY, error.to_string());

    let mut doc = state.es.get_doc("dashboard-payload-bytes-v1", &hash).await.map_err(bad_gateway)?;
    if doc.is_none() {
        crate::payload_bytes::ensure_mirrored(&state, &hash).await;
        doc = state.es.get_doc("dashboard-payload-bytes-v1", &hash).await.map_err(bad_gateway)?;
    }
    let Some(source) = doc else {
        return Err((StatusCode::NOT_FOUND, "no such payload".into()));
    };
    if source["too_large"].as_bool().unwrap_or(false) {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("payload exceeds the {RAW_CAP_BYTES}-byte size cap for dashboard download"),
        ));
    }
    let encoded = source["data_base64"].as_str().unwrap_or("");
    let data = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| (StatusCode::BAD_GATEWAY, format!("payload decode: {error}")))?;

    // Force a download of an inert blob — never let a browser sniff/run it.
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{hash}.malware.bin\"")),
        ],
        data,
    ))
}
