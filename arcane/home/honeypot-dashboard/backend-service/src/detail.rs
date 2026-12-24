//! Small read endpoints backing the detail/drill-down UI (visual pass;
//! the write-path/worker backends live on #1612):
//! - /api/v1/sandbox/{job} and /api/v1/ghidra/{sha} — one analysis doc.
//! - /api/v1/attackers-graph?id= — hub/spoke/overflow node-edge list for
//!   cytoscape, ported from attackers_graph.go (same 60-node cap).
//! - /api/v1/attack-vectors?sensor=a,b — the overview's attack-vectors
//!   panel (#471, dash#525): ports + protocols across the selected sensors
//!   in the window (24h by default), each split by sensor.
//! - POST /api/v1/ml-anomalies/ack — ack state keyed by the anomaly doc
//!   _id in dashboard-ml-anomaly-ack-v1 (#913 contract).

use crate::contract;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::trust::{ActorBinding, ActorField};
use crate::AppState;

const GRAPH_MAX_NODES: usize = 60;
const ML_ACK_INDEX: &str = "dashboard-ml-anomaly-ack-v1";
/// The closed lifecycle set #1968 wrote onto the anomaly documents
/// themselves ("open" is a retraction value, not an in-flight disposition,
/// so it is deliberately absent here — see `ml_anomaly_disposition`).
const DISPOSITION_STATUSES: [&str; 3] = ["false_positive", "true_positive", "benign_known"];

fn bad_gateway(error: anyhow::Error) -> (StatusCode, String) {
    // The store's own words (index names, shard detail) go to the log.
    tracing::error!(error = %error, "detail read failed");
    (StatusCode::BAD_GATEWAY, "analysis store unavailable".into())
}

async fn one_doc(
    state: &AppState,
    index: &str,
    query: Value,
) -> Result<Json<Value>, (StatusCode, String)> {
    one_doc_body(state, index, json!({"size": 1, "query": query})).await
}

async fn one_doc_body(
    state: &AppState,
    index: &str,
    body: Value,
) -> Result<Json<Value>, (StatusCode, String)> {
    let result = state
        .es
        .search_index(&[index], body)
        .await
        .map_err(bad_gateway)?;
    result["hits"]["hits"]
        .as_array()
        .and_then(|hits| hits.first())
        .map(|hit| {
            let mut doc = hit["_source"].clone();
            doc["_doc_id"] = hit["_id"].clone();
            Json(doc)
        })
        .ok_or((StatusCode::NOT_FOUND, "not found".to_string()))
}

#[utoipa::path(
    get,
    path = "/api/v1/sandbox/{job}",
    summary = "One sandbox run.",
    params(
        ("job" = inline(String), Path, description = "Sandbox job id, or a payload SHA-256 for that sample's newest run."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn sandbox_run(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    verified: Option<axum::Extension<crate::trust::VerifiedActor>>,
    Path(job): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let actor = crate::workbench_api::require_actor(&headers).ok();
    let scope = actor
        .as_deref()
        .map(|name| crate::workbench_api::run_list_scope(verified.as_ref().map(|v| &v.0), name));
    let missing = || (StatusCode::NOT_FOUND, "not found".to_owned());
    if let Some(sha) = sandbox_sha_key(&job) {
        return crate::payload_sandbox::newest(&state, &sha, scope)
            .await
            .map_err(bad_gateway)?
            .map(Json)
            .ok_or_else(missing);
    }
    let doc = sandbox_job(&state, &job).await?;
    if let Some(id) = crate::workbench_orchestrator::named_run_id(&doc["sandbox"]) {
        let run = crate::workbench_es::view_run_in_scope(&state.es, id, scope.ok_or_else(missing)?)
            .await
            .map_err(bad_gateway)?
            .ok_or_else(missing)?;
        if doc["file"]["hash"]["sha256"] != run.payload_sha256
            && doc["sandbox"]["sha256"] != run.payload_sha256
        {
            return Err(missing());
        }
    }
    Ok(doc)
}

pub(crate) async fn sandbox_job(
    state: &AppState,
    job: &str,
) -> Result<Json<Value>, (StatusCode, String)> {
    one_doc(
        state,
        "sandbox-analysis-v1",
        json!({"bool": {"should": [
            {"term": {"sandbox.job": job}},
            {"term": {"job": job}}
        ], "minimum_should_match": 1}}),
    )
    .await
}

/// A 64-character hex path segment is a payload SHA-256, not a job id.
fn sandbox_sha_key(key: &str) -> Option<String> {
    (key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())).then(|| key.to_ascii_lowercase())
}

#[utoipa::path(
    get,
    path = "/api/v1/ghidra/{sha}",
    summary = "One Ghidra analysis run.",
    params(
        ("sha" = inline(contract::AnalysisSha), Path, description = "Payload/analysis subject id, lower-case hex."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn ghidra_run(
    State(state): State<AppState>,
    Path(sha): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let sha = crate::payload_paths::canonical_key(&sha);
    let Json(mut doc) = one_doc(&state, "ghidra-analysis-v1", json!({"term": {"file.hash.sha256": &sha}})).await?;
    // #1735: the Floss/Windows-sandbox IOC correlation the Go tier computed
    // in ghidraData() for the viewed row. Folded into this response rather
    // than served from its own route so the detail page keeps its single
    // hydrate fetch. Correlation failure is not detail-page failure — an
    // unreachable sandbox index costs the card, not the whole analysis, so
    // this cannot return Err.
    let correlation = crate::ioc_correlation::correlate(&state, &sha, &doc).await;
    doc["ioc_correlation"] = serde_json::to_value(correlation).unwrap_or(Value::Null);
    Ok(Json(doc))
}

const GHIDRA_CALLGRAPH_MAX_NODES: usize = 200;

#[utoipa::path(
    get,
    path = "/api/v1/ghidra-callgraph/{sha}",
    summary = "The call graph one Ghidra run produced.",
    params(
        ("sha" = inline(contract::AnalysisSha), Path, description = "Payload/analysis subject id, lower-case hex."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// /api/v1/ghidra-callgraph/{sha} — an interactive complement to the
/// static graphviz SVG the detail page already embeds as an <img>, built
/// from the same per-function Callers/Callees cross-reference data
/// (recovered only for the functions the worker's deep-dive budget
/// covered) the static image is assembled from. Ported from
/// ghidra_callgraph.go's buildGhidraCallGraph, same graphNode/graphEdge
/// wire shape ({id,label,kind}/{source,target}) attackers_graph above
/// already uses for /api/v1/attackers-graph — Cytoscape.js on the
/// frontend reads either one identically.
pub async fn ghidra_callgraph(
    State(state): State<AppState>,
    Path(sha): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let sha = crate::payload_paths::canonical_key(&sha);
    let result = state
        .es
        .search_index(&["ghidra-analysis-v1"], json!({"size": 1, "query": {"term": {"file.hash.sha256": sha}}}))
        .await
        .map_err(bad_gateway)?;
    let source = result["hits"]["hits"]
        .as_array()
        .and_then(|hits| hits.first())
        .map(|hit| hit["_source"].clone())
        .ok_or((StatusCode::NOT_FOUND, "not found".to_string()))?;
    let functions = source["ghidra"]["functions"].as_array().cloned().unwrap_or_default();
    Ok(Json(build_ghidra_callgraph(&functions)))
}

fn non_empty_array(value: &Value) -> bool {
    value.as_array().is_some_and(|values| !values.is_empty())
}

struct GhidraGraphBuilder<'a> {
    by_addr: std::collections::HashMap<&'a str, &'a Value>,
    deepened: std::collections::HashSet<&'a str>,
    nodes: Vec<Value>,
    node_seen: std::collections::HashSet<String>,
    edges: Vec<Value>,
    edge_seen: std::collections::HashSet<(String, String)>,
    truncated: bool,
}

impl GhidraGraphBuilder<'_> {
    /// A leaf referenced from some deepened function's own xref list gets
    /// its label from `fallback_name` (the name that xref entry carried) —
    /// it only gets `by_addr`'s own richer name if this address also
    /// happens to appear as a function in the list in its own right.
    fn add_node(&mut self, addr: &str, fallback_name: &str) {
        if addr.is_empty() || self.node_seen.contains(addr) {
            return;
        }
        if self.nodes.len() >= GHIDRA_CALLGRAPH_MAX_NODES {
            self.truncated = true;
            return;
        }
        self.node_seen.insert(addr.to_string());
        let label = self
            .by_addr
            .get(addr)
            .and_then(|function| function["name"].as_str())
            .filter(|name| !name.is_empty())
            .or_else(|| Some(fallback_name).filter(|name| !name.is_empty()))
            .unwrap_or(addr);
        let kind = if self.deepened.contains(addr) { "function" } else { "leaf" };
        self.nodes.push(json!({"id": addr, "label": label, "kind": kind}));
    }

    fn add_edge(&mut self, from: &str, to: &str) {
        if from.is_empty() || to.is_empty() || from == to || !self.node_seen.contains(from) || !self.node_seen.contains(to) {
            return;
        }
        let key = (from.to_string(), to.to_string());
        if self.edge_seen.contains(&key) {
            return;
        }
        self.edge_seen.insert(key);
        self.edges.push(json!({"source": from, "target": to}));
    }
}

fn build_ghidra_callgraph(functions: &[Value]) -> Value {
    let by_addr: std::collections::HashMap<&str, &Value> =
        functions.iter().filter_map(|function| function["address"].as_str().filter(|addr| !addr.is_empty()).map(|addr| (addr, function))).collect();
    let deepened: std::collections::HashSet<&str> = by_addr
        .iter()
        .filter(|(_, function)| non_empty_array(&function["callers"]) || non_empty_array(&function["callees"]))
        .map(|(addr, _)| *addr)
        .collect();

    let mut graph = GhidraGraphBuilder {
        by_addr,
        deepened,
        nodes: Vec::new(),
        node_seen: std::collections::HashSet::new(),
        edges: Vec::new(),
        edge_seen: std::collections::HashSet::new(),
        truncated: false,
    };

    for function in functions {
        let Some(address) = function["address"].as_str().filter(|addr| !addr.is_empty()) else { continue };
        if !graph.deepened.contains(address) {
            continue;
        }
        graph.add_node(address, function["name"].as_str().unwrap_or(""));
        for caller in function["callers"].as_array().into_iter().flatten() {
            let addr = caller["addr"].as_str().unwrap_or("");
            graph.add_node(addr, caller["name"].as_str().unwrap_or(""));
            graph.add_edge(addr, address);
        }
        for callee in function["callees"].as_array().into_iter().flatten() {
            let addr = callee["addr"].as_str().unwrap_or("");
            graph.add_node(addr, callee["name"].as_str().unwrap_or(""));
            graph.add_edge(address, addr);
        }
    }

    json!({"nodes": graph.nodes, "edges": graph.edges, "truncated": graph.truncated})
}

#[utoipa::path(
    get,
    path = "/api/v1/revdeck/{sha}",
    summary = "One RevDeck analysis run.",
    params(
        ("sha" = inline(contract::AnalysisSha), Path, description = "Payload/analysis subject id, lower-case hex."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// /api/v1/revdeck/{sha} — #1611 workstream E.8: revdeck-analysis-v1 had
/// no detail endpoint at all, so an unconfigured-worker error state (the
/// live audit's own example) rendered as a blank page rather than a
/// visible error. es_importer.rs wraps the raw revdeck output (itself
/// `{exit_status, revdeck: {...}, sha256, ...}`) one level deeper under
/// the source label, doc id `revdeck:{sha256}` (es_importer.rs's doc_id);
/// same nesting attacker_identity.rs's revdeck_verdict already reads.
pub async fn revdeck_run(
    State(state): State<AppState>,
    Path(sha): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let sha = crate::payload_paths::canonical_key(&sha);
    let doc = state
        .es
        .get_doc("revdeck-analysis-v1", &format!("revdeck:{sha}"))
        .await
        .map_err(bad_gateway)?
        .ok_or((StatusCode::NOT_FOUND, "not found".to_string()))?;
    Ok(Json(doc["revdeck"].clone()))
}

#[utoipa::path(
    get,
    path = "/api/v1/cape/{sha}",
    summary = "One CAPE analysis run.",
    params(
        ("sha" = inline(contract::AnalysisSha), Path, description = "Payload/analysis subject id, lower-case hex."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// /api/v1/cape/{sha} — one CAPE detonation result, ported from cape.go's
/// capeData. `report` is CAPE's own raw report — tens of thousands of
/// API-call entries per traced process is normal — so it's never shipped
/// whole; only the bounded `report_summary` this handler reduces it to
/// crosses the wire (mirrors cape.go's own capeReportSummary). The full
/// report stays in Elasticsearch for anyone who needs it, same posture
/// Go's page takes ("too large for this page" — Go links to the raw-JSON
/// API route instead).
pub async fn cape_run(
    State(state): State<AppState>,
    Path(sha): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let sha = crate::payload_paths::canonical_key(&sha);
    let doc = state
        .es
        .get_doc("cape-analysis-v1", &format!("cape:{sha}"))
        .await
        .map_err(bad_gateway)?
        .ok_or((StatusCode::NOT_FOUND, "not found".to_string()))?;
    let mut result = doc["cape"].clone();
    let summary = summarize_cape_report(&result["report"]);
    if let Some(object) = result.as_object_mut() {
        object.remove("report");
    }
    result["report_summary"] = summary;
    Ok(Json(result))
}

#[utoipa::path(
    get,
    path = "/api/v1/cape/{sha}/raw",
    summary = "The raw CAPE report JSON for one run.",
    params(
        ("sha" = inline(contract::AnalysisSha), Path, description = "Payload/analysis subject id, lower-case hex."),
    ),
    responses(
        (status = 200, description = "The stored report, verbatim.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// /api/v1/cape/{sha}/raw — the untouched result, full report included.
/// A distinct route from cape_run above (not a query flag on it) so the
/// page's own fetch never accidentally pulls the full report in — this is
/// only ever reached by an explicit "download raw report" click.
pub async fn cape_raw(
    State(state): State<AppState>,
    Path(sha): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let sha = crate::payload_paths::canonical_key(&sha);
    let doc = state
        .es
        .get_doc("cape-analysis-v1", &format!("cape:{sha}"))
        .await
        .map_err(bad_gateway)?
        .ok_or((StatusCode::NOT_FOUND, "not found".to_string()))?;
    Ok(Json(doc["cape"].clone()))
}

#[utoipa::path(
    get,
    path = "/api/v1/github-analysis/{sha}",
    summary = "One GitHub analysis run.",
    params(
        ("sha" = inline(contract::AnalysisSha), Path, description = "Payload/analysis subject id, lower-case hex."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// /api/v1/github-analysis/{sha} — one publication result, ported from
/// github_analysis.go's githubAnalysisData. Adds two fields the producer
/// scripts never write, computed here the same way Go's dashboard layer
/// does: `requested_by` (looked up from the audit log — this tier has no
/// session of its own, so "who submitted this" only exists as an audit
/// trail) and `view_url` (a validated raw.githubusercontent.com link to
/// the rendered PDF report, when one genuinely exists).
pub async fn github_analysis_run(
    State(state): State<AppState>,
    Path(sha): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let sha = crate::payload_paths::canonical_key(&sha);
    let doc = state
        .es
        .get_doc("github-analysis-v1", &format!("github_analysis:{sha}"))
        .await
        .map_err(bad_gateway)?
        .ok_or((StatusCode::NOT_FOUND, "not found".to_string()))?;
    let mut result = doc["github_analysis"].clone();
    result["requested_by"] = json!(requester_for(&state, &sha));
    result["view_url"] = github_analysis_pdf_url(&result).map_or(Value::Null, |url| json!(url));
    Ok(Json(result))
}

/// Mirrors githubAnalysisRequester: the newest queued github_analysis.submit
/// audit entry for this hash, preferring the username over the bare
/// subject — same posture every other actor-attributed field in this
/// crate takes.
fn requester_for(state: &AppState, sha: &str) -> String {
    for event in state.audit.read(500) {
        if event["action"].as_str() != Some("github_analysis.submit") || event["result"].as_str() != Some("queued") {
            continue;
        }
        let first_field = event["fields"].as_array().and_then(|fields| fields.first()).and_then(Value::as_str);
        if !first_field.is_some_and(|field| field.eq_ignore_ascii_case(sha)) {
            continue;
        }
        let username = event["actor_username"].as_str().unwrap_or("");
        return if username.is_empty() { event["actor_subject"].as_str().unwrap_or("").to_string() } else { username.to_string() };
    }
    String::new()
}

/// Mirrors githubAnalysisPDFURL: report_commit (falling back to commit)
/// must be a real 40-hex-char sha, and report_pdf can't escape the
/// repository via ".." or an absolute path — both are producer-controlled
/// strings that become URL path segments, so validated the same way
/// resolve_payload_path treats a worker-written filename before it
/// becomes a filesystem path.
fn github_analysis_pdf_url(row: &Value) -> Option<String> {
    let commit = row["report_commit"]
        .as_str()
        .filter(|value| !value.is_empty())
        .or_else(|| row["commit"].as_str().filter(|value| !value.is_empty()))?;
    let report_pdf = row["report_pdf"].as_str().filter(|value| !value.is_empty())?;
    if !commit_re().is_match(commit) || report_pdf.contains("..") || report_pdf.starts_with('/') {
        return None;
    }
    Some(format!("https://raw.githubusercontent.com/Xore/honeypot/{commit}/{report_pdf}"))
}

fn commit_re() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"^[0-9a-f]{40}$").expect("static commit pattern"))
}

/// CAPE's `CAPE.payloads` is a list of objects (name, cape_type, sha256, plus
/// the dump's base64 `data`); the summary's contract, and the page that renders
/// it, take one line per payload. Rendering the objects crashed the CAPE tab.
fn cape_payload_lines(payloads: &Value) -> Vec<String> {
    payloads
        .as_array()
        .into_iter()
        .flatten()
        .map(|payload| match payload {
            Value::String(text) => text.clone(),
            _ => {
                let name = payload["name"].as_str().filter(|s| !s.is_empty()).unwrap_or("payload");
                let kind = payload["cape_type"].as_str().unwrap_or("");
                let sha: String = payload["sha256"].as_str().unwrap_or("").chars().take(12).collect();
                let detail: Vec<String> = [kind.to_string(), sha].into_iter().filter(|s| !s.is_empty()).collect();
                if detail.is_empty() {
                    name.to_string()
                } else {
                    format!("{name} ({})", detail.join(", "))
                }
            }
        })
        .collect()
}

/// `CAPE.configs` is a list of `{family: {key: value}}` extractions; the page
/// takes one flat string-to-string map.
pub(crate) fn cape_config_map(configs: &Value) -> Value {
    let mut flat = serde_json::Map::new();
    let text = |value: &Value| -> String {
        let rendered = match value {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        crate::canary_values::blank_now(&rendered).chars().take(500).collect()
    };
    match configs {
        Value::Object(map) => {
            for (key, value) in map {
                flat.insert(key.clone(), Value::String(text(value)));
            }
        }
        Value::Array(items) => {
            for item in items {
                for (family, body) in item.as_object().into_iter().flatten() {
                    match body {
                        Value::Object(fields) => {
                            for (key, value) in fields {
                                flat.insert(format!("{family}.{key}"), Value::String(text(value)));
                            }
                        }
                        other => {
                            flat.insert(family.clone(), Value::String(text(other)));
                        }
                    }
                }
            }
        }
        _ => {}
    }
    Value::Object(flat)
}

pub(crate) fn summarize_cape_report(report: &Value) -> Value {
    if !report.is_object() {
        return Value::Null;
    }
    let mut summary_keys: Vec<&String> = report["behavior"]["summary"].as_object().into_iter().flatten().map(|(key, _)| key).collect();
    summary_keys.sort();

    let processes: Vec<Value> = report["behavior"]["processes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|process| {
            let call_count = process["calls"].as_array().map_or(0, Vec::len);
            json!({
                "process_id": process["process_id"],
                "process_name": process["process_name"],
                "parent_id": process["parent_id"],
                "module_path": process["module_path"],
                "first_seen": process["first_seen"],
                "call_count": call_count,
            })
        })
        .collect();
    let total_calls: i64 = processes.iter().map(|process| process["call_count"].as_i64().unwrap_or(0)).sum();

    json!({
        "machine": report["info"]["machine"]["label"],
        "package": report["info"]["package"],
        "route": report["info"]["route"],
        "timeout": report["info"]["timeout"],
        "duration": report["info"]["duration"],
        "malscore": report["malscore"],
        "malstatus": report["malstatus"],
        "summary": report["behavior"]["summary"],
        "summary_keys": summary_keys,
        "processes": processes,
        "total_calls": total_calls,
        "payloads": cape_payload_lines(&report["CAPE"]["payloads"]),
        "configs": cape_config_map(&report["CAPE"]["configs"]),
        "debug_log": report["debug"]["log"],
        "debug_errors": report["debug"]["errors"],
    })
}

#[derive(Deserialize)]
pub struct GraphQuery {
    pub id: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/attackers-graph",
    summary = "The node/edge graph around one attacker entity.",
    params(
        ("id" = inline(Option<String>), Query, description = "Attacker entity id."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn attackers_graph(
    State(state): State<AppState>,
    Query(query): Query<GraphQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let entity = state
        .es
        .search_index(&["attackers-v1"], json!({"size": 1, "query": {"term": {"id": query.id}}}))
        .await
        .map_err(bad_gateway)?;
    let source = entity["hits"]["hits"]
        .as_array()
        .and_then(|hits| hits.first())
        .map(|hit| hit["_source"].clone())
        .ok_or((StatusCode::NOT_FOUND, "no such attacker entity".to_string()))?;
    let ips: Vec<&str> = source["ips"].as_array().into_iter().flatten().filter_map(|v| v.as_str()).collect();

    let hub_id = format!("hub:{}", query.id);
    let hub_label: String = query.id.chars().take(8).collect();
    let mut nodes = vec![json!({"id": hub_id, "label": hub_label, "kind": "hub"})];
    let mut edges = Vec::new();
    let (spokes, overflow) = if ips.len() > GRAPH_MAX_NODES {
        (&ips[..GRAPH_MAX_NODES - 1], ips.len() - (GRAPH_MAX_NODES - 1))
    } else {
        (&ips[..], 0)
    };
    for ip in spokes {
        nodes.push(json!({"id": ip, "label": ip, "kind": "spoke"}));
        edges.push(json!({"source": hub_id, "target": ip}));
    }
    if overflow > 0 {
        let overflow_id = format!("overflow:{}", query.id);
        nodes.push(json!({"id": overflow_id, "label": format!("+{overflow}"), "kind": "overflow"}));
        edges.push(json!({"source": hub_id, "target": overflow_id}));
    }
    Ok(Json(json!({"nodes": nodes, "edges": edges})))
}

#[derive(Deserialize)]
pub struct VectorsQuery {
    /// One sensor, or several joined by commas (dash#525).
    pub sensor: String,
    /// `all`, or a duration such as `24h` or `7d`. `from`/`to` replace it.
    /// None of the three reads the last 24 hours, as the panel always did.
    #[serde(default)]
    pub since: Option<String>,
    /// RFC 3339, inclusive.
    #[serde(default)]
    pub from: Option<String>,
    /// RFC 3339, inclusive.
    #[serde(default)]
    pub to: Option<String>,
}

/// Most sensors one attack-vectors read takes: the fleet has about thirty.
const MAX_VECTOR_SENSORS: usize = 64;
/// Ports and protocols per answer, the panel's top rows.
const VECTOR_ROWS: usize = 12;

/// The sensors a `sensor` parameter names: trimmed, de-duplicated, in the
/// order given. Refused when it names none, more than the cap, or one of
/// the sensors that ship to their own index families (suricata and
/// portbridge would read as a silent empty here, the Go handler's rule).
fn vector_sensors(raw: &str) -> Result<Vec<String>, String> {
    let mut sensors: Vec<String> = Vec::new();
    for name in raw.split(',').map(str::trim).filter(|name| !name.is_empty()) {
        if name == "suricata" || name == "portbridge" {
            return Err(format!("{name} has no attack vectors here: it ships to its own index family"));
        }
        if !sensors.iter().any(|known| known == name) {
            sensors.push(name.to_string());
        }
    }
    if sensors.is_empty() {
        return Err("a specific sensor is required".into());
    }
    if sensors.len() > MAX_VECTOR_SENSORS {
        return Err(format!("at most {MAX_VECTOR_SENSORS} sensors per read"));
    }
    Ok(sensors)
}

/// One aggregation over the selected sensors and window: the top ports and
/// protocols across all of them, each split by sensor so the panel can say
/// which sensor contributed what. `window` is the `@timestamp` range clause,
/// None for All time.
fn vectors_body(sensors: &[String], window: Option<Value>) -> Value {
    let mut filter = vec![json!({"terms": {"event.sensor": sensors}})];
    filter.extend(window);
    let by_sensor = json!({"by_sensor": {"terms": {"field": "event.sensor", "size": sensors.len()}}});
    json!({
        "size": 0,
        "track_total_hits": true,
        // #2145: probe docs carry the queried sensor name plus
        // destination.port/network.protocol, so without this clause the
        // fleet's healthchecks inflate the attack-vectors panel.
        "query": {"bool": {"filter": filter, "must_not": [crate::es::internal_probe_exclusion()]}},
        "aggs": {
            "ports": {"terms": {"field": "destination.port", "size": VECTOR_ROWS}, "aggs": by_sensor.clone()},
            "protocols": {"terms": {"field": "network.protocol", "size": VECTOR_ROWS}, "aggs": by_sensor}
        }
    })
}

/// A terms bucket's key as text: ports are numbers, protocols strings.
fn bucket_key(bucket: &Value) -> Option<String> {
    bucket["key"].as_str().map(String::from).or_else(|| bucket["key"].as_i64().map(|n| n.to_string()))
}

/// The rows of one aggregation: each key's count across the selection, the
/// event-explorer drill-down for it, and its count on each sensor (busiest
/// first, sensors that saw none left out) with that sensor's own drill-down.
fn vector_rows(result: &Value, agg: &str, link_key: &str, sensors: &[String]) -> Vec<Value> {
    let all = sensors.join(",");
    result["aggregations"][agg]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|bucket| {
            let key = bucket_key(bucket)?;
            let by_sensor: Vec<Value> = bucket["by_sensor"]["buckets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|split| {
                    let sensor = bucket_key(split)?;
                    Some(json!({
                        "sensor": sensor,
                        "count": split["doc_count"],
                        "link": format!("/events?sensor={sensor}&{link_key}={key}"),
                    }))
                })
                .collect();
            Some(json!({
                "key": key,
                "count": bucket["doc_count"],
                "link": format!("/events?sensor={all}&{link_key}={key}"),
                "by_sensor": by_sensor,
            }))
        })
        .collect()
}

#[utoipa::path(
    get,
    path = "/api/v1/attack-vectors",
    summary = "Attack vectors across one or more sensors.",
    params(
        ("sensor" = inline(Option<String>), Query, description = "One sensor, or several joined by commas (at most 64). The top 12 ports and protocols are counted across all of them, and each row carries its count per sensor in `by_sensor`. Empty, suricata and portbridge are all rejected: those ship to their own index families."),
        ("since" = inline(Option<String>), Query, description = "`all`, or a duration such as `24h` or `7d`. Without `since`, `from` and `to` the window is the last 24 hours."),
        ("from" = inline(Option<String>), Query, description = "Window start, RFC 3339, inclusive. Replaces `since`."),
        ("to" = inline(Option<String>), Query, description = "Window end, RFC 3339, inclusive. Replaces `since`."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn attack_vectors(
    State(state): State<AppState>,
    Query(query): Query<VectorsQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let sensors = vector_sensors(&query.sensor).map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let windowed = [&query.since, &query.from, &query.to].iter().any(|value| value.as_deref().is_some_and(|text| !text.is_empty()));
    let window = if windowed {
        crate::store_window::window_clause("@timestamp", query.since.as_deref(), query.from.as_deref(), query.to.as_deref())
            .map_err(|message| (StatusCode::BAD_REQUEST, message))?
    } else {
        Some(json!({"range": {"@timestamp": {"gte": "now-24h"}}}))
    };
    let result = state
        .es
        .search_index(&["honeypot-v2-*"], vectors_body(&sensors, window))
        .await
        .map_err(bad_gateway)?;
    Ok(Json(json!({
        // The one sensor as before, or the selection joined by commas.
        "sensor": sensors.join(","),
        "sensors": sensors,
        "total": result["hits"]["total"]["value"].as_u64().unwrap_or(0),
        "ports": vector_rows(&result, "ports", "port", &sensors),
        "protocols": vector_rows(&result, "protocols", "proto", &sensors),
    })))
}

#[derive(Deserialize)]
pub struct MlAckBody {
    /// The anomaly document's _id (surfaced as _doc_id on store rows).
    pub key: String,
    pub ack: bool,
    #[serde(default)]
    pub actor: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/ml-anomalies/ack",
    summary = "Acknowledge one ML anomaly.",
    request_body(content = inline(serde_json::Value), description = "Deserialized by the handler into `MlAckBody`. The shape is left open here on purpose -- see the module doc."),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "Well-formed but unprocessable. Two causes, both text/plain: the Json<T> extractor refused the body before the handler ran, or the route's own domain check rejected the reference it was asked to resolve (the reports store answers this for an unresolvable scope or an unexpected storage failure).", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn ml_anomaly_ack(
    State(state): State<AppState>,
    binding: ActorBinding,
    Json(mut body): Json<MlAckBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    body.actor = binding.bind("actor", ActorField::Username, &body.actor)?;
    if body.key.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "missing anomaly key".into()));
    }
    let record = write_ml_ack(&state, &body.key, body.ack, &body.actor)
        .await
        .map_err(bad_gateway)?;
    Ok(Json(record))
}

/// The one ack-record write path (#913 record shape), shared by the
/// single-row ack above and ack-all below so both write identical records.
async fn write_ml_ack(state: &AppState, key: &str, ack: bool, actor: &str) -> anyhow::Result<Value> {
    let record = json!({
        "Key": key,
        "Acknowledged": ack,
        "AckedBy": actor,
        "AckedAt": chrono::Utc::now().to_rfc3339(),
    });
    state.es.index_doc(ML_ACK_INDEX, key, record.clone()).await?;
    Ok(record)
}

#[derive(Deserialize)]
pub struct MlAckAllBody {
    #[serde(default)]
    pub actor: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/ml-anomalies/stats",
    summary = "Ack statistics.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// Count open documents in the live population. An expired acknowledgment
/// cannot subtract a missing anomaly, and overlapping exclusions apply once.
pub async fn ml_anomaly_stats(State(state): State<AppState>) -> Result<Json<Value>, (StatusCode, String)> {
    let (stats, _) = ml_decisions(&state, &[]).await.map_err(bad_gateway)?;
    Ok(Json(stats))
}

fn ack_query(visible: &[&str]) -> Value {
    // post_filter narrows the ID stream only. The visible page also needs
    // Acknowledged=false records to show retractions correctly.
    let mut body = json!({
        "size": 10000, "track_total_hits": true, "_source": false, "sort": ["_doc"],
        "post_filter": {"term": {"Acknowledged": true}}
    });
    if !visible.is_empty() {
        body["aggs"] = json!({"visible": {
            "filter": {"ids": {"values": visible}},
            "aggs": {"rows": {"top_hits": {"size": visible.len(), "_source": true}}}
        }});
    }
    body
}

fn backlog_query(acked: &[String]) -> Value {
    let mut excluded = vec![json!({"terms": {"status": DISPOSITION_STATUSES}})];
    excluded.extend(acked.chunks(10000).map(|ids| json!({"ids": {"values": ids}})));
    json!({
        "size": 0, "track_total_hits": true,
        "aggs": {"open": {"filter": {"bool": {"must_not": excluded}}}}
    })
}

pub(crate) async fn ml_decisions(state: &AppState, visible: &[&str]) -> anyhow::Result<(Value, Value)> {
    use anyhow::Context;
    let (ids, aggs) = state.es.decision_ids(ML_ACK_INDEX, ack_query(visible)).await?;
    let mut acks = serde_json::Map::new();
    if !visible.is_empty() && !aggs.is_null() {
        let rows = &aggs["visible"];
        for hit in rows["rows"]["hits"]["hits"].as_array().context("missing visible acknowledgments")? {
            let id = hit["_id"].as_str().context("missing acknowledgment ID")?;
            anyhow::ensure!(visible.contains(&id) && hit["_source"]["Acknowledged"].is_boolean(), "invalid acknowledgment");
            acks.insert(id.to_owned(), hit["_source"].clone());
        }
        anyhow::ensure!(rows["doc_count"] == acks.len(), "incomplete visible acknowledgments");
    }
    let counts = state.es.search_index(&["ml-anomalies"], backlog_query(&ids)).await?;
    let total = crate::es::exact_total(&counts, &counts["hits"]["total"])?;
    let open = &counts["aggregations"]["open"]["doc_count"];
    // An index that has never been created has no shards or aggregations.
    let open = if counts["_shards"]["total"] == 0 && total == 0 {
        0
    } else {
        open.as_u64().filter(|n| *n <= total).context("invalid open anomaly count")?
    };
    Ok((json!({"total":total,"open":open}),Value::Object(acks)))
}

#[utoipa::path(
    post,
    path = "/api/v1/ml-anomalies/ack-all",
    summary = "Acknowledge every open ML anomaly.",
    request_body(content = inline(serde_json::Value), description = "Deserialized by the handler into `MlAckAllBody`. The shape is left open here on purpose -- see the module doc."),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "Well-formed but unprocessable. Two causes, both text/plain: the Json<T> extractor refused the body before the handler ran, or the route's own domain check rejected the reference it was asked to resolve (the reports store answers this for an unresolvable scope or an unexpected storage failure).", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// POST /api/v1/ml-anomalies/ack-all — #1566's bulk acknowledge, ported
/// from ml_anomaly_ack.go's serveMLAnomalyAckAll: every open anomaly
/// across the full index (not just the page the client has loaded),
/// through the same per-record write path as the single ack so one failed
/// write can't abort the rest. Returns {"changed": N}.
///
/// #2396: "open" is honored where the lifecycle actually lives now — a
/// document carrying an operator verdict from #1968 is not open no matter
/// what its sidecar says, so the bulk sweep never stamps Acknowledged=true
/// onto verdict-bearing documents (which both muddied seen-vs-judged
/// bookkeeping and inflated the acked denominator of the Open tile forever).
pub async fn ml_anomaly_ack_all(
    State(state): State<AppState>,
    binding: ActorBinding,
    Json(mut body): Json<MlAckAllBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    body.actor = binding.bind("actor", ActorField::Username, &body.actor)?;
    let anomalies = state
        .es
        .search_index(
            &["ml-anomalies"],
            json!({
                "size": 10000,
                "_source": false,
                "query": {"bool": {"must_not": [{"terms": {"status": DISPOSITION_STATUSES}}]}}
            }),
        )
        .await
        .map_err(bad_gateway)?;
    let acks = state
        .es
        .search_index(&[ML_ACK_INDEX], json!({"size": 10000, "query": {"match_all": {}}}))
        .await
        .map_err(bad_gateway)?;
    let acked: std::collections::HashSet<&str> = acks["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|hit| hit["_source"]["Acknowledged"].as_bool() == Some(true))
        .filter_map(|hit| hit["_id"].as_str())
        .collect();
    let mut changed = 0u64;
    for hit in anomalies["hits"]["hits"].as_array().into_iter().flatten() {
        let Some(id) = hit["_id"].as_str().filter(|id| !id.is_empty()) else { continue };
        if acked.contains(id) {
            continue;
        }
        if write_ml_ack(&state, id, true, &body.actor).await.is_ok() {
            changed += 1;
        }
    }
    Ok(Json(json!({"changed": changed})))
}

#[utoipa::path(
    get,
    path = "/api/v1/ml-anomalies/acks",
    summary = "The ack ledger.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// GET /api/v1/ml-anomalies/acks — key → ack record, merged client-side
/// into the anomalies list (mirrors refreshMLAnomalyAcks).
pub async fn ml_anomaly_acks(State(state): State<AppState>) -> Result<Json<Value>, (StatusCode, String)> {
    let result = state
        .es
        .search_index(&[ML_ACK_INDEX], json!({"size": 10000, "query": {"match_all": {}}}))
        .await
        .map_err(bad_gateway)?;
    let mut map = serde_json::Map::new();
    for hit in result["hits"]["hits"].as_array().into_iter().flatten() {
        if let Some(id) = hit["_id"].as_str() {
            map.insert(id.to_string(), hit["_source"].clone());
        }
    }
    Ok(Json(Value::Object(map)))
}

#[derive(Deserialize)]
pub struct MlDispositionBody {
    /// The anomaly document's _id (surfaced as _doc_id on store rows).
    pub key: String,
    /// Closed lifecycle set (#1968). `open` is assignable only as an
    /// explicit retraction — a mis-clicked verdict must be undoable, not
    /// half-survive beside its withdrawn status.
    pub status: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub actor: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/ml-anomalies/disposition",
    summary = "Record an analyst disposition for anomalies.",
    request_body(content = inline(serde_json::Value), description = "Deserialized by the handler into `MlDispositionBody`. The shape is left open here on purpose -- see the module doc."),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "Well-formed but unprocessable. Two causes, both text/plain: the Json<T> extractor refused the body before the handler ran, or the route's own domain check rejected the reference it was asked to resolve (the reports store answers this for an unresolvable scope or an unexpected storage failure).", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// POST /api/v1/ml-anomalies/disposition — #1968's operator verdict, written
/// ONTO the ml-anomalies document itself so the labelled corpus #1794/#1797
/// feed on lives beside the score it judges. Deliberately an `_update`
/// partial (`update_doc`, retry-on-conflict), never a whole-document index:
/// the worker owns every other field and rewrites them wholesale on replay,
/// preserving only the disposition_* fields it reads back first. The legacy
/// ack sidecar index keeps working unchanged alongside this.
pub async fn ml_anomaly_disposition(
    State(state): State<AppState>,
    binding: ActorBinding,
    Json(mut body): Json<MlDispositionBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    body.actor = binding.bind("actor", ActorField::Username, &body.actor)?;
    if body.key.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "missing anomaly key".into()));
    }
    match body.status.as_str() {
        "open" | "false_positive" | "true_positive" | "benign_known" => {}
        other => return Err((StatusCode::BAD_REQUEST, format!("invalid status: {other}"))),
    }
    let doc = if body.status == "open" {
        // Retraction nulls the metadata out (ES keeps explicit nulls, which
        // the worker's read-back then treats as unset) instead of leaving a
        // stale reason and actor beside a withdrawn verdict.
        json!({
            "status": "open",
            "disposition_reason": serde_json::Value::Null,
            "disposition_by": serde_json::Value::Null,
            "disposed_at": serde_json::Value::Null,
        })
    } else {
        json!({
            "status": body.status,
            "disposition_reason": body.reason,
            "disposition_by": body.actor,
            "disposed_at": chrono::Utc::now().to_rfc3339(),
        })
    };
    state
        .es
        .update_doc("ml-anomalies", &body.key, doc)
        .await
        .map_err(bad_gateway)?;
    Ok(Json(json!({
        "key": body.key,
        "status": body.status,
        "disposed_at": chrono::Utc::now().to_rfc3339(),
    })))
}

#[cfg(test)]
mod sandbox_key_tests {
    use super::{cape_config_map, cape_payload_lines, sandbox_sha_key};

    #[test]
    fn a_payload_sha256_is_a_hash_key() {
        let sha = "12013662C71DA69DE977C04CD7021F13A70CF7BED4CA6C82ACBC100464D4B0EF";
        assert_eq!(sandbox_sha_key(sha).as_deref(), Some(sha.to_ascii_lowercase().as_str()));
    }

    #[test]
    fn a_job_id_is_not_a_hash_key() {
        assert_eq!(sandbox_sha_key("linux-20261129T091556Z-12013662c71d"), None);
        assert_eq!(sandbox_sha_key("d41d8cd98f00b204e9800998ecf8427e"), None);
    }
    #[test]
    fn cape_summary_payloads_are_lines_and_configs_a_flat_map() {
        use serde_json::json;
        let lines = cape_payload_lines(&json!([
            {"name": "3208_dump", "cape_type": "PE image", "sha256": "0123456789abcdef0123", "data": "AAAA"},
            {"cape_type": "Unpacked"},
            "plain",
        ]));
        assert_eq!(lines, vec!["3208_dump (PE image, 0123456789ab)", "payload (Unpacked)", "plain"]);
        assert!(cape_payload_lines(&json!(null)).is_empty());

        let flat = cape_config_map(&json!([{"Emotet": {"c2": ["1.2.3.4"], "key": "k"}}, {"Other": "x"}]));
        assert_eq!(flat["Emotet.c2"], json!("[\"1.2.3.4\"]"));
        assert_eq!(flat["Emotet.key"], json!("k"));
        assert_eq!(flat["Other"], json!("x"));
        assert_eq!(cape_config_map(&json!({})), json!({}));
        assert_eq!(cape_config_map(&json!(null)), json!({}));
    }

}

#[cfg(test)]
mod attack_vector_tests {
    use super::{vector_rows, vector_sensors, vectors_body, MAX_VECTOR_SENSORS};
    use serde_json::json;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn one_sensor_or_a_comma_list_trimmed_and_deduplicated() {
        assert_eq!(vector_sensors("cowrie").unwrap(), names(&["cowrie"]));
        assert_eq!(vector_sensors(" cowrie , dionaea,,cowrie ").unwrap(), names(&["cowrie", "dionaea"]));
    }

    #[test]
    fn empty_own_index_families_and_too_many_are_refused() {
        assert!(vector_sensors("").is_err());
        assert!(vector_sensors(" , ").is_err());
        assert!(vector_sensors("cowrie,suricata").is_err());
        assert!(vector_sensors("portbridge").is_err());
        let many: Vec<String> = (0..=MAX_VECTOR_SENSORS).map(|n| format!("s{n}")).collect();
        assert!(vector_sensors(&many.join(",")).is_err());
        assert!(vector_sensors(&many[..MAX_VECTOR_SENSORS].join(",")).is_ok());
    }

    #[test]
    fn the_body_filters_on_the_set_and_window_and_splits_each_row_by_sensor() {
        let sensors = names(&["cowrie", "dionaea"]);
        let window = json!({"range": {"@timestamp": {"gte": "2026-12-01T00:00:00+00:00"}}});
        let body = vectors_body(&sensors, Some(window.clone()));
        let filter = body["query"]["bool"]["filter"].as_array().unwrap();
        assert_eq!(filter[0], json!({"terms": {"event.sensor": ["cowrie", "dionaea"]}}));
        assert_eq!(filter[1], window);
        assert!(body["query"]["bool"]["must_not"].as_array().is_some_and(|clauses| !clauses.is_empty()));
        for agg in ["ports", "protocols"] {
            assert_eq!(body["aggs"][agg]["terms"]["size"], json!(12));
            assert_eq!(body["aggs"][agg]["aggs"]["by_sensor"]["terms"], json!({"field": "event.sensor", "size": 2}));
        }
        // All time: no range clause at all.
        assert_eq!(vectors_body(&sensors, None)["query"]["bool"]["filter"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn rows_carry_the_total_and_each_sensors_share() {
        let sensors = names(&["cowrie", "dionaea"]);
        let result = json!({"aggregations": {"ports": {"buckets": [
            {"key": 22, "doc_count": 30, "by_sensor": {"buckets": [{"key": "cowrie", "doc_count": 25}, {"key": "dionaea", "doc_count": 5}]}},
            {"key": 445, "doc_count": 7, "by_sensor": {"buckets": [{"key": "dionaea", "doc_count": 7}]}}
        ]}}});
        let rows = vector_rows(&result, "ports", "port", &sensors);
        assert_eq!(rows[0]["key"], json!("22"));
        assert_eq!(rows[0]["count"], json!(30));
        assert_eq!(rows[0]["link"], json!("/events?sensor=cowrie,dionaea&port=22"));
        assert_eq!(rows[0]["by_sensor"], json!([
            {"sensor": "cowrie", "count": 25, "link": "/events?sensor=cowrie&port=22"},
            {"sensor": "dionaea", "count": 5, "link": "/events?sensor=dionaea&port=22"}
        ]));
        assert_eq!(rows[1]["by_sensor"].as_array().unwrap().len(), 1);
        assert!(vector_rows(&json!({}), "protocols", "proto", &sensors).is_empty());
    }
}

#[cfg(test)]
mod ml_tests;
