//! /api/v1/run-reports/{kind}/{id}/llm — the run report's local-LLM summary
//! with recommendations, and its Sigma rules (#4146).
//!
//! Both are jobs on the shared GPU queue (`gpu-job-queue`), drained by
//! analysis/ghidra/worker/gpu-queue-drain.py with report_llm.py, which runs
//! the model only when the card has headroom (#4055) and checks every Sigma
//! rule with the Sigma linter before it is offered. Nothing leaves the host:
//! the model is the local Ollama, the evidence is read here from
//! Elasticsearch and travels on the job document.
//!
//! * `POST .../llm/{task}` (task `summary` or `sigma`) queues the job. A job
//!   that is already queued or running for the same run and task is returned
//!   instead of a second one; a finished one is replaced (regenerate). It is a
//!   mutation, so the trust layer gives it to administrators only (#3857:
//!   viewers are read-only).
//! * `GET .../llm` reads both jobs back, with the drainer's `result`, so any
//!   signed-in reader of the report sees what an administrator generated.
//!   Share links (`trust::is_share_open`) never reach either route.
//!
//! The job id is derived from the task, kind and run, so the report finds its
//! jobs without a search, and the ref is the run's own key (a sandbox job id or
//! a CAPE SHA-256), which the GPU queue page links back to the report.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde_json::{json, Map, Value};

use crate::AppState;

const QUEUE_INDEX: &str = "gpu-job-queue";
pub const SUMMARY_JOB_TYPE: &str = "sandbox-report-summary";
pub const SIGMA_JOB_TYPE: &str = "sandbox-report-sigma";

/// docs/llm-benchmark.md section 10: the Rev·Deck pick (OrcaSAQ-2 27B, 64k
/// baked in, queue estimate 18,600 MiB) writes the summary; the rules pick
/// (Agentic-27B-V2, 16k, 15,800 MiB) writes the Sigma rules.
const DEFAULT_SUMMARY_MODEL: &str = "apiary/orcasaq-2-27b:64k";
const DEFAULT_SUMMARY_VRAM_MIB: i64 = 18600;
const DEFAULT_SIGMA_MODEL: &str = "apiary/agentic-27b-v2:iq4_xs";
const DEFAULT_SIGMA_VRAM_MIB: i64 = 15800;

/// Bounds on what the evidence may carry, so a job document stays small:
/// the drainer cuts it further to each model's context.
const MAX_ITEMS: usize = 150;
const MAX_CHARS: usize = 4000;
const MAX_DEPTH: usize = 10;

/// What one task runs on: its job type, model and VRAM estimate.
struct Task {
    job_type: &'static str,
    model: String,
    vram_mib: i64,
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

fn env_mib(name: &str, default: i64) -> i64 {
    std::env::var(name).ok().and_then(|v| v.trim().parse::<i64>().ok()).filter(|v| *v > 0).unwrap_or(default)
}

fn task(name: &str) -> Option<Task> {
    match name {
        "summary" => Some(Task {
            job_type: SUMMARY_JOB_TYPE,
            model: env_or("REPORT_SUMMARY_MODEL", DEFAULT_SUMMARY_MODEL),
            vram_mib: env_mib("REPORT_SUMMARY_ESTIMATED_VRAM_MIB", DEFAULT_SUMMARY_VRAM_MIB),
        }),
        "sigma" => Some(Task {
            job_type: SIGMA_JOB_TYPE,
            model: env_or("REPORT_SIGMA_MODEL", DEFAULT_SIGMA_MODEL),
            vram_mib: env_mib("REPORT_SIGMA_ESTIMATED_VRAM_MIB", DEFAULT_SIGMA_VRAM_MIB),
        }),
        _ => None,
    }
}

/// A run key: a sandbox job id (`linux-<stamp>-<sha12>`, `windows-...`) for
/// kind `sandbox`, a lower-case SHA-256 for kind `cape`.
pub(crate) fn valid_key(kind: &str, id: &str) -> bool {
    match kind {
        "cape" => id.len() == 64 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "sandbox" => {
            !id.is_empty()
                && id.len() <= 128
                && id.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
                && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
                // A 64-hex key is a payload, which /api/v1/sandbox/{job}
                // resolves to its newest run; a job must name the run itself.
                && !(id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        }
        _ => false,
    }
}

pub fn job_id(job_type: &str, kind: &str, id: &str) -> String {
    format!("{job_type}-{kind}-{id}")
}

/// Cuts lists and strings so a document of any size becomes a bounded one,
/// saying inline how much was left out.
fn trim(value: &Value, depth: usize) -> Value {
    match value {
        Value::Object(map) if depth >= MAX_DEPTH => Value::String(format!("({} fields nested too deep)", map.len())),
        Value::Object(map) => Value::Object(map.iter().map(|(k, v)| (k.clone(), trim(v, depth + 1))).collect()),
        Value::Array(items) => {
            let mut out: Vec<Value> = items.iter().take(MAX_ITEMS).map(|v| trim(v, depth + 1)).collect();
            if items.len() > MAX_ITEMS {
                out.push(Value::String(format!("({} more not shown)", items.len() - MAX_ITEMS)));
            }
            Value::Array(out)
        }
        Value::String(text) if text.chars().count() > MAX_CHARS => {
            let kept: String = text.chars().take(MAX_CHARS).collect();
            Value::String(format!("{kept} (+{} characters not shown)", text.chars().count() - MAX_CHARS))
        }
        other => other.clone(),
    }
}

fn remove_path(value: &mut Value, path: &[&str]) {
    let Some((last, parents)) = path.split_last() else { return };
    let mut cursor = value;
    for key in parents {
        match cursor.get_mut(*key) {
            Some(next) => cursor = next,
            None => return,
        }
    }
    if let Some(map) = cursor.as_object_mut() {
        map.remove(*last);
    }
}

/// A sandbox run's document without what says nothing about the sample: the
/// guest's state before the run, the hypervisor's own log, the recording and
/// live-view bookkeeping.
pub fn sandbox_evidence(doc: &Value) -> Value {
    let mut doc = doc.clone();
    for path in [
        &["_doc_id"][..],
        &["sandbox", "artifacts", "processes_before"],
        &["sandbox", "artifacts", "qemu_log"],
        &["sandbox", "sockets_before"],
        &["sandbox", "live_monitor"],
        &["sandbox", "recording"],
        &["sandbox", "screenshots"],
        &["sandbox", "run_options", "requested", "recording_expires_at"],
        &["sandbox", "run_options", "requested", "run_id"],
    ] {
        remove_path(&mut doc, path);
    }
    trim(&doc, 0)
}

fn pick(value: &Value, keys: &[&str]) -> Value {
    let mut out = Map::new();
    for key in keys {
        if !value[*key].is_null() {
            out.insert((*key).to_string(), value[*key].clone());
        }
    }
    Value::Object(out)
}

/// A CAPE run: CAPE's own verdict, the target, signatures, behaviour summary,
/// process tree and high-level events, network, dropped-file metadata and the
/// extracted configuration. Never the per-call API trace or memory dumps.
pub fn cape_evidence(cape: &Value) -> Value {
    let report = &cape["report"];
    let mut top = cape.clone();
    if let Some(map) = top.as_object_mut() {
        map.remove("report");
    }
    let mut target_file = report["target"]["file"].clone();
    if let Some(map) = target_file.as_object_mut() {
        for noisy in ["strings", "data", "pe", "dotnet", "lnk", "pdf", "office"] {
            map.remove(noisy);
        }
    }
    let signatures: Vec<Value> = report["signatures"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            let mut row = pick(s, &["name", "description", "severity", "categories", "families", "ttps", "confidence"]);
            let data: Vec<Value> = s["data"].as_array().into_iter().flatten().take(5).cloned().collect();
            row["data"] = Value::Array(data);
            row
        })
        .collect();
    let dropped: Vec<Value> = report["dropped"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|d| {
            let mut row = pick(d, &["name", "path", "guest_paths", "size", "type", "sha256", "md5"]);
            let yara: Vec<Value> = d["yara"].as_array().into_iter().flatten().map(|y| y["name"].clone()).collect();
            row["yara"] = Value::Array(yara);
            row
        })
        .collect();
    let network = pick(&report["network"], &["hosts", "domains", "dns", "http", "https_ex", "tcp", "udp", "smtp", "irc", "dead_hosts"]);
    let evidence = json!({
        "cape": top,
        "summary": crate::detail::summarize_cape_report(report),
        "info": report["info"],
        "malscore": report["malscore"],
        "malstatus": report["malstatus"],
        "target_file": target_file,
        "signatures": signatures,
        "ttps": report["ttps"],
        "network": network,
        "dropped": dropped,
        "process_tree": report["behavior"]["processtree"],
        "enhanced_events": report["behavior"]["enhanced"],
    });
    trim(&evidence, 0)
}

/// The job as the report shows it: everything but the payload (the evidence
/// the report already shows itself).
fn view(source: &Value) -> Value {
    let mut out = source.clone();
    if let Some(map) = out.as_object_mut() {
        map.remove("payload");
    }
    out
}

fn bad_gateway(error: anyhow::Error) -> (StatusCode, String) {
    (StatusCode::BAD_GATEWAY, error.to_string())
}

/// How many queued jobs are ahead of this one (the drainer takes the oldest first).
async fn queue_ahead(state: &AppState, requested_at: &str) -> Option<i64> {
    let body = json!({
        "size": 0,
        "track_total_hits": true,
        "query": {"bool": {"filter": [
            {"term": {"status.keyword": "queued"}},
            {"range": {"requested_at": {"lt": requested_at}}}
        ]}}
    });
    let result = state.es.search_index(&[QUEUE_INDEX], body).await.ok()?;
    result["hits"]["total"]["value"].as_i64()
}

/// The run's finished local-LLM outputs for its zip (APIARY#4560): the summary
/// text and the Sigma rules that passed the linter (title, rule), each only
/// when its job completed.
pub(crate) async fn stored_outputs(state: &AppState, kind: &str, id: &str) -> anyhow::Result<(Option<String>, Vec<(String, String)>)> {
    let done = |doc: &Option<Value>| doc.as_ref().filter(|d| d["status"].as_str() == Some("completed")).map(|d| d["result"].clone());
    let summary = state.es.get_doc(QUEUE_INDEX, &job_id(SUMMARY_JOB_TYPE, kind, id)).await?;
    let sigma = state.es.get_doc(QUEUE_INDEX, &job_id(SIGMA_JOB_TYPE, kind, id)).await?;
    let text = done(&summary).and_then(|r| r["summary"].as_str().map(str::to_string)).filter(|t| !t.trim().is_empty());
    let rules = done(&sigma)
        .and_then(|r| r["rules"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|rule| {
            let body = rule["rule"].as_str().filter(|b| !b.trim().is_empty())?;
            Some((rule["title"].as_str().unwrap_or("rule").to_string(), body.to_string()))
        })
        .collect();
    Ok((text, rules))
}

async fn job_view(state: &AppState, job_type: &str, kind: &str, id: &str) -> Result<Value, (StatusCode, String)> {
    let Some(source) = state.es.get_doc(QUEUE_INDEX, &job_id(job_type, kind, id)).await.map_err(bad_gateway)? else {
        return Ok(Value::Null);
    };
    let mut job = view(&source);
    if source["status"].as_str() == Some("queued") {
        if let Some(requested_at) = source["requested_at"].as_str() {
            job["queue_ahead"] = json!(queue_ahead(state, requested_at).await);
        }
    }
    Ok(job)
}

#[utoipa::path(
    get,
    path = "/api/v1/run-reports/{kind}/{id}/llm",
    summary = "The run report's local-LLM summary and Sigma rule jobs, with their results (#4146).",
    params(
        ("kind" = inline(String), Path, description = "sandbox (a sandbox job id) or cape (a CAPE SHA-256)."),
        ("id" = inline(String), Path, description = "The run's key."),
    ),
    responses(
        (status = 200, description = "`summary` and `sigma`: each the queue job (status, model, timings, `result`) or null when none was asked for.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn get(
    State(state): State<AppState>,
    Path((kind, id)): Path<(String, String)>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if !valid_key(&kind, &id) {
        return Err((StatusCode::NOT_FOUND, "no such run".into()));
    }
    let summary = job_view(&state, SUMMARY_JOB_TYPE, &kind, &id).await?;
    let sigma = job_view(&state, SIGMA_JOB_TYPE, &kind, &id).await?;
    Ok(Json(json!({"kind": kind, "id": id, "summary": summary, "sigma": sigma})))
}

/// The sandbox route and guest image a stored run really used, in the words the
/// prompt names (dash#548): never a fixed "Linux". The route follows the run's
/// platform (the Windows runner writes `Windows`), the image is its `guest_image`.
pub fn sandbox_route(doc: &Value) -> (&'static str, String) {
    let platform = doc["sandbox"]["platform"].as_str().or(doc["platform"].as_str()).unwrap_or("");
    let image = doc["sandbox"]["guest_image"].as_str().or(doc["guest_image"].as_str()).unwrap_or("").trim().to_string();
    if platform.to_ascii_lowercase().contains("windows") {
        ("windows-sandbox", image)
    } else {
        ("linux-sandbox", image)
    }
}

/// The run's evidence and the words that name it, read from its own index.
struct RunContext {
    evidence: Value,
    title: String,
    platform: String,
    route: String,
    image: String,
}

async fn run_evidence(state: &AppState, kind: &str, id: &str) -> Result<RunContext, (StatusCode, String)> {
    if kind == "cape" {
        let doc = state
            .es
            .get_doc("cape-analysis-v1", &format!("cape:{id}"))
            .await
            .map_err(bad_gateway)?
            .ok_or((StatusCode::NOT_FOUND, "no such run".to_string()))?;
        let cape = &doc["cape"];
        let name = cape["report"]["target"]["file"]["name"].as_str().unwrap_or("").to_string();
        let title = if name.is_empty() { format!("CAPE run of {}", &id[..12]) } else { format!("CAPE run of {name}") };
        let image = cape["report"]["info"]["machine"]["label"].as_str().unwrap_or("").to_string();
        return Ok(RunContext { evidence: cape_evidence(cape), title, platform: "Windows".into(), route: "cape".into(), image });
    }
    let result = state
        .es
        .search_index(
            &["sandbox-analysis-v1"],
            json!({"size": 1, "query": {"bool": {"should": [
                {"term": {"sandbox.job": id}},
                {"term": {"job": id}}
            ], "minimum_should_match": 1}}}),
        )
        .await
        .map_err(bad_gateway)?;
    let doc = result["hits"]["hits"]
        .as_array()
        .and_then(|hits| hits.first())
        .map(|hit| hit["_source"].clone())
        .ok_or((StatusCode::NOT_FOUND, "no such run".to_string()))?;
    let platform = doc["sandbox"]["platform"].as_str().or(doc["platform"].as_str()).unwrap_or("").to_string();
    let name = doc["sandbox"]["capture_name"].as_str().unwrap_or("").to_string();
    let (route, image) = sandbox_route(&doc);
    let label = if route == "windows-sandbox" { "Windows sandbox" } else { "Linux sandbox" };
    let title = if name.is_empty() { format!("{label} run {id}") } else { format!("{label} run {id} of {name}") };
    Ok(RunContext { evidence: sandbox_evidence(&doc), title, platform, route: route.into(), image })
}

#[utoipa::path(
    post,
    path = "/api/v1/run-reports/{kind}/{id}/llm/{task}",
    summary = "Queue the run report's local-LLM summary or Sigma rules on the GPU queue (#4146).",
    params(
        ("kind" = inline(String), Path, description = "sandbox (a sandbox job id) or cape (a CAPE SHA-256)."),
        ("id" = inline(String), Path, description = "The run's key."),
        ("task" = inline(String), Path, description = "summary or sigma."),
    ),
    responses(
        (status = 200, description = "The queued job; `reused` is true when one was already queued or running.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn request(
    State(state): State<AppState>,
    Path((kind, id, task_name)): Path<(String, String, String)>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let Some(task) = task(&task_name) else {
        return Err((StatusCode::NOT_FOUND, "unknown task: summary or sigma".into()));
    };
    if !valid_key(&kind, &id) {
        return Err((StatusCode::NOT_FOUND, "no such run".into()));
    }
    let doc_id = job_id(task.job_type, &kind, &id);
    if let Some(existing) = state.es.get_doc(QUEUE_INDEX, &doc_id).await.map_err(bad_gateway)? {
        if matches!(existing["status"].as_str(), Some("queued" | "running")) {
            return Ok(Json(json!({"reused": true, "job": view(&existing)})));
        }
    }
    let RunContext { evidence, title, platform, route, image } = run_evidence(&state, &kind, &id).await?;
    let doc = json!({
        "job_id": doc_id,
        "job_type": task.job_type,
        "ref": id,
        "model": task.model,
        "estimated_vram_mib": task.vram_mib,
        "status": "queued",
        "requested_at": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "started_at": null,
        "finished_at": null,
        "abort_requested": false,
        "error": null,
        "attempts": 0,
        "result": null,
        "payload": {"kind": kind, "id": id, "title": title, "platform": platform, "route": route, "image": image, "evidence": evidence},
    });
    state.es.index_doc(QUEUE_INDEX, &doc_id, doc.clone()).await.map_err(bad_gateway)?;
    Ok(Json(json!({"reused": false, "job": view(&doc)})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_checked_per_kind() {
        let sha = "83fbc9b1d450bdf9f0ab2de2adff1faf74824189fbf4f73ef887769e29fe59eb";
        assert!(valid_key("cape", sha));
        assert!(!valid_key("cape", &sha.to_uppercase()));
        assert!(!valid_key("cape", "windows-20261205T221343-83fbc9b1d450"));
        assert!(valid_key("sandbox", "windows-20261205T221343-83fbc9b1d450"));
        assert!(valid_key("sandbox", "linux-20261129T090448Z-cbe0b83cb4a0"));
        assert!(!valid_key("sandbox", sha), "a payload hash is not a run");
        assert!(!valid_key("sandbox", "../etc"));
        assert!(!valid_key("sandbox", "a/b"));
        assert!(!valid_key("other", "x"));
    }

    #[test]
    fn tasks_have_the_benchmark_picks() {
        let summary = task("summary").expect("summary");
        assert_eq!(summary.job_type, "sandbox-report-summary");
        let sigma = task("sigma").expect("sigma");
        assert_eq!(sigma.job_type, "sandbox-report-sigma");
        assert!(task("yara").is_none());
        assert_eq!(job_id(sigma.job_type, "sandbox", "linux-1"), "sandbox-report-sigma-sandbox-linux-1");
    }

    #[test]
    fn the_prompt_names_the_route_and_image_the_run_used() {
        let windows = json!({"sandbox": {"platform": "Windows", "guest_image": "win11"}});
        assert_eq!(sandbox_route(&windows), ("windows-sandbox", "win11".to_string()));
        let linux = json!({"sandbox": {"platform": "Linux", "guest_image": null}});
        assert_eq!(sandbox_route(&linux), ("linux-sandbox", String::new()));
        let old = json!({"platform": "windows server", "guest_image": "server2025"});
        assert_eq!(sandbox_route(&old), ("windows-sandbox", "server2025".to_string()));
    }

    #[test]
    fn evidence_drops_the_noise_and_bounds_the_rest() {
        let long: String = "x".repeat(MAX_CHARS + 10);
        let doc = json!({
            "_doc_id": "sandbox:linux-1",
            "risk_level": "low",
            "sandbox": {
                "artifacts": {"processes_before": [1, 2], "qemu_log": "boot", "console_log": long},
                "sockets_before": [1],
                "process_tree": (0..400).collect::<Vec<i32>>(),
                "run_options": {"requested": {"run_id": "run_1", "browser": "edge"}}
            }
        });
        let evidence = sandbox_evidence(&doc);
        assert!(evidence.get("_doc_id").is_none());
        assert!(evidence["sandbox"]["artifacts"].get("processes_before").is_none());
        assert!(evidence["sandbox"]["artifacts"].get("qemu_log").is_none());
        assert!(evidence["sandbox"].get("sockets_before").is_none());
        assert!(evidence["sandbox"]["run_options"]["requested"].get("run_id").is_none());
        assert_eq!(evidence["sandbox"]["run_options"]["requested"]["browser"], "edge");
        assert_eq!(evidence["risk_level"], "low");
        let tree = evidence["sandbox"]["process_tree"].as_array().expect("tree");
        assert_eq!(tree.len(), MAX_ITEMS + 1);
        assert_eq!(tree[MAX_ITEMS], "(250 more not shown)");
        assert!(evidence["sandbox"]["artifacts"]["console_log"].as_str().expect("log").ends_with("(+10 characters not shown)"));
    }

    #[test]
    fn cape_evidence_keeps_the_verdict_and_leaves_out_the_api_trace() {
        let cape = json!({
            "sha256": "ab",
            "score": 6,
            "report": {
                "malscore": 6.5,
                "malstatus": "Malicious",
                "target": {"file": {"name": "a.exe", "strings": ["s"], "sha256": "ab"}},
                "signatures": [{"name": "persistence_autorun", "severity": 3, "data": (0..20).collect::<Vec<i32>>(), "new": 1}],
                "network": {"hosts": ["1.2.3.4"], "pcap_sha256": "x"},
                "dropped": [{"name": "b.dll", "sha256": "cd", "data": "base64", "yara": [{"name": "r1", "strings": []}]}],
                "behavior": {"processes": [{"calls": [1, 2, 3]}], "processtree": [{"name": "a.exe"}], "summary": {"keys": ["k"]}}
            }
        });
        let evidence = cape_evidence(&cape);
        assert!(evidence["cape"].get("report").is_none());
        assert_eq!(evidence["malstatus"], "Malicious");
        assert!(evidence["target_file"].get("strings").is_none());
        assert_eq!(evidence["signatures"][0]["data"].as_array().map(Vec::len), Some(5));
        assert!(evidence["signatures"][0].get("new").is_none());
        assert_eq!(evidence["network"], json!({"hosts": ["1.2.3.4"]}));
        assert_eq!(evidence["dropped"][0]["yara"], json!(["r1"]));
        assert!(evidence["dropped"][0].get("data").is_none());
        assert_eq!(evidence["process_tree"][0]["name"], "a.exe");
        assert!(!evidence.to_string().contains("\"calls\""));
    }

    #[test]
    fn the_view_leaves_out_the_payload() {
        let shown = view(&json!({"status": "completed", "result": {"summary": "s"}, "payload": {"evidence": {}}}));
        assert!(shown.get("payload").is_none());
        assert_eq!(shown["result"]["summary"], "s");
    }
}
