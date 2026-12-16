//! The sandbox run viewer's shell (apiary-dashboard#612, step 1, 1a, 1b):
//! everything the viewer's header area shows for one sandbox analyzer of a
//! run, computed here so the dashboard only renders it.
//!
//! - `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}`: the header (the
//!   sample's name or the URL, its hashes, the guest system, the start and
//!   the run time), the verdict banner, the tags, the indicators link, the
//!   Download sample and Restart run actions, the tabs and the bottom panel's
//!   sections with their counts, the status line (the latest warning) and
//!   the Key findings panel (processes, signatures, network threats and
//!   ATT&CK techniques by class, each cell with the filter a click applies).
//! - `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/results`: the
//!   Results menu, each entry with its group, its state (ready, made on
//!   request, or not available with the reason) and its open or download
//!   address. Generating the reports themselves is APIARY#4560.
//!
//! The run is read like the run view (`workbench_es::view_run_in_scope`), and
//! its record is `sandbox-analysis-v1/_doc/sandbox:{job}`, the job the child
//! names. "Payload start" (`t0`) is the first process the capture tagged
//! `origin: sample`, else the run's start: until the capture records the
//! launch itself (dash#612 capture need 7) that is the closest the record
//! holds. Both routes are an administrator's read
//! (`trust::ADMIN_READ_ROUTES`), like the run's records.

use std::collections::{HashMap, HashSet};

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::display::{count, duration_ms, TimeDisplay};
use crate::trust::VerifiedActor;
use crate::workbench_domain::{WorkbenchChild, WorkbenchRun};
use crate::AppState;

const SANDBOX_INDEX: &str = "sandbox-analysis-v1";

#[derive(Deserialize, Default, Debug)]
pub struct ViewerQuery {
    #[serde(default)]
    pub tz: Option<String>,
}

pub(crate) type Failure = (StatusCode, Json<Value>);

pub(crate) fn error(status: StatusCode, message: impl Into<String>) -> Failure {
    (status, Json(json!({"error": message.into()})))
}

/// The run (in the caller's scope), its sandbox child and the child's
/// record (`None` before the importer stored it, or before the child
/// started a job).
pub(crate) async fn load(
    state: &AppState,
    headers: &HeaderMap,
    verified: Option<&VerifiedActor>,
    id: &str,
    analyzer_id: &str,
) -> Result<(WorkbenchRun, WorkbenchChild, Option<Value>), Failure> {
    let actor = crate::workbench_api::require_actor(headers)?;
    let scope = crate::workbench_api::run_list_scope(verified, &actor);
    let run = crate::workbench_es::view_run_in_scope(&state.es, id, scope)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "workbench record not found"))?;
    let child = run
        .children
        .iter()
        .find(|child| child.analyzer_id == analyzer_id && crate::payload_runs::SANDBOX_ANALYZERS.contains(&analyzer_id))
        .cloned()
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "no such sandbox analyzer in this run"))?;
    if child.job.is_empty() {
        return Ok((run, child, None));
    }
    let record = state
        .es
        .get_doc(SANDBOX_INDEX, &format!("sandbox:{}", child.job))
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .map(|doc| doc["sandbox"].clone())
        .filter(|sandbox| sandbox.is_object());
    Ok((run, child, record))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}",
    summary = "The sandbox run viewer's shell for one analyzer of a run (apiary-dashboard#612): header, verdict, tags, actions, tab and panel counts, the status line and the Key findings, every value written out.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run: linux-sandbox, windows-sandbox, windows-ghosts, cape or browser-check."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{run_id, analyzer_id, job, imported, notice, header: {name, kind_label, facts: [{label, value, code}]}, verdict: {level, label, description, score, detail, status}, tags: [{label, kind}], links: [{label, href}], actions: {download: {label, href, enabled, reason}, restart: {label, enabled, reason}}, tabs: [{id, label, title, count, count_text, note}], panel: [{id, label, tabs: [{id, label, title, count, count_text, note}]}], status_line: {tone, offset, process, text}, key_findings: {title, columns: [{id, label}], rows: [{id, label, note, cells: [{class, count, count_text, filter: {view, important} | null}]}]}, timeline: {resources: {state, text}, recording: {href, content_type, duration_text, start_text, label} | null, frames: [{index, offset_text, href, alt}], replay_text}}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, or no sandbox analyzer of that id in it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn viewer(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Query(q): Query<ViewerQuery>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (run, child, record) = load(&state, &headers, verified, &id, &analyzer_id).await?;
    let time = crate::preferences::time_display(&state, verified.map(|v| v.subject.as_str()), q.tz.as_deref()).await;
    // The Actions count is the Actions table's rows, page detections included.
    let webpages = crate::run_viewer_pages::read_webpages(&child).await.ok().flatten();
    Ok(Json(shell(&run, &child, record.as_ref(), webpages.as_ref(), &time)))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/results",
    summary = "The sandbox run viewer's Results menu for one analyzer of a run (apiary-dashboard#612, step 1b): each report and export with its group, its state and the reason when it is not available, and its open or download address.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{groups: [{id, label, entries: [{id, label, description, state, state_label, reason, href, download}]}]}`. `state` is `ready`, `on_request` (made by the local model when opened) or `unavailable` (with `reason`).", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, or no sandbox analyzer of that id in it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn results(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (_run, child, record) = load(&state, &headers, verified, &id, &analyzer_id).await?;
    Ok(Json(results_menu(&child, record.as_ref())))
}

// ---------------------------------------------------------------------------
// The record, read.

pub(crate) fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or("")
}

pub(crate) fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map(Vec::as_slice).unwrap_or(&[])
}

pub(crate) fn parse_time(iso: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(iso)
        .ok()
        .or_else(|| DateTime::parse_from_str(iso, "%Y-%m-%dT%H:%M:%S%.f%z").ok())
        .map(|at| at.with_timezone(&Utc))
}

fn is_url_run(run: &WorkbenchRun, sandbox: &Value) -> bool {
    run.url.is_some() || text(&sandbox["target"], "kind") == "url"
}

/// "Payload start": the first process the capture tagged as the sample's,
/// else the run's start.
pub fn payload_start(sandbox: &Value) -> Option<DateTime<Utc>> {
    list(sandbox, "process_tree")
        .iter()
        .filter(|p| text(p, "origin") == "sample")
        .filter_map(|p| parse_time(text(p, "started_at")))
        .min()
        .or_else(|| parse_time(text(sandbox, "started_at")))
}

/// A time as an offset from payload start: `BEFORE` for anything earlier,
/// else `+N ms`, the way the viewer's tables print it.
pub fn offset_text(t0: Option<DateTime<Utc>>, at: &str) -> String {
    match (t0, parse_time(at)) {
        (Some(t0), Some(at)) => {
            let ms = (at - t0).num_milliseconds();
            if ms < 0 {
                "BEFORE".into()
            } else {
                format!("+{} ms", count(ms as u64))
            }
        }
        _ => String::new(),
    }
}

/// The processes the payload started: the ones the capture tagged
/// `origin: sample` and every process they started, transitively (a child
/// started after its parent, so a reused PID does not pull in an older
/// process). A record without `origin` (the Linux desktop guest's traced
/// tree) is the sample's tree as a whole.
pub fn payload_processes(sandbox: &Value) -> Vec<&Value> {
    let tree = list(sandbox, "process_tree");
    if !tree.iter().any(|p| p.get("origin").is_some()) {
        return tree.iter().collect();
    }
    let mut ordered: Vec<&Value> = tree.iter().collect();
    ordered.sort_by_key(|p| parse_time(text(p, "started_at")));
    let mut started: HashMap<i64, Option<DateTime<Utc>>> = HashMap::new();
    let mut out = Vec::new();
    for process in ordered {
        let pid = process["pid"].as_i64().unwrap_or(-1);
        let at = parse_time(text(process, "started_at"));
        let child_of_payload = process["ppid"]
            .as_i64()
            .and_then(|ppid| started.get(&ppid))
            .is_some_and(|parent_at| match (parent_at, at) {
                (Some(parent), Some(at)) => at >= *parent,
                _ => true,
            });
        if text(process, "origin") == "sample" || child_of_payload {
            started.insert(pid, at);
            out.push(process);
        }
    }
    out
}

/// How many processes a `ps` listing after the run holds that the one
/// before it did not, by PID (the Android and older Linux runs, which keep
/// no process tree).
fn ps_added(sandbox: &Value) -> usize {
    let pids = |key: &str| -> HashSet<String> {
        let lines: Vec<&str> = list(&sandbox["artifacts"], key).iter().filter_map(Value::as_str).collect();
        let Some(header) = lines.first() else { return HashSet::new() };
        let Some(column) = header.split_whitespace().position(|word| word == "PID") else { return HashSet::new() };
        lines[1..].iter().filter_map(|line| line.split_whitespace().nth(column).map(str::to_string)).collect()
    };
    let before = pids("processes_before");
    pids("processes_after").difference(&before).count()
}

fn process_count(sandbox: &Value) -> (usize, &'static str) {
    if !list(sandbox, "process_tree").is_empty() {
        (payload_processes(sandbox).len(), "")
    } else {
        (
            ps_added(sandbox),
            "This run kept no process tree: the count is the processes running after it that were not running before it.",
        )
    }
}

fn severity_counts(sandbox: &Value) -> [u64; 3] {
    let by = &sandbox["ids"]["by_severity"];
    [by["1"].as_u64().unwrap_or(0), by["2"].as_u64().unwrap_or(0), by["3"].as_u64().unwrap_or(0)]
}

/// The ATT&CK techniques the run named (the record's and the scoped
/// behaviour's), each once.
pub(crate) fn techniques(sandbox: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for entry in list(sandbox, "techniques").iter().chain(list(&sandbox["behaviour"], "techniques")) {
        let id = entry.as_str().map(str::to_string).or_else(|| entry["id"].as_str().map(str::to_string)).unwrap_or_default();
        if !id.is_empty() && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The answer.

fn guest_label(image: &str) -> String {
    match image {
        "win11" => "Windows 11".into(),
        "win10" => "Windows 10".into(),
        "server2025" => "Windows Server 2025".into(),
        "ubuntu-desktop" => "Ubuntu desktop".into(),
        "debian-arm64" => "Debian (arm64)".into(),
        "android14" => "Android 14".into(),
        "" => "not recorded".into(),
        other => other.into(),
    }
}

/// The sandbox's own 0–100 scale. Older records omit run_status.
/// Only a JSON number from a completed run can support an assessment.
pub(crate) fn sandbox_assessment(sandbox: &Value) -> Option<(f64, &'static str)> {
    if !matches!(text(sandbox, "run_status"), "" | "completed") {
        return None;
    }
    let risk = sandbox["risk_score"].as_f64().filter(|n| (0.0..=100.0).contains(n))?;
    let level = if risk > 70.0 { "malicious" } else if risk > 40.0 { "suspicious" } else { "clean" };
    Some((risk, level))
}

pub(crate) fn verdict(sandbox: &Value, imported: bool) -> Value {
    if !imported {
        const DETAIL: &str = "The verdict is written when the sandbox stores the job's record.";
        return json!({"level": "unknown", "label": "No verdict yet", "description": DETAIL, "score": "", "detail": DETAIL, "status": "info"});
    }
    let status = text(sandbox, "run_status");
    if !status.is_empty() && status != "completed" {
        let reason = [text(sandbox, "failure_reason"), text(sandbox, "timeout_reason")].into_iter().find(|r| !r.is_empty()).unwrap_or("");
        let detail = if reason.is_empty() {
            format!("The run did not complete (run status {status}), so it has no verdict.")
        } else {
            format!("The run did not complete (run status {status}: {reason}), so it has no verdict.")
        };
        return json!({"level": "unknown", "label": "Run did not complete", "description": format!("no score · {detail}"), "score": "no score", "detail": detail, "status": "info"});
    }
    let Some((risk, level)) = sandbox_assessment(sandbox) else {
        const DETAIL: &str = "The sandbox supplied no valid risk score on its 0–100 scale. Review the recorded findings.";
        return json!({"level": "unknown", "label": "Assessment unavailable", "description": DETAIL, "score": "no score", "detail": DETAIL, "status": "info"});
    };
    let (label, status) = match level {
        "malicious" => ("Malicious activity", "error"),
        "suspicious" => ("Suspicious activity", "warning"),
        _ => ("No threats detected", "success"),
    };
    let risk_level = text(sandbox, "risk_level");
    let score = format!("Risk {risk} / 100");
    let detail = if risk_level.is_empty() { "Source: APIARY sandbox.".into() } else { format!("The sandbox rated the run's risk {risk_level}.") };
    json!({
        "level": level,
        "label": label,
        "description": if detail.is_empty() { score.clone() } else { format!("{score} · {detail}") },
        "score": score,
        "detail": detail,
        "status": status,
    })
}

fn header(run: &WorkbenchRun, sandbox: &Value, time: &TimeDisplay) -> Value {
    let url_run = is_url_run(run, sandbox);
    let target_url = run.url.as_ref().map(|u| u.url.clone()).unwrap_or_else(|| text(&sandbox["target"], "url").to_string());
    let run_name = text(&sandbox["run_options"]["applied"]["applied"], "run_name");
    let sha256 = [text(&sandbox["hashes"], "sha256"), text(sandbox, "sha256"), run.payload_sha256.as_str()]
        .into_iter()
        .find(|h| !h.is_empty())
        .unwrap_or("")
        .to_string();
    let name = if url_run && !target_url.is_empty() {
        target_url.clone()
    } else if !run_name.is_empty() {
        run_name.to_string()
    } else if !text(sandbox, "capture_name").is_empty() {
        text(sandbox, "capture_name").to_string()
    } else {
        sha256.chars().take(16).collect()
    };
    let fact = |label: &str, value: String, code: bool| json!({"label": label, "value": value, "code": code});
    let mut facts = Vec::new();
    if url_run {
        facts.push(fact("URL", target_url, true));
    } else {
        let md5 = text(&sandbox["hashes"], "md5");
        facts.push(fact("MD5", if md5.is_empty() { "not recorded".into() } else { md5.into() }, !md5.is_empty()));
        facts.push(fact("SHA-256", if sha256.is_empty() { "not recorded".into() } else { sha256 }, true));
        let label = text(&sandbox["classification"], "label");
        if !label.is_empty() {
            facts.push(fact("File type", label.into(), false));
        }
    }
    let platform = text(sandbox, "platform");
    let guest = guest_label(text(sandbox, "guest_image"));
    facts.push(fact(
        "Guest system",
        if platform.is_empty() || guest.to_lowercase().contains(&platform.to_lowercase()) { guest } else { format!("{guest} ({platform})") },
        false,
    ));
    let started = text(sandbox, "started_at");
    facts.push(fact("Started", if started.is_empty() { time.absolute(&run.created_at) } else { time.absolute(started) }, false));
    let duration = sandbox["duration_seconds"].as_f64().map(|s| duration_ms((s * 1000.0).round() as i64)).unwrap_or_else(|| "not recorded".into());
    facts.push(fact("Run time", duration, false));
    let network = text(sandbox, "network");
    if !network.is_empty() {
        facts.push(fact("Network", network.into(), false));
    }
    let control = text(sandbox, "control_mode");
    if !control.is_empty() {
        facts.push(fact("Control", control.into(), false));
    }
    json!({"name": name, "kind_label": if url_run { "URL" } else { "File" }, "facts": facts})
}

fn tags(sandbox: &Value) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let label = text(&sandbox["classification"], "label");
    if !label.is_empty() {
        out.push(json!({"label": label, "kind": "type"}));
    }
    for tag in list(&sandbox["behaviour"], "tags").iter().filter_map(Value::as_str) {
        out.push(json!({"label": tag, "kind": "behaviour"}));
    }
    for id in techniques(sandbox) {
        out.push(json!({"label": id, "kind": "technique"}));
    }
    out
}

fn tab(id: &str, label: &str, n: usize, note: &str) -> Value {
    json!({"id": id, "label": label, "title": format!("{label} ({})", count(n as u64)), "count": n, "count_text": count(n as u64), "note": note})
}

fn tabs(run: &WorkbenchRun, sandbox: &Value, webpages: Option<&Value>) -> Vec<Value> {
    let (processes, note) = process_count(sandbox);
    let url_run = is_url_run(run, sandbox);
    let pages = sandbox["webpages"]["pages"].as_u64().unwrap_or(0) as usize;
    let actions = crate::run_viewer_pages::behaviour_count(sandbox, webpages);
    vec![
        tab("processes", "Processes", processes, note),
        if url_run {
            tab("browser", "Browser data", pages, if pages == 0 { "The browser recorded no page for this run." } else { "" })
        } else {
            tab("browser", "Browser data", 0, "Browser data is recorded for URL runs.")
        },
        tab(
            "actions",
            "Actions",
            actions,
            if actions == 0 { "No behaviour found; per-process detections are not captured yet (dash#612 capture need 6)." } else { "" },
        ),
    ]
}

fn panel(_run: &WorkbenchRun, sandbox: &Value) -> Vec<Value> {
    use crate::run_viewer_network::tab_count;
    let http = tab_count("http", sandbox);
    let http_note = if http == 0 { "All HTTP requests are kept for runs on the TLS-intercepting route; other runs list the requests the IDS alerted on (dash#612 capture need 2)." } else { "" };
    let threats = tab_count("threats", sandbox);
    let debug = crate::run_viewer_records::debug_count(sandbox);
    vec![
        json!({"id": "network", "label": "Network", "tabs": [
            tab("http", "HTTP requests", http, http_note),
            tab("connections", "Connections", tab_count("connections", sandbox), ""),
            tab("dns", "DNS requests", tab_count("dns", sandbox), ""),
            tab("threats", "Network threats", threats, if text(&sandbox["ids"], "status").is_empty() { "The IDS did not run for this job." } else { "" }),
        ]}),
        json!({"id": "files", "label": "Files", "tabs": [
            tab("files", "File modifications", crate::run_viewer_records::files_count(sandbox), ""),
        ]}),
        json!({"id": "debug", "label": "Debug", "tabs": [
            tab("debug", "Debug output", debug, if debug == 0 { "The guest wrote no output for this run." } else { "" }),
        ]}),
    ]
}

/// The latest warning: the newest IDS alert of severity 1 or 2. The
/// process stays unnamed until alerts carry a PID (dash#612 capture need 17).
fn status_line(sandbox: &Value, t0: Option<DateTime<Utc>>) -> Value {
    let latest = list(&sandbox["ids"], "alerts")
        .iter()
        .filter(|a| a["alert"]["severity"].as_i64().is_some_and(|s| s <= 2))
        .max_by_key(|a| parse_time(text(a, "timestamp")));
    match latest {
        Some(alert) => {
            let flow = format!(
                "{}:{} → {}:{}",
                text(alert, "src_ip"),
                alert["src_port"].as_i64().unwrap_or(0),
                text(alert, "dest_ip"),
                alert["dest_port"].as_i64().unwrap_or(0)
            );
            json!({
                "tone": if alert["alert"]["severity"].as_i64() == Some(1) { "error" } else { "warning" },
                "offset": offset_text(t0, text(alert, "timestamp")),
                "process": "process not recorded for network alerts",
                "text": format!("{} ({}, {flow})", text(&alert["alert"], "signature"), text(&alert["alert"], "category")),
            })
        }
        None => json!({"tone": "info", "offset": "", "process": "", "text": "No warnings in this run."}),
    }
}

fn cell(class: &str, n: u64, filter: Option<Value>) -> Value {
    json!({"class": class, "count": n, "count_text": count(n), "filter": if n > 0 { filter.unwrap_or(Value::Null) } else { Value::Null }})
}

/// The Key findings matrix: each row's malicious, suspicious and key
/// counts, and the filter (the view and the "only important" switch) a
/// click on a non-zero cell applies.
fn key_findings(sandbox: &Value) -> Value {
    let (processes, _) = process_count(sandbox);
    let (malicious, suspicious) = crate::run_viewer_process_detail::verdict_counts(sandbox);
    let [high, medium, low] = severity_counts(sandbox);
    let techniques = techniques(sandbox).len() as u64;
    let filter = |view: &str, important: bool| Some(json!({"view": view, "important": important}));
    json!({
        "title": "Malicious and suspicious only",
        "columns": [
            {"id": "malicious", "label": "Malicious"},
            {"id": "suspicious", "label": "Suspicious"},
            {"id": "key", "label": "Key"},
        ],
        "rows": [
            {"id": "processes", "label": "Processes", "note": "Malicious and Suspicious count the processes whose score (from their own records) says so; Key counts the processes the payload started.", "cells": [
                cell("malicious", malicious, filter("processes", true)), cell("suspicious", suspicious, filter("processes", true)), cell("key", processes as u64, filter("processes", false)),
            ]},
            {"id": "signatures", "label": "Signatures", "note": "This sandbox produces no behaviour signature set yet.", "cells": [
                cell("malicious", 0, None), cell("suspicious", 0, None), cell("key", 0, None),
            ]},
            {"id": "threats", "label": "Network threats", "note": "IDS alerts by severity: 1 malicious, 2 suspicious, 3 key.", "cells": [
                cell("malicious", high, filter("threats", true)), cell("suspicious", medium, filter("threats", true)), cell("key", low, filter("threats", false)),
            ]},
            {"id": "mitre", "label": "MITRE ATT&CK", "note": if techniques == 0 { "The run named no ATT&CK technique." } else { "" }, "cells": [
                cell("malicious", 0, None), cell("suspicious", 0, None), cell("key", techniques, filter("actions", false)),
            ]},
        ],
    })
}

fn actions(run: &WorkbenchRun, child: &WorkbenchChild, sandbox: &Value) -> Value {
    let download = if is_url_run(run, sandbox) {
        json!({"label": "Download sample", "href": "", "enabled": false, "reason": "A URL run has no sample file."})
    } else if run.payload_sha256.is_empty() {
        json!({"label": "Download sample", "href": "", "enabled": false, "reason": "The run records no sample hash."})
    } else {
        json!({"label": "Download sample", "href": format!("/api/payload/{}/download", run.payload_sha256), "enabled": true, "reason": ""})
    };
    let retryable = child.retryable && child.attempts <= child.options.retry_limit;
    let reason = if retryable {
        String::new()
    } else if child.state == "unknown" {
        "Waiting for the sandbox worker to confirm the job state.".to_string()
    } else if matches!(child.state.as_str(), "queued" | "running" | "submitted") {
        "The run is still going.".to_string()
    } else if child.state == "completed" {
        "A completed run is not restarted: start a new run on the payload page.".to_string()
    } else {
        format!("This analyzer has used its {} attempts.", child.attempts)
    };
    json!({
        "download": download,
        "restart": {"label": "Restart run", "enabled": retryable, "reason": reason},
    })
}

/// The viewer's shell for one child. Pure.
pub fn shell(run: &WorkbenchRun, child: &WorkbenchChild, record: Option<&Value>, webpages: Option<&Value>, time: &TimeDisplay) -> Value {
    let empty = Value::Null;
    let imported = record.is_some();
    let sandbox = record.unwrap_or(&empty);
    let notice = match (child.job.is_empty(), imported) {
        (true, _) => "This analyzer has not started a sandbox job yet.",
        (false, false) => "The sandbox has not stored this job's record yet: it is written when the job ends.",
        (false, true) => "",
    };
    let t0 = payload_start(sandbox);
    let mut links = Vec::new();
    if !is_url_run(run, sandbox) && !run.payload_sha256.is_empty() {
        links.push(json!({"label": "Indicators", "href": format!("/payloads/{}/indicators", run.payload_sha256)}));
    }
    json!({
        "run_id": run.id,
        "analyzer_id": child.analyzer_id,
        "analyzer_label": child.display_name,
        "job": child.job,
        "imported": imported,
        "notice": notice,
        "header": header(run, sandbox, time),
        "verdict": verdict(sandbox, imported),
        "tags": tags(sandbox),
        "links": links,
        "actions": actions(run, child, sandbox),
        "tabs": tabs(run, sandbox, webpages),
        "panel": panel(run, sandbox),
        "status_line": status_line(sandbox, t0),
        "key_findings": key_findings(sandbox),
        "timeline": timeline(&run.id, &child.analyzer_id, sandbox, t0),
    })
}

fn duration_text(seconds: f64) -> String {
    let s = seconds.round() as u64;
    match (s / 60, s % 60) {
        (0, s) => format!("{s} s"),
        (m, 0) => format!("{m} min"),
        (m, s) => format!("{m} min {s} s"),
    }
}

/// The timeline and replay region (apiary-dashboard#612, step 6): CPU and
/// RAM over the run (not captured yet: capture need 3), the guest's screen
/// recording and the screenshot frames, each placed from payload start.
fn timeline(run_id: &str, analyzer: &str, sandbox: &Value, t0: Option<DateTime<Utc>>) -> Value {
    let run = crate::run_records::encode(run_id);
    let analyzer_enc = crate::run_records::encode(analyzer);
    let rec = &sandbox["recording"];
    let recording = if !text(rec, "file").is_empty() && text(rec, "error").is_empty() {
        let seconds = rec["seconds"].as_f64().unwrap_or(0.0);
        json!({
            "href": format!("/api/run-recording/{run}/{analyzer_enc}"),
            "content_type": text(rec, "content_type"),
            "duration_text": duration_text(seconds),
            "start_text": offset_text(t0, text(rec, "started_at")),
            "label": format!("The guest's screen, {} from {}", duration_text(seconds), offset_text(t0, text(rec, "started_at"))),
        })
    } else {
        Value::Null
    };
    let frames: Vec<Value> = list(&sandbox["screenshots"], "frames")
        .iter()
        .map(|frame| {
            let index = frame["index"].as_u64().unwrap_or(0);
            let at = offset_text(t0, text(frame, "at"));
            json!({
                "index": index,
                "offset_text": at,
                "href": format!("/api/run-artifact/{run}/{analyzer_enc}/shot-{index:02}"),
                "alt": format!("The guest's screen at {at}"),
            })
        })
        .collect();
    let parts: Vec<String> = [
        (!frames.is_empty()).then(|| if frames.len() == 1 { "1 screenshot".to_string() } else { format!("{} screenshots", crate::display::count(frames.len() as u64)) }),
        recording.is_object().then(|| format!("{} of screen recording", recording["duration_text"].as_str().unwrap_or(""))),
    ]
    .into_iter()
    .flatten()
    .collect();
    let replay_text = if parts.is_empty() {
        "This run kept no screen recording and no screenshot.".to_string()
    } else {
        format!("{}.", parts.join(", "))
    };
    json!({
        "resources": {
            "state": "not_captured",
            "text": "CPU and RAM over the run are not captured yet (dash#612 capture need 3).",
        },
        "recording": recording,
        "frames": frames,
        "replay_text": replay_text,
    })
}

fn entry(id: &str, label: &str, description: &str, state: &str, reason: &str, href: String, download: bool) -> Value {
    let state_label = match state {
        "ready" => "Ready",
        "on_request" => "Made on request",
        _ => "Not available",
    };
    json!({"id": id, "label": label, "description": description, "state": state, "state_label": state_label, "reason": reason, "href": href, "download": download})
}

/// The Results menu for one child. Pure. The report pages are the sandbox
/// job's (`/reports/sandbox/{job}`); what the backend does not generate yet
/// says so (APIARY#4560).
pub fn results_menu(child: &WorkbenchChild, record: Option<&Value>) -> Value {
    const LATER: &str = "Generated by the backend's report service (APIARY#4560), not available yet.";
    let job = child.job.as_str();
    let report = record.is_some() && !job.is_empty() && child.analyzer_id != "cape";
    let missing = if job.is_empty() {
        "This analyzer has not started a sandbox job yet."
    } else if child.analyzer_id == "cape" {
        "The CAPE run's results are on its own report page."
    } else {
        "The sandbox has not stored this job's record yet."
    };
    let area = |id: &str, label: &str, description: &str, state: &str| {
        if report {
            entry(id, label, description, state, "", format!("/reports/sandbox/{job}/area/{id}"), false)
        } else {
            entry(id, label, description, "unavailable", missing, String::new(), false)
        }
    };
    let later = |id: &str, label: &str, description: &str| entry(id, label, description, "unavailable", LATER, String::new(), false);
    let mut recommendations = area("summary", "AI recommendations", "Recommendations by the local model", "on_request");
    recommendations["id"] = json!("recommendations");
    const ZIP: &str = "The record, the AI output, every capture, the logs and the sample, with a manifest of SHA-256s; the sample and what it produced are encrypted with the password infected (APIARY#4560)";
    let zip = if report {
        entry("zip", "Download all data (zip)", ZIP, "ready", "", format!("/api/run-zip/sandbox/{job}"), true)
    } else {
        entry("zip", "Download all data (zip)", ZIP, "unavailable", missing, String::new(), true)
    };
    json!({"groups": [
        {"id": "quick", "label": "Quick analysis", "entries": [
            later("tier1", "Tier 1 report", "The short report for triage"),
            area("summary", "AI summary", "Summary by the local model", "on_request"),
            area("iocs", "IOCs", "Addresses, domains, URLs and hashes the run produced", "ready"),
            recommendations,
        ]},
        {"id": "deep", "label": "Deep investigation", "entries": [
            later("tier23", "Tier 2–3 report", "The full investigation report"),
            area("sigma", "AI Sigma rules", "Sigma rules by the local model", "on_request"),
            later("yara", "YARA rules", "YARA rules generated from the run"),
            area("graph", "Process graph", "The processes the payload started, as a graph", "ready"),
            area("config", "MalConf", "Malware configuration the extractor recovered", "ready"),
            area("attack", "ATT&CK matrix", "The techniques the run named", "ready"),
        ]},
        {"id": "formats", "label": "Other formats", "entries": [
            later("text", "Text report", "The report as plain text"),
            later("json", "JSON summary", "The run's summary as JSON"),
            later("stix", "STIX JSON", "A STIX 2.1 bundle"),
            later("graph_image", "Process graph (SVG/PNG)", "The process graph as an image"),
            later("misp", "MISP JSON", "A MISP event"),
            zip,
        ]},
    ]})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn windows() -> Value {
        json!({
            "started_at": "2026-12-11T02:52:27.889917+00:00",
            "duration_seconds": 357.619,
            "guest_image": "win11",
            "platform": "Windows",
            "run_status": "completed",
            "risk_level": "low",
            "risk_score": 5,
            "network": "isolated",
            "control_mode": "automatic",
            "hashes": {"md5": "", "sha256": "70ec"},
            "classification": {"label": "Windows executable"},
            "run_options": {"applied": {"applied": {"run_name": "70ec257976f345ab.dll"}}},
            "process_tree": [
                {"pid": 8888, "ppid": 1552, "origin": "sample", "image": "C:\\Windows\\System32\\rundll32.exe", "started_at": "2026-12-11T02:55:06.7249183Z"},
                {"pid": 952, "ppid": 8888, "origin": "sample", "image": "C:\\Windows\\SysWOW64\\rundll32.exe", "started_at": "2026-12-11T02:55:07.2364528Z"},
                {"pid": 4000, "ppid": 952, "origin": "baseline", "image": "C:\\Windows\\System32\\conhost.exe", "started_at": "2026-12-11T02:55:08Z"},
                {"pid": 6172, "ppid": 1016, "origin": "baseline", "image": "C:\\Windows\\System32\\smartscreen.exe", "started_at": "2026-12-11T02:54:49Z"},
                {"pid": 8888, "ppid": 4, "origin": "system", "image": "C:\\old.exe", "started_at": "2026-12-11T02:50:00Z"}
            ],
            "changed_files": ["create C:\\a.dll", "create C:\\b.txt"],
            "network_summary": {"connections": [{"dst": "10.10.10.1:443"}], "dns_queries": ["a.example", "b.example"]},
            "ids": {"status": "ok", "alerts_total": 3, "by_severity": {"2": 2, "3": 1}, "alerts": [
                {"timestamp": "2026-12-11T02:54:20.909234+0000", "src_ip": "10.10.10.2", "src_port": 49669, "dest_ip": "10.10.10.1", "dest_port": 80, "alert": {"severity": 3, "signature": "ET INFO Microsoft Connection Test", "category": "Misc activity"}},
                {"timestamp": "2026-12-11T02:56:00.000000+0000", "src_ip": "10.10.10.2", "src_port": 50000, "dest_ip": "10.10.10.1", "dest_port": 443, "alert": {"severity": 2, "signature": "ET POLICY Example", "category": "Potential Corporate Privacy Violation"}},
                {"timestamp": "2026-12-11T02:55:30.000000+0000", "src_ip": "10.10.10.2", "src_port": 50001, "dest_ip": "10.10.10.1", "dest_port": 443, "alert": {"severity": 2, "signature": "ET POLICY Older", "category": "Potential Corporate Privacy Violation"}}
            ]},
            "techniques": [],
            "behaviour": {"tags": [], "techniques": ["T1012"]},
            "stdout": "",
            "stderr": ""
        })
    }

    fn run(url: bool) -> WorkbenchRun {
        WorkbenchRun {
            id: "run_a".into(),
            payload_sha256: "70ec".into(),
            created_at: "2026-12-11T02:52:00Z".into(),
            url: if url { serde_json::from_value(json!({"url": "https://example.test/page", "mode": "open"})).ok() } else { None },
            ..Default::default()
        }
    }

    fn child(state: &str) -> WorkbenchChild {
        WorkbenchChild { analyzer_id: "windows-sandbox".into(), display_name: "Windows sandbox".into(), job: "windows-1".into(), state: state.into(), ..Default::default() }
    }

    #[test]
    fn the_tree_starts_at_the_payload_and_skips_a_reused_pid() {
        let w = windows();
        let pids: Vec<i64> = payload_processes(&w).iter().map(|p| p["pid"].as_i64().unwrap()).collect();
        assert_eq!(pids, [8888, 952, 4000]);
    }

    #[test]
    fn a_tree_without_origin_is_the_samples_tree() {
        let linux = json!({"process_tree": [{"pid": 1, "ppid": 0}, {"pid": 2, "ppid": 1}]});
        assert_eq!(payload_processes(&linux).len(), 2);
    }

    #[test]
    fn ps_listings_count_the_new_pids() {
        let android = json!({"artifacts": {
            "processes_before": ["  PID  PPID USER NAME", "    1     0 root init", "  200     1 root zygote"],
            "processes_after": ["  PID  PPID USER NAME", "    1     0 root init", "  200     1 root zygote", "  900   200 u0_a1 com.example"]
        }});
        assert_eq!(process_count(&android).0, 1);
    }

    #[test]
    fn offsets_are_relative_to_payload_start() {
        let w = windows();
        let t0 = payload_start(&w);
        assert_eq!(offset_text(t0, "2026-12-11T02:55:07.7249183Z"), "+1,000 ms");
        assert_eq!(offset_text(t0, "2026-12-11T02:54:20.909234+0000"), "BEFORE");
        assert_eq!(offset_text(t0, ""), "");
    }

    #[test]
    fn the_shell_writes_out_the_header_verdict_counts_and_findings() {
        let time = TimeDisplay::absolute_utc();
        let w = windows();
        let answer = shell(&run(false), &child("completed"), Some(&w), None, &time);
        assert_eq!(answer["imported"], true);
        assert_eq!(answer["header"]["name"], "70ec257976f345ab.dll");
        assert_eq!(answer["header"]["kind_label"], "File");
        let facts: HashMap<&str, &str> = answer["header"]["facts"].as_array().unwrap().iter().map(|f| (f["label"].as_str().unwrap(), f["value"].as_str().unwrap())).collect();
        assert_eq!(facts["MD5"], "not recorded");
        assert_eq!(facts["Guest system"], "Windows 11");
        assert_eq!(facts["Run time"], "5 m 57 s");
        assert_eq!(answer["verdict"]["label"], "No threats detected");
        assert_eq!(answer["verdict"]["score"], "Risk 5 / 100");
        assert_eq!(answer["verdict"]["description"], "Risk 5 / 100 · The sandbox rated the run's risk low.");
        assert_eq!(answer["tabs"][0]["title"], "Processes (3)");
        assert_eq!(answer["tabs"][0]["count"], 3);
        assert_eq!(answer["tabs"][2]["count"], 3);
        assert_eq!(answer["panel"][0]["tabs"][2]["count_text"], "2");
        assert_eq!(answer["panel"][0]["tabs"][3]["count"], 3);
        assert_eq!(answer["panel"][1]["tabs"][0]["count"], 2);
        assert_eq!(answer["status_line"]["text"], "ET POLICY Example (Potential Corporate Privacy Violation, 10.10.10.2:50000 → 10.10.10.1:443)");
        assert_eq!(answer["status_line"]["offset"], "+53,275 ms");
        let threats = &answer["key_findings"]["rows"][2]["cells"];
        assert_eq!(threats[0]["count"], 0);
        assert_eq!(threats[0]["filter"], Value::Null);
        assert_eq!(threats[1]["count"], 2);
        assert_eq!(threats[1]["filter"], json!({"view": "threats", "important": true}));
        assert_eq!(answer["actions"]["download"]["href"], "/api/payload/70ec/download");
        assert_eq!(answer["actions"]["restart"]["enabled"], false);
        assert_eq!(answer["links"][0]["href"], "/payloads/70ec/indicators");
        assert!(answer["tags"].as_array().unwrap().iter().any(|t| t["label"] == "T1012"));
    }

    #[test]
    fn a_url_run_names_the_url_and_has_no_sample() {
        let time = TimeDisplay::absolute_utc();
        let mut w = windows();
        w["target"] = json!({"kind": "url", "url": "https://example.test/page"});
        w["webpages"] = json!({"pages": 1, "requests": 312});
        w["netgw"] = json!({"mitm": {"flow_count": 312, "flows": [{"kind": "http", "url": "https://example.test/page"}]}});
        let answer = shell(&run(true), &child("completed"), Some(&w), None, &time);
        assert_eq!(answer["header"]["name"], "https://example.test/page");
        assert_eq!(answer["header"]["kind_label"], "URL");
        assert_eq!(answer["tabs"][1]["count"], 1);
        assert_eq!(answer["panel"][0]["tabs"][0]["count"], 312);
        assert_eq!(answer["actions"]["download"]["enabled"], false);
        assert_eq!(answer["links"], json!([]));
    }

    #[test]
    fn only_a_valid_sandbox_score_can_support_a_verdict() {
        let mut record = json!({"run_status":"completed", "risk_level":"low"});
        assert_eq!(verdict(&record, true)["label"], "Assessment unavailable");
        for invalid in [Value::Null, json!("0"), json!(false), json!(-1), json!(101)] {
            record["risk_score"] = invalid;
            let v = verdict(&record, true);
            assert_eq!(v["level"], "unknown");
            assert_eq!(v["score"], "no score");
            assert_eq!(v["status"], "info");
        }
        for (score, level) in [(0, "clean"), (40, "clean"), (41, "suspicious"), (70, "suspicious"), (71, "malicious"), (100, "malicious")] {
            record["risk_score"] = json!(score);
            assert_eq!(verdict(&record, true)["level"], level);
        }
        assert_eq!(verdict(&json!({"risk_score":0}), true)["score"], "Risk 0 / 100");
        assert_eq!(verdict(&json!({"risk_score":0.1}), true)["score"], "Risk 0.1 / 100");
        assert_eq!(verdict(&json!({"run_status":"failed","risk_score":0}), true)["label"], "Run did not complete");
        assert_eq!(verdict(&record, false)["label"], "No verdict yet");
    }

    #[test]
    fn verdicts_follow_the_risk_and_an_incomplete_run_has_none() {
        let mut w = windows();
        w["risk_score"] = json!(80);
        assert_eq!(verdict(&w, true)["level"], "malicious");
        w["risk_score"] = json!(50);
        assert_eq!(verdict(&w, true)["label"], "Suspicious activity");
        w["run_status"] = json!("timeout");
        assert_eq!(verdict(&w, true)["label"], "Run did not complete");
        assert_eq!(verdict(&Value::Null, false)["label"], "No verdict yet");
    }

    #[test]
    fn a_missing_record_says_so_and_no_warning_reads_plainly() {
        let time = TimeDisplay::absolute_utc();
        let answer = shell(&run(false), &child("running"), None, None, &time);
        assert_eq!(answer["imported"], false);
        assert!(answer["notice"].as_str().unwrap().contains("has not stored"));
        assert_eq!(answer["status_line"]["text"], "No warnings in this run.");
        assert_eq!(answer["actions"]["restart"]["reason"], "The run is still going.");
    }

    #[test]
    fn an_unknown_worker_state_does_not_claim_attempts_are_exhausted() {
        let answer = actions(&run(false), &child("unknown"), &Value::Null);
        assert_eq!(answer["restart"]["enabled"], false);
        assert_eq!(answer["restart"]["reason"], "Waiting for the sandbox worker to confirm the job state.");
    }

    #[test]
    fn the_results_menu_links_the_report_pages_and_names_what_is_missing() {
        let w = windows();
        let menu = results_menu(&child("completed"), Some(&w));
        let entries: Vec<&Value> = menu["groups"].as_array().unwrap().iter().flat_map(|g| g["entries"].as_array().unwrap()).collect();
        let by_id: HashMap<&str, &Value> = entries.iter().map(|e| (e["id"].as_str().unwrap(), *e)).collect();
        assert_eq!(by_id["iocs"]["href"], "/reports/sandbox/windows-1/area/iocs");
        assert_eq!(by_id["recommendations"]["href"], "/reports/sandbox/windows-1/area/summary");
        assert_eq!(by_id["summary"]["state"], "on_request");
        assert_eq!(by_id["tier1"]["state"], "unavailable");
        assert!(by_id["stix"]["reason"].as_str().unwrap().contains("APIARY#4560"));
        assert_eq!(by_id["zip"]["href"], "/api/run-zip/sandbox/windows-1");
        assert_eq!(by_id["zip"]["download"], true);
        let none = results_menu(&child("running"), None);
        assert_eq!(none["groups"][2]["entries"][5]["state"], "unavailable");
    }

    #[test]
    fn the_timeline_places_the_recording_and_frames_from_payload_start() {
        let sandbox = json!({
            "started_at": "2026-12-11T02:52:30Z",
            "process_tree": [{"pid": 1, "origin": "sample", "started_at": "2026-12-11T02:54:00Z"}],
            "recording": {"file": "w.screen.webm", "error": "", "seconds": 189.0, "content_type": "video/webm", "started_at": "2026-12-11T02:53:52Z"},
            "screenshots": {"count": 2, "frames": [{"at": "2026-12-11T02:53:52Z", "index": 0}, {"at": "2026-12-11T02:54:12Z", "index": 1}]}
        });
        let t0 = payload_start(&sandbox);
        let t = timeline("run 1", "windows-sandbox", &sandbox, t0);
        assert_eq!(t["resources"]["state"], "not_captured");
        assert_eq!(t["recording"]["href"], "/api/run-recording/run%201/windows-sandbox");
        assert_eq!(t["recording"]["duration_text"], "3 min 9 s");
        assert_eq!(t["recording"]["start_text"], "BEFORE");
        assert_eq!(t["frames"][1]["href"], "/api/run-artifact/run%201/windows-sandbox/shot-01");
        assert_eq!(t["frames"][1]["offset_text"], "+12,000 ms");
        assert_eq!(t["replay_text"], "2 screenshots, 3 min 9 s of screen recording.");
        let none = timeline("r", "linux-sandbox", &json!({}), None);
        assert_eq!(none["recording"], Value::Null);
        assert_eq!(none["replay_text"], "This run kept no screen recording and no screenshot.");
    }
}
