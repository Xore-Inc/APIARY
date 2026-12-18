//! `GET /api/v1/analysis/runs` and `/api/v1/analysis/runs/counts`
//! (apiary-dashboard#578 phase 2): every analysis path's runs as ONE merged,
//! filtered, sorted and paged list, with the counts the results page shows,
//! and every value formatted for the operator who asked.
//!
//! Before this the dashboard's BFF walked nine cursor-paged stores a page at
//! a time, merged and counted them itself and sent the browser all of it
//! (about 465 KB, nine backend reads, 1.2-1.5 s), and the browser rendered
//! every row at once (a 7-9 s main-thread freeze). The rule since 2026-12-11
//! is that the backend computes and the dashboard displays, so the merge
//! (formerly the dashboard's `analysisPaths.ts`) lives here now.
//!
//! The sources, most specific first (that order decides which of two rows
//! for the same result is kept):
//! - the workbench runs (`dashboard-workbench-runs-v1`): one row per child
//!   whose analyzer is an analysis path. Scoped like the run list
//!   (`run_list_scope`): the calling operator's own runs, every account's for
//!   a verified administrator;
//! - the GPU queue (`gpu-job-queue`): Ghidra triage is the LLM path, and a
//!   Rev·Deck job is a Rev·Deck run until it completes (its result document
//!   is the run then);
//! - the result indices, read as they stand, because a direct run (a sandbox
//!   or CAPE job started outside the workbench) leaves no run record, only
//!   its document: sandbox, CAPE, Ghidra (a Ghidra run and the static tools
//!   it ran), Rev·Deck, YARA and GitHub analysis.
//!
//! A source that fails is named in `missing` and the rest still answer; all
//! of them failing is a 502. Each source contributes at most `SOURCE_CAP`
//! newest documents in the window, and a source that holds more is named in
//! `capped`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::contract;
use crate::display::{self, TimeDisplay};
use crate::trust::VerifiedActor;
use crate::workbench_es::RunScope;
use crate::AppState;

/// The most documents one source contributes: Elasticsearch's result window
/// (`index.max_result_window`). A source holding more is named in `capped`.
pub const SOURCE_CAP: u64 = 10_000;
/// Rows per page unless the caller asks for another size.
pub const DEFAULT_PAGE_SIZE: usize = 50;
pub const MAX_PAGE_SIZE: usize = 200;

/// Every analysis path, in the order a payload reads them, with its label.
pub const PATHS: &[(&str, &str)] = &[
    ("deterministic", "Deterministic and static"),
    ("yara", "YARA"),
    ("statictools", "Static tools (capa, FLOSS, LIEF)"),
    ("ghidra", "Ghidra"),
    ("revdeck", "Rev·Deck"),
    ("linux-sandbox", "Linux sandbox"),
    ("cape", "CAPE"),
    ("windows-sandbox", "Windows sandbox"),
    ("windows-ghosts", "GHOSTS"),
    ("llm", "LLM (Ghidra triage)"),
    ("github", "GitHub analysis"),
];

/// The results page's analyzer tabs and the paths each lists. The workbench
/// tab lists the operator's runs (its count is theirs), so it has no paths.
pub const TABS: &[(&str, &[&str])] = &[
    ("static", &["deterministic"]),
    ("yara", &["yara"]),
    ("sandbox", &["linux-sandbox", "windows-sandbox"]),
    ("ghidra", &["ghidra"]),
    ("cape", &["cape"]),
    ("revdeck", &["revdeck"]),
    ("github", &["github"]),
];

/// The states the backend's producers write (the dashboard's runState.ts).
pub const KNOWN_STATES: &[&str] =
    &["queued", "claimed", "running", "completed", "failed", "aborted", "partial", "timed_out", "cancelled", "skipped"];

/// The sources, and the name each shows under when it is missing.
const SOURCES: &[(&str, &str)] = &[
    ("workbench", "Workbench runs"),
    ("gpu-queue", "GPU queue"),
    ("sandbox", "Sandbox results"),
    ("cape", "CAPE results"),
    ("ghidra", "Ghidra results"),
    ("revdeck", "RevDeck results"),
    ("yara", "YARA results"),
    ("github", "GitHub analysis results"),
];

fn path_label(path: &str) -> &str {
    PATHS.iter().find(|(id, _)| *id == path).map(|(_, label)| *label).unwrap_or(path)
}

fn source_label(source: &str) -> &'static str {
    SOURCES.iter().find(|(id, _)| *id == source).map(|(_, label)| *label).unwrap_or("Results")
}

/// A known state passes through; any other word, the empty one included,
/// is `unknown (<word>)`, so a new producer state shows instead of a guess.
pub fn run_state(word: &str) -> String {
    if word == "unknown" || KNOWN_STATES.contains(&word) {
        word.to_string()
    } else {
        format!("unknown ({})", if word.is_empty() { "empty" } else { word })
    }
}

/// Rev·Deck's words: `complete` is a finish, `max_turns` a best-effort answer.
fn revdeck_state(word: &str) -> String {
    match word {
        "complete" => "completed".into(),
        "max_turns" => "partial".into(),
        other => run_state(other),
    }
}

/// CAPE's task status: `reported`/`completed` finished, `failed_*` failed.
fn cape_state(word: &str) -> String {
    if word == "reported" || word == "completed" {
        "completed".into()
    } else if word.starts_with("failed") {
        "failed".into()
    } else {
        run_state(word)
    }
}

/// One run as the list carries it before formatting.
#[derive(Debug, Clone, PartialEq)]
pub struct Run {
    pub id: String,
    pub path: &'static str,
    pub hash: String,
    pub at: String,
    pub status: String,
    pub summary: String,
    pub model: Option<String>,
    pub result_href: Option<String>,
    pub started_by: Option<String>,
}

fn path_id(word: &str) -> Option<&'static str> {
    PATHS.iter().find(|(id, _)| *id == word).map(|(id, _)| *id)
}

fn text<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value.pointer(pointer).and_then(Value::as_str).unwrap_or("")
}

fn number(value: &Value, pointer: &str) -> f64 {
    value.pointer(pointer).and_then(Value::as_f64).unwrap_or(0.0)
}

fn sources_of(hits: &Value) -> impl Iterator<Item = &Value> {
    hits.pointer("/hits/hits").and_then(Value::as_array).into_iter().flatten().map(|hit| &hit["_source"])
}

/// The JS number print for the integer-valued scores the producers write.
fn num_text(value: f64) -> String {
    if value.fract() == 0.0 && value.abs() < 1e15 { format!("{}", value as i64) } else { format!("{value}") }
}

/// Workbench runs: one row per child whose analyzer is an analysis path.
pub fn runs_from_workbench(hits: &Value) -> Vec<Run> {
    let mut out = Vec::new();
    for run in sources_of(hits) {
        if run["schema_version"].as_i64() != Some(crate::workbench_domain::SCHEMA_VERSION)
            || !crate::workbench_domain::valid_run_id(text(run, "/id"))
        {
            continue;
        }
        for child in run["children"].as_array().into_iter().flatten() {
            let Some(path) = path_id(text(child, "/analyzer_id")) else { continue };
            let summary = match text(child, "/summary") {
                "" => text(child, "/reason"),
                own => own,
            };
            let href = text(child, "/result_url");
            out.push(Run {
                id: format!("workbench:{}:{}", text(run, "/id"), path),
                path,
                hash: text(run, "/payload_sha256").to_string(),
                at: text(child, "/updated_at").to_string(),
                status: run_state(text(child, "/state")),
                summary: summary.to_string(),
                model: None,
                result_href: (!href.is_empty()).then(|| href.to_string()),
                started_by: Some(text(run, "/owner").to_string()),
            });
        }
    }
    out
}

/// GPU jobs: Ghidra triage is the LLM path; a Rev·Deck job until it completes.
pub fn runs_from_gpu(hits: &Value) -> Vec<Run> {
    let mut out = Vec::new();
    for job in sources_of(hits) {
        let job_type = text(job, "/job_type");
        let status = run_state(text(job, "/status"));
        let path = match job_type {
            "ghidra-triage" => "llm",
            "revdeck" if status != "completed" => "revdeck",
            _ => continue,
        };
        let reference = text(job, "/ref");
        let attempts = job["attempts"].as_i64().unwrap_or(0);
        let at = match text(job, "/finished_at") {
            "" => text(job, "/requested_at"),
            finished => finished,
        };
        let result_href = (status == "completed").then(|| match job_type {
            "ghidra-triage" => format!("/payloads/{reference}/ghidra"),
            _ => format!("/payloads/{reference}/revdeck"),
        });
        out.push(Run {
            id: format!("gpu:{}", text(job, "/job_id")),
            path,
            hash: reference.to_string(),
            at: at.to_string(),
            status,
            summary: format!("{job_type} · {attempts} {}", if attempts == 1 { "attempt" } else { "attempts" }),
            model: Some(text(job, "/model").to_string()),
            result_href,
            started_by: None,
        });
    }
    out
}

/// Sandbox results: the platform decides which sandbox, the risk the verdict.
pub fn runs_from_sandbox(hits: &Value) -> Vec<Run> {
    sources_of(hits)
        .filter_map(|row| {
            let run = row.get("sandbox")?;
            let job = text(run, "/job");
            let summary = match crate::run_viewer::sandbox_assessment(run) {
                Some((risk, level)) => {
                    let verdict = if level == "clean" { "benign" } else { level };
                    format!("{verdict} · risk {}", num_text(risk))
                }
                None => "Assessment unavailable · no score".into(),
            };
            let path = if text(run, "/platform").to_lowercase().contains("windows") { "windows-sandbox" } else { "linux-sandbox" };
            Some(Run {
                id: format!("sandbox:{job}"),
                path,
                hash: text(run, "/sha256").to_string(),
                at: text(run, "/completed_at").to_string(),
                status: run_state(text(run, "/run_status")),
                summary,
                model: None,
                result_href: Some(format!("/sandbox/{job}")),
                started_by: None,
            })
        })
        .collect()
}

/// CAPE results. `error` means CAPE never took the sample.
pub fn runs_from_cape(hits: &Value) -> Vec<Run> {
    sources_of(hits)
        .filter_map(|row| {
            let doc = row.get("cape")?;
            let sha = text(doc, "/sha256");
            let at = text(doc, "/completed_at");
            let status = if text(doc, "/exit_status") == "error" { "failed".to_string() } else { cape_state(text(doc, "/cape_status")) };
            let malscore = doc
                .get("score")
                .and_then(Value::as_f64)
                .or_else(|| doc.pointer("/report_summary/malscore").and_then(Value::as_f64))
                .unwrap_or(0.0);
            let submitted = doc.get("task_id").is_some_and(|task| !task.is_null());
            Some(Run {
                id: format!("cape:{sha}:{at}"),
                path: "cape",
                hash: sha.to_string(),
                at: at.to_string(),
                status,
                summary: if submitted { format!("malscore {}", num_text(malscore)) } else { "not submitted to CAPE".into() },
                model: None,
                result_href: Some(format!("/cape/{sha}")),
                started_by: None,
            })
        })
        .collect()
}

/// Ghidra results: the Ghidra run, and the static tools it ran as a second
/// path on the same document. `functions` is the script field the search
/// asks for (the length of the document's function list).
pub fn runs_from_ghidra(hits: &Value) -> Vec<Run> {
    let mut out = Vec::new();
    for hit in hits.pointer("/hits/hits").and_then(Value::as_array).into_iter().flatten() {
        let Some(doc) = hit["_source"].get("ghidra") else { continue };
        let sha = text(doc, "/sha256");
        let at = text(doc, "/completed_at");
        let status = if text(doc, "/exit_status") == "ok" { "completed" } else { "failed" };
        let functions = hit.pointer("/fields/functions/0").and_then(Value::as_i64).unwrap_or(0);
        let href = format!("/ghidra/{sha}");
        for (path, summary) in [("ghidra", format!("{functions} functions")), ("statictools", "FLOSS and LIEF from the Ghidra run".to_string())] {
            out.push(Run {
                id: format!("{path}:{sha}"),
                path,
                hash: sha.to_string(),
                at: at.to_string(),
                status: status.to_string(),
                summary,
                model: None,
                result_href: Some(href.clone()),
                started_by: None,
            });
        }
    }
    out
}

/// Rev·Deck results; the row's own time (the run has none inside it).
pub fn runs_from_revdeck(hits: &Value) -> Vec<Run> {
    sources_of(hits)
        .filter_map(|row| {
            let deck = row.get("revdeck")?;
            let sha = match text(row, "/sha256") {
                "" => text(row, "/file/hash/sha256"),
                own => own,
            };
            let at = match text(row, "/completed_at") {
                "" => text(row, "/requested_at"),
                own => own,
            };
            let summary = match deck.get("citations").filter(|c| !c.is_null()) {
                Some(citations) => {
                    let valid = citations["valid"].as_array().map_or(0, Vec::len);
                    let invalid = citations["invalid"].as_array().map_or(0, Vec::len);
                    format!("{valid} of {} citations valid", valid + invalid)
                }
                None => String::new(),
            };
            Some(Run {
                id: format!("revdeck:{sha}"),
                path: "revdeck",
                hash: sha.to_string(),
                at: at.to_string(),
                status: revdeck_state(text(deck, "/status")),
                summary,
                model: None,
                result_href: Some(format!("/revdeck/{sha}")),
                started_by: None,
            })
        })
        .collect()
}

/// YARA results: the rules each sample matched.
pub fn runs_from_yara(hits: &Value) -> Vec<Run> {
    sources_of(hits)
        .filter_map(|row| {
            let yara = row.get("yara")?;
            let sha = text(yara, "/sha256");
            if sha.is_empty() {
                return None;
            }
            let matched = yara["matches"].as_array().map_or(0, Vec::len);
            Some(Run {
                id: format!("yara:{sha}"),
                path: "yara",
                hash: sha.to_string(),
                at: text(yara, "/scanned_at").to_string(),
                status: "completed".into(),
                summary: format!("{matched} rule{} matched", if matched == 1 { "" } else { "s" }),
                model: None,
                result_href: Some(format!("/payloads/{sha}/indicators")),
                started_by: None,
            })
        })
        .collect()
}

/// GitHub analysis results. A row whose nested result is missing (a progress
/// document) takes its sha from the importer's `file.hash.sha256`; a row with
/// no sha at all has nothing to link to and is left out.
pub fn runs_from_github(hits: &Value) -> Vec<Run> {
    sources_of(hits)
        .filter_map(|row| {
            let empty = json!({});
            let doc = row.get("github_analysis").filter(|d| d.is_object()).unwrap_or(&empty);
            let sha = match text(doc, "/sha256") {
                "" => text(row, "/file/hash/sha256"),
                own => own,
            };
            if sha.is_empty() {
                return None;
            }
            let published = text(doc, "/exit_status") == "ok" && !text(doc, "/report_pdf").is_empty();
            let detections = number(doc, "/verdict/malicious");
            let engines = number(doc, "/verdict/total");
            Some(Run {
                id: format!("github:{sha}"),
                path: "github",
                hash: sha.to_string(),
                at: text(doc, "/completed_at").to_string(),
                status: run_state(if published { "published" } else { "dry_run" }),
                summary: format!("{} of {} engines flagged", num_text(detections), num_text(engines)),
                model: None,
                result_href: Some(format!("/github-analysis/{sha}")),
                started_by: None,
            })
        })
        .collect()
}

fn epoch_ms(iso: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(iso.trim())
        .map(|t| t.timestamp_millis())
        .or_else(|_| chrono::NaiveDateTime::parse_from_str(iso.trim(), "%Y-%m-%dT%H:%M:%S%.f").map(|t| t.and_utc().timestamp_millis()))
        .unwrap_or(0)
}

/// One list, newest first. Lists come most specific first: a run the
/// workbench records is kept, and an index document for the same result
/// (same path, same result link) is dropped. A workbench run is always its
/// own row, and a run with no result link is kept on its id. The sort is
/// stable, so equal times keep the source order.
pub fn merge(lists: Vec<Vec<Run>>) -> Vec<Run> {
    let mut ids = HashSet::new();
    let mut results = HashSet::new();
    let mut out = Vec::new();
    for run in lists.into_iter().flatten() {
        if ids.contains(&run.id) {
            continue;
        }
        let result = run.result_href.as_ref().map(|href| format!("{}|{href}", run.path));
        if let Some(result) = &result {
            if !run.id.starts_with("workbench:") && results.contains(result) {
                continue;
            }
        }
        ids.insert(run.id.clone());
        if let Some(result) = result {
            results.insert(result);
        }
        out.push(run);
    }
    // Newest first; the id breaks ties, so a page cursor names one place.
    out.sort_by(|a, b| epoch_ms(&b.at).cmp(&epoch_ms(&a.at)).then_with(|| a.id.cmp(&b.id)));
    out
}

/// A run's place in the merged order, as a page cursor names it.
fn run_key(run: &Run) -> Vec<Value> {
    vec![json!(epoch_ms(&run.at)), json!(run.id)]
}

/// A status filter: a state, `all`, or `unknown` for every unknown word.
pub fn status_matches(status: &str, filter: &str) -> bool {
    match filter {
        "" | "all" => true,
        "unknown" => status.starts_with("unknown"),
        state => status == state,
    }
}

#[derive(Deserialize, Default, Debug)]
pub struct RunsQuery {
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    /// An analyzer tab (static, yara, sandbox, ghidra, cape, revdeck, github):
    /// only its paths are listed and offered.
    #[serde(default)]
    pub tab: Option<String>,
    /// One path id, or `all`.
    #[serde(default)]
    pub path: Option<String>,
    /// A state, `unknown`, or `all`.
    #[serde(default)]
    pub status: Option<String>,
    /// One payload's runs only.
    #[serde(default)]
    pub hash: Option<String>,
    /// 1-based page.
    #[serde(default)]
    pub page: Option<usize>,
    /// A `next` or `prev` cursor of an earlier page (apiary-dashboard#579);
    /// it replaces `page`.
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub size: Option<usize>,
    /// The IANA zone the browser reports, for the "browser" time-zone preference.
    #[serde(default)]
    pub tz: Option<String>,
}

/// The paths a tab lists, or None for every path.
fn tab_paths(tab: Option<&str>) -> Result<Option<&'static [&'static str]>, String> {
    match tab.map(str::trim).filter(|t| !t.is_empty() && *t != "all" && *t != "workbench") {
        None => Ok(None),
        Some(tab) => TABS.iter().find(|(id, _)| *id == tab).map(|(_, paths)| Some(*paths)).ok_or_else(|| format!("unknown tab {tab}")),
    }
}

fn check_hash(hash: Option<&str>) -> Result<Option<String>, String> {
    match hash.map(str::trim).filter(|h| !h.is_empty()) {
        None => Ok(None),
        Some(hash) if hash.len() <= 128 && hash.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') => {
            Ok(Some(hash.to_ascii_lowercase()))
        }
        Some(_) => Err("hash takes a hex digest".into()),
    }
}

/// What the merged read produced: the rows, the sources that failed or were
/// capped, and the operator's workbench run count in the window.
pub struct Merged {
    pub runs: Vec<Run>,
    pub missing: Vec<(&'static str, String)>,
    pub capped: Vec<(&'static str, u64)>,
    pub workbench_runs: u64,
}

fn window_filter(field: &str, q: &RunsQuery) -> Result<Option<Value>, String> {
    crate::store_window::window_clause(field, q.since.as_deref(), q.from.as_deref(), q.to.as_deref())
}

fn search_body(window: Option<Value>, scope: Option<Value>, sort: &str, includes: &[&str]) -> Value {
    let mut filter: Vec<Value> = Vec::new();
    filter.extend(scope);
    filter.extend(window);
    json!({
        "size": SOURCE_CAP,
        "track_total_hits": true,
        "_source": {"includes": includes},
        "query": {"bool": {"filter": filter}},
        "sort": [{sort: {"order": "desc", "unmapped_type": "date"}}, {"_doc": {"order": "asc"}}]
    })
}

/// One source's answer and the mapping that turns it into runs.
type SourceAnswer = (&'static str, anyhow::Result<Value>, fn(&Value) -> Vec<Run>);

/// Reads every source at once and merges them.
async fn read_sources(state: &AppState, scope: RunScope<'_>, q: &RunsQuery) -> Result<Merged, (StatusCode, String)> {
    let bad = |m: String| (StatusCode::BAD_REQUEST, m);
    let workbench_scope = match scope {
        RunScope::Owner(owner) => Some(json!({"term": {"owner": owner}})),
        RunScope::AllAccounts => None,
    };
    let workbench = search_body(
        window_filter("created_at", q).map_err(bad)?,
        workbench_scope,
        "created_at",
        &[
            "schema_version",
            "id",
            "payload_sha256",
            "owner",
            "children.analyzer_id",
            "children.state",
            "children.summary",
            "children.reason",
            "children.result_url",
            "children.updated_at",
        ],
    );
    let store = |includes: &[&str]| -> Result<Value, (StatusCode, String)> {
        Ok(search_body(window_filter("@timestamp", q).map_err(bad)?, None, "@timestamp", includes))
    };
    let gpu = json!({
        "size": 500,
        "_source": {"includes": ["job_id", "job_type", "ref", "model", "status", "requested_at", "finished_at", "attempts"]},
        "sort": [{"requested_at": {"order": "desc", "unmapped_type": "date"}}]
    });
    let sandbox = store(&["sandbox.job", "sandbox.sha256", "sandbox.completed_at", "sandbox.risk_score", "sandbox.platform", "sandbox.run_status"])?;
    let cape = store(&[
        "cape.sha256",
        "cape.completed_at",
        "cape.exit_status",
        "cape.cape_status",
        "cape.task_id",
        "cape.score",
        "cape.report_summary.malscore",
    ])?;
    let mut ghidra = store(&["ghidra.sha256", "ghidra.completed_at", "ghidra.exit_status"])?;
    ghidra["script_fields"] = json!({"functions": {"script": {
        "lang": "painless",
        "source": "def g = params['_source']['ghidra']; if (g == null) { return 0; } def f = g['functions']; return f instanceof List ? f.size() : 0;"
    }}});
    let revdeck = store(&[
        "sha256",
        "file.hash.sha256",
        "completed_at",
        "requested_at",
        "revdeck.status",
        "revdeck.citations.valid",
        "revdeck.citations.invalid",
    ])?;
    let yara = store(&["yara.sha256", "yara.matches", "yara.scanned_at"])?;
    let github = store(&[
        "file.hash.sha256",
        "github_analysis.sha256",
        "github_analysis.completed_at",
        "github_analysis.exit_status",
        "github_analysis.report_pdf",
        "github_analysis.verdict.malicious",
        "github_analysis.verdict.total",
    ])?;
    let es = &state.es;
    let (r_workbench, r_gpu, r_sandbox, r_cape, r_ghidra, r_revdeck, r_yara, r_github) = tokio::join!(
        es.search_index(&[crate::workbench_es::RUNS_INDEX], workbench),
        es.search_index(&["gpu-job-queue"], gpu),
        es.search_index(&["sandbox-analysis-v1"], sandbox),
        es.search_index(&["cape-analysis-v1"], cape),
        es.search_index(&["ghidra-analysis-v1"], ghidra),
        es.search_index(&["revdeck-analysis-v1"], revdeck),
        es.search_index(&["yara-analysis-v1"], yara),
        es.search_index(&["github-analysis-v1"], github),
    );
    let mut missing = Vec::new();
    let mut capped = Vec::new();
    let mut workbench_runs = 0;
    let mut lists = Vec::new();
    let answers: [SourceAnswer; 8] = [
        ("workbench", r_workbench, runs_from_workbench),
        ("gpu-queue", r_gpu, runs_from_gpu),
        ("sandbox", r_sandbox, runs_from_sandbox),
        ("cape", r_cape, runs_from_cape),
        ("ghidra", r_ghidra, runs_from_ghidra),
        ("revdeck", r_revdeck, runs_from_revdeck),
        ("yara", r_yara, runs_from_yara),
        ("github", r_github, runs_from_github),
    ];
    for (source, answer, map) in answers {
        match answer {
            Ok(hits) => {
                let total = hits.pointer("/hits/total/value").and_then(Value::as_u64).unwrap_or(0);
                if source == "workbench" {
                    workbench_runs = total;
                }
                if source != "gpu-queue" && total > SOURCE_CAP {
                    capped.push((source, total));
                }
                lists.push(map(&hits));
            }
            Err(error) => {
                // The store's own error text stays in the log (#3984).
                tracing::error!(source, error = %error, "analysis runs: source read failed");
                missing.push((source, "the store did not answer".to_string()));
            }
        }
    }
    if missing.len() == SOURCES.len() {
        return Err((StatusCode::BAD_GATEWAY, "store unavailable".into()));
    }
    let runs = merge(lists);
    Ok(Merged { runs, missing, capped, workbench_runs })
}

/// How long a merged list is reused: paging, filtering and the tab counts
/// read one merge instead of eight searches each. Short, so a run that was
/// just queued shows within seconds.
const MERGED_TTL: Duration = Duration::from_secs(10);
/// The most merged lists kept (one per scope and window).
const MERGED_KEEP: usize = 16;

type MergedCache = Mutex<HashMap<String, (Instant, Arc<Merged>)>>;

fn merged_cache() -> &'static MergedCache {
    static CACHE: OnceLock<MergedCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The merged list for a scope and window: from the cache while it is
/// fresh, else read from every source. Only complete answers are kept, so a
/// source that failed is asked again on the next read.
pub async fn read_merged(state: &AppState, scope: RunScope<'_>, q: &RunsQuery) -> Result<Arc<Merged>, (StatusCode, String)> {
    let who = match scope {
        RunScope::Owner(owner) => format!("owner:{owner}"),
        RunScope::AllAccounts => "all".to_string(),
    };
    let key = format!("{who}|{:?}|{:?}|{:?}", q.since, q.from, q.to);
    if let Ok(cache) = merged_cache().lock() {
        if let Some((at, merged)) = cache.get(&key) {
            if at.elapsed() < MERGED_TTL {
                return Ok(Arc::clone(merged));
            }
        }
    }
    let merged = Arc::new(read_sources(state, scope, q).await?);
    if merged.missing.is_empty() {
        if let Ok(mut cache) = merged_cache().lock() {
            cache.retain(|_, (at, _)| at.elapsed() < MERGED_TTL);
            if cache.len() >= MERGED_KEEP {
                cache.clear();
            }
            cache.insert(key, (Instant::now(), Arc::clone(&merged)));
        }
    }
    Ok(merged)
}

fn missing_json(merged: &Merged) -> Value {
    let rows: Vec<Value> =
        merged.missing.iter().map(|(source, reason)| json!({"source": source, "label": source_label(source), "reason": reason})).collect();
    let notice = (!rows.is_empty()).then(|| {
        let names: Vec<&str> = merged.missing.iter().map(|(source, _)| source_label(source)).collect();
        let reasons: Vec<String> = merged.missing.iter().map(|(source, reason)| format!("{}: {reason}", source_label(source))).collect();
        json!({
            "title": format!("Some results are missing: {}", names.join(", ")),
            "description": format!("The rest of this page loaded. {}", reasons.join(" · ")),
        })
    });
    let capped: Vec<Value> = merged
        .capped
        .iter()
        .map(|(source, total)| json!({"source": source, "label": source_label(source), "total": total, "loaded": SOURCE_CAP}))
        .collect();
    let capped_notice = (!capped.is_empty()).then(|| {
        let parts: Vec<String> =
            merged.capped.iter().map(|(source, total)| format!("{} holds {}", source_label(source), display::count(*total))).collect();
        format!(
            "Each source lists its newest {} runs in this range; {}. Narrow the range to see older runs.",
            display::count(SOURCE_CAP),
            parts.join(", ")
        )
    });
    json!({"missing": rows, "missing_notice": notice, "capped": capped, "capped_notice": capped_notice})
}

/// The tab counts: each analyzer tab's runs in the window, and the
/// operator's workbench runs (the workbench tab's count).
pub fn tab_counts(merged: &Merged) -> Value {
    let mut tabs = serde_json::Map::new();
    tabs.insert("workbench".into(), json!(merged.workbench_runs));
    for (tab, paths) in TABS {
        let n = merged.runs.iter().filter(|run| paths.contains(&run.path)).count();
        tabs.insert((*tab).into(), json!(n));
    }
    Value::Object(tabs)
}

/// The page the results page renders: the filtered rows of one page, with
/// every value formatted, the filter options with their counts, and the
/// notices.
pub fn page_answer(merged: &Merged, q: &RunsQuery, time: &TimeDisplay) -> Result<Value, String> {
    let scope_paths = tab_paths(q.tab.as_deref())?;
    let path = q.path.as_deref().map(str::trim).filter(|p| !p.is_empty() && *p != "all");
    if let Some(path) = path {
        if path_id(path).is_none() {
            return Err(format!("unknown path {path}"));
        }
    }
    let status = q.status.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("all");
    if status != "all" && status != "unknown" && !KNOWN_STATES.contains(&status) {
        return Err(format!("unknown status {status}"));
    }
    let hash = check_hash(q.hash.as_deref())?;
    let in_scope: Vec<&Run> = merged
        .runs
        .iter()
        .filter(|run| scope_paths.is_none_or(|paths| paths.contains(&run.path)))
        .filter(|run| hash.as_deref().is_none_or(|h| run.hash.eq_ignore_ascii_case(h)))
        .collect();
    // Facet counts: each path's runs under the status filter, each status's
    // under the path filter.
    let path_options: Vec<Value> = std::iter::once(json!({
        "value": "all",
        "label": "All paths",
        "count": in_scope.iter().filter(|run| status_matches(&run.status, status)).count(),
    }))
    .chain(PATHS.iter().filter(|(id, _)| scope_paths.is_none_or(|paths| paths.contains(id))).map(|(id, label)| {
        json!({
            "value": id,
            "label": label,
            "count": in_scope.iter().filter(|run| run.path == *id && status_matches(&run.status, status)).count(),
        })
    }))
    .collect();
    let by_path: Vec<&&Run> = in_scope.iter().filter(|run| path.is_none_or(|p| run.path == p)).collect();
    let status_options: Vec<Value> = std::iter::once(("all", "All statuses".to_string()))
        .chain(KNOWN_STATES.iter().map(|s| (*s, s.to_string())))
        .chain(std::iter::once(("unknown", "unknown (any other word)".to_string())))
        .map(|(value, label)| json!({"value": value, "label": label, "count": by_path.iter().filter(|run| status_matches(&run.status, value)).count()}))
        .collect();
    let rows: Vec<&Run> = by_path.into_iter().filter(|run| status_matches(&run.status, status)).copied().collect();
    let size = q.size.unwrap_or(DEFAULT_PAGE_SIZE).clamp(1, MAX_PAGE_SIZE);
    let cursor = crate::keyset_cursor::decode(q.cursor.as_deref())?;
    let total = rows.len();
    let pages = total.div_ceil(size).max(1);
    let window = crate::keyset_cursor::window(total, size, cursor.as_ref(), q.page, |i| run_key(rows[i]));
    let page = window.page(size).min(pages);
    let start = window.start;
    let shown: Vec<Value> = rows[window.start..window.end]
        .iter()
        .map(|run| {
            let short = run.hash.get(..12).unwrap_or(&run.hash);
            json!({
                "id": run.id,
                "path": run.path,
                "path_label": path_label(run.path),
                "hash": run.hash,
                "hash_display": if run.hash.len() > 16 { format!("{}…", &run.hash[..16]) } else { run.hash.clone() },
                "at": run.at,
                "at_display": time.date_time(&run.at),
                "at_title": time.absolute(&run.at),
                "status": run.status,
                "summary": run.summary,
                "summary_display": if run.summary.is_empty() { "—".to_string() } else { run.summary.clone() },
                "model": run.model,
                "model_display": run.model.clone().filter(|m| !m.is_empty()).unwrap_or_else(|| "—".into()),
                "result_href": run.result_href,
                "result_label": run.result_href.as_ref().map(|_| format!("Open result for {} {short}", path_label(run.path))),
                "started_by": run.started_by,
                "started_by_display": run.started_by.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| "—".into()),
            })
        })
        .collect();
    let filtered = path.is_some() || status != "all";
    let range_text = crate::keyset_cursor::range_text(start, shown.len(), total);
    let mut answer = json!({
        "rows": shown,
        "page": page,
        "pages": pages,
        "size": size,
        "total": total,
        "next": window.next,
        "prev": window.prev,
        "range_text": range_text,
        "filters": {"tab": q.tab.clone().unwrap_or_else(|| "all".into()), "path": path.unwrap_or("all"), "status": status},
        "options": {"paths": path_options, "statuses": status_options, "show_path_filter": scope_paths.is_none()},
        "columns": {"started_by": rows.iter().any(|run| run.started_by.is_some()), "payload": q.hash.as_deref().is_none_or(|h| h.trim().is_empty())},
        "empty_text": if filtered { "No run matches these filters." } else { "No analysis run is recorded yet." },
        "tabs": tab_counts(merged),
    });
    if let (Value::Object(target), Value::Object(notes)) = (&mut answer, missing_json(merged)) {
        target.extend(notes);
    }
    Ok(answer)
}

fn scope_of<'a>(verified: Option<&VerifiedActor>, actor: &'a str) -> RunScope<'a> {
    crate::workbench_api::run_list_scope(verified, actor)
}

fn refuse((status, message): (StatusCode, Json<Value>)) -> (StatusCode, String) {
    (status, message.0["error"].as_str().unwrap_or("refused").to_string())
}

#[utoipa::path(
    get,
    path = "/api/v1/analysis/runs",
    summary = "Every analysis path's runs as one merged, filtered, sorted and paged list, formatted for the caller (apiary-dashboard#578).",
    params(
        ("since" = inline(Option<String>), Query, description = "Window: `all`, or a duration such as `24h` or `7d` (the workbench runs' created_at, the result documents' @timestamp). from/to replace it."),
        ("from" = inline(Option<String>), Query, description = "Window start, RFC 3339, inclusive."),
        ("to" = inline(Option<String>), Query, description = "Window end, RFC 3339, inclusive."),
        ("tab" = inline(Option<String>), Query, description = "An analyzer tab (static, yara, sandbox, ghidra, cape, revdeck, github): only its paths."),
        ("path" = inline(Option<String>), Query, description = "One analysis path id, or `all`."),
        ("status" = inline(Option<String>), Query, description = "A run state, `unknown` (any other word), or `all`."),
        ("hash" = inline(Option<String>), Query, description = "One payload's runs only."),
        ("page" = inline(Option<contract::PositiveCount>), Query, description = "1-based page; past the last page answers the last."),
        ("cursor" = inline(Option<String>), Query, description = "The `next` or `prev` cursor of an earlier answer (apiary-dashboard#579): the page after (or before) the row it names, wherever that row is now. Replaces `page`. Cursors do not expire."),
        ("size" = inline(Option<contract::PositiveCount>), Query, description = "Rows per page, default 50, at most 200."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards. Workbench rows are the caller's own; a verified administrator's include every account's."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No valid service token (or, on the Workbench, no actor identity).", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Query(q): Query<RunsQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let actor = crate::workbench_api::require_actor(&headers).map_err(refuse)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    tab_paths(q.tab.as_deref()).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    let (merged, time) = tokio::join!(
        read_merged(&state, scope_of(verified, &actor), &q),
        crate::preferences::time_display(&state, verified.map(|v| v.subject.as_str()), q.tz.as_deref()),
    );
    let merged = merged?;
    page_answer(&merged, &q, &time).map(Json).map_err(|m| (StatusCode::BAD_REQUEST, m))
}

#[utoipa::path(
    get,
    path = "/api/v1/analysis/runs/counts",
    summary = "The results page's tab counts: each analyzer tab's runs in the window, and the caller's workbench runs (apiary-dashboard#578).",
    params(
        ("since" = inline(Option<String>), Query, description = "Window: `all`, or a duration such as `24h` or `7d`. from/to replace it."),
        ("from" = inline(Option<String>), Query, description = "Window start, RFC 3339, inclusive."),
        ("to" = inline(Option<String>), Query, description = "Window end, RFC 3339, inclusive."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards; scopes the workbench count like the run list."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No valid service token (or, on the Workbench, no actor identity).", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn counts(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Query(q): Query<RunsQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let actor = crate::workbench_api::require_actor(&headers).map_err(refuse)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    let window = RunsQuery { since: q.since, from: q.from, to: q.to, ..RunsQuery::default() };
    let merged = read_merged(&state, scope_of(verified, &actor), &window).await?;
    let mut answer = json!({"tabs": tab_counts(&merged), "total": merged.runs.len()});
    if let (Value::Object(target), Value::Object(notes)) = (&mut answer, missing_json(&merged)) {
        target.extend(notes);
    }
    Ok(Json(answer))
}

/// Which readiness-catalog entry speaks for each path that has one
/// (`/api/v1/workbench/analyzers`): the static tools run inside Ghidra.
const PATH_CATALOG: &[(&str, &str)] = &[
    ("deterministic", "deterministic"),
    ("statictools", "ghidra"),
    ("ghidra", "ghidra"),
    ("revdeck", "revdeck"),
    ("linux-sandbox", "linux-sandbox"),
    ("cape", "cape"),
    ("windows-sandbox", "windows-sandbox"),
    ("windows-ghosts", "windows-ghosts"),
];

/// Why a path has no run on this payload: the catalog's own reason when the
/// path does not apply or is not ready, else that none is recorded.
fn why_no_run(entry: Option<&crate::workbench_domain::WorkbenchAnalyzer>) -> String {
    const NONE: &str = "No run recorded on this payload.";
    match entry {
        None => NONE.into(),
        Some(a) if !a.applicable => {
            if a.reason.is_empty() {
                "Not applicable to this payload.".into()
            } else {
                format!("Not applicable to this payload: {}", a.reason)
            }
        }
        Some(a) if a.availability != "configured" => {
            format!("unavailable: {}", if a.reason.is_empty() { "not ready on this host" } else { &a.reason })
        }
        Some(_) => NONE.into(),
    }
}

/// One payload's analysis paths, each with its newest run or why it has none
/// (the payload page's "Analysis paths" table). `runs` are the merged runs,
/// newest first; `catalog` is the payload's readiness catalog, if its file
/// could be read.
pub fn paths_answer(hash: &str, runs: &[Run], catalog: Option<&[crate::workbench_domain::WorkbenchAnalyzer]>, time: &TimeDisplay) -> Value {
    let rows: Vec<Value> = PATHS
        .iter()
        .map(|(id, label)| {
            let latest = runs.iter().find(|run| run.path == *id && run.hash.eq_ignore_ascii_case(hash));
            match latest {
                Some(run) => json!({
                    "id": id,
                    "label": label,
                    "status": run.status,
                    "at_display": time.date_time(&run.at),
                    "at_title": time.absolute(&run.at),
                    "detail": if run.summary.is_empty() { "—".to_string() } else { run.summary.clone() },
                    "result_href": run.result_href,
                    "result_label": run.result_href.as_ref().map(|_| format!("{label} result")),
                }),
                None => {
                    let entry = PATH_CATALOG
                        .iter()
                        .find(|(path, _)| path == id)
                        .and_then(|(_, wire)| catalog.and_then(|c| c.iter().find(|a| a.id == *wire)));
                    json!({
                        "id": id,
                        "label": label,
                        "status": null,
                        "at_display": "—",
                        "at_title": null,
                        "detail": why_no_run(entry),
                        "result_href": null,
                        "result_label": null,
                    })
                }
            }
        })
        .collect();
    json!({"hash": hash, "rows": rows})
}

/// The payload's readiness catalog, read from its captured file; none when
/// the file is not in the store.
fn payload_catalog(hash: &str) -> Option<Vec<crate::workbench_domain::WorkbenchAnalyzer>> {
    let payload = crate::payload_paths::resolve_payload(hash).ok()?;
    let (head, size) = crate::payload_paths::read_payload_head_with_size(&payload).ok()?;
    let classification = crate::payload_kind::classify_payload_sized(&head, size);
    Some(crate::workbench_domain::registry(&classification))
}

#[derive(Deserialize, Default, Debug)]
pub struct PathsQuery {
    #[serde(default)]
    pub hash: Option<String>,
    #[serde(default)]
    pub tz: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/analysis/runs/paths",
    summary = "One payload's analysis paths, each with its newest run or why it has none, formatted for the caller (apiary-dashboard#579).",
    params(
        ("hash" = inline(String), Query, description = "The payload's hash."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards. Workbench runs are the caller's own; a verified administrator's include every account's."),
    ),
    responses(
        (status = 200, description = "Success: `{hash, rows: [{id, label, status, at_display, at_title, detail, result_href, result_label}], missing, missing_notice}`, one row per path in the order a payload reads them.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No valid service token (or, on the Workbench, no actor identity).", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn paths(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Query(q): Query<PathsQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let actor = crate::workbench_api::require_actor(&headers).map_err(refuse)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    let hash = check_hash(q.hash.as_deref())
        .map_err(|m| (StatusCode::BAD_REQUEST, m))?
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "hash is required".to_string()))?;
    let window = RunsQuery { since: Some("all".into()), ..RunsQuery::default() };
    let catalog_hash = hash.clone();
    let (merged, time, catalog) = tokio::join!(
        read_merged(&state, scope_of(verified, &actor), &window),
        crate::preferences::time_display(&state, verified.map(|v| v.subject.as_str()), q.tz.as_deref()),
        tokio::task::spawn_blocking(move || payload_catalog(&catalog_hash)),
    );
    let merged = merged?;
    let catalog = catalog.ok().flatten();
    let mut answer = paths_answer(&hash, &merged.runs, catalog.as_deref(), &time);
    if let (Value::Object(target), Value::Object(notes)) = (&mut answer, missing_json(&merged)) {
        target.extend(notes);
    }
    Ok(Json(answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hits(docs: Vec<Value>) -> Value {
        json!({"hits": {"total": {"value": docs.len()}, "hits": docs.into_iter().map(|d| json!({"_source": d})).collect::<Vec<_>>()}})
    }

    fn run(id: &str, path: &'static str, at: &str, href: Option<&str>) -> Run {
        Run {
            id: id.into(),
            path,
            hash: "a".repeat(64),
            at: at.into(),
            status: "completed".into(),
            summary: String::new(),
            model: None,
            result_href: href.map(String::from),
            started_by: None,
        }
    }

    #[test]
    fn states_pass_known_words_and_name_the_rest() {
        assert_eq!(run_state("running"), "running");
        assert_eq!(run_state("unknown"), "unknown");
        assert_eq!(run_state("published"), "unknown (published)");
        assert_eq!(run_state(""), "unknown (empty)");
        assert_eq!(revdeck_state("complete"), "completed");
        assert_eq!(revdeck_state("max_turns"), "partial");
        assert_eq!(cape_state("reported"), "completed");
        assert_eq!(cape_state("failed_analysis"), "failed");
        assert_eq!(cape_state("recovered"), "unknown (recovered)");
    }

    #[test]
    fn workbench_children_become_rows_and_foreign_analyzers_do_not() {
        let doc = json!({
            "schema_version": crate::workbench_domain::SCHEMA_VERSION,
            "id": "run_abababababababababababababababababababababababababababababababab",
            "payload_sha256": "b".repeat(64),
            "owner": "alice",
            "children": [
                {"analyzer_id": "linux-sandbox", "state": "running", "summary": "", "reason": "waiting for a VM", "updated_at": "2026-12-11T10:00:00Z"},
                {"analyzer_id": "browser-check", "state": "completed", "updated_at": "2026-12-11T10:00:00Z"},
                {"analyzer_id": "deterministic", "state": "completed", "summary": "risk 12", "result_url": "/payloads/x", "updated_at": "2026-12-11T09:00:00Z"}
            ]
        });
        let rows = runs_from_workbench(&hits(vec![doc]));
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].id, "workbench:run_abababababababababababababababababababababababababababababababab:linux-sandbox");
        assert_eq!(rows[0].summary, "waiting for a VM");
        assert_eq!(rows[0].started_by.as_deref(), Some("alice"));
        assert_eq!(rows[1].result_href.as_deref(), Some("/payloads/x"));
    }

    #[test]
    fn gpu_jobs_map_to_the_llm_and_revdeck_paths() {
        let rows = runs_from_gpu(&hits(vec![
            json!({"job_id": "1", "job_type": "ghidra-triage", "ref": "c", "model": "m", "status": "completed", "requested_at": "2026-12-11T01:00:00Z", "finished_at": "2026-12-11T02:00:00Z", "attempts": 1}),
            json!({"job_id": "2", "job_type": "revdeck", "ref": "d", "model": "m", "status": "completed", "requested_at": "2026-12-11T01:00:00Z", "attempts": 2}),
            json!({"job_id": "3", "job_type": "revdeck", "ref": "e", "model": "m", "status": "queued", "requested_at": "2026-12-11T03:00:00Z", "finished_at": "", "attempts": 2}),
            json!({"job_id": "4", "job_type": "vault-rag", "ref": "f", "status": "queued"}),
        ]));
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].path, rows[0].at.as_str()), ("llm", "2026-12-11T02:00:00Z"));
        assert_eq!(rows[0].result_href.as_deref(), Some("/payloads/c/ghidra"));
        assert_eq!(rows[0].summary, "ghidra-triage · 1 attempt");
        assert_eq!((rows[1].path, rows[1].at.as_str(), rows[1].result_href.as_deref()), ("revdeck", "2026-12-11T03:00:00Z", None));
        assert_eq!(rows[1].summary, "revdeck · 2 attempts");
    }

    #[test]
    fn a_completed_job_can_have_no_assessment() {
        let rows = runs_from_sandbox(&hits(vec![
            json!({"sandbox":{"run_status":"completed"}}),
            json!({"sandbox":{"run_status":"completed","risk_score":0}}),
            json!({"sandbox":{"run_status":"failed","risk_score":0}}),
        ]));
        assert_eq!(rows[0].status, "completed");
        assert_eq!(rows[0].summary, "Assessment unavailable · no score");
        assert_eq!(rows[1].summary, "benign · risk 0");
        assert_eq!(rows[2].status, "failed");
        assert_eq!(rows[2].summary, rows[0].summary);
    }

    #[test]
    fn result_documents_map_like_the_dashboard_did() {
        let sandbox = runs_from_sandbox(&hits(vec![json!({"sandbox": {"job": "j1", "sha256": "s", "completed_at": "2026-12-11T00:00:00Z", "risk_score": 75, "platform": "Windows 11", "run_status": "completed"}})]));
        assert_eq!((sandbox[0].path, sandbox[0].summary.as_str()), ("windows-sandbox", "malicious · risk 75"));
        let cape = runs_from_cape(&hits(vec![
            json!({"cape": {"sha256": "s", "completed_at": "t", "exit_status": "ok", "cape_status": "reported", "task_id": 7, "score": 4.5}}),
            json!({"cape": {"sha256": "u", "completed_at": "t", "exit_status": "error", "cape_status": null, "task_id": null}}),
        ]));
        assert_eq!((cape[0].status.as_str(), cape[0].summary.as_str()), ("completed", "malscore 4.5"));
        assert_eq!((cape[1].status.as_str(), cape[1].summary.as_str()), ("failed", "not submitted to CAPE"));
        let ghidra = runs_from_ghidra(&json!({"hits": {"hits": [{"_source": {"ghidra": {"sha256": "g", "completed_at": "t", "exit_status": "ok"}}, "fields": {"functions": [42]}}]}}));
        assert_eq!(ghidra.len(), 2);
        assert_eq!((ghidra[0].summary.as_str(), ghidra[1].path), ("42 functions", "statictools"));
        let deck = runs_from_revdeck(&hits(vec![json!({"file": {"hash": {"sha256": "r"}}, "requested_at": "t", "revdeck": {"status": "complete", "citations": {"valid": [1, 2], "invalid": [3]}}})]));
        assert_eq!((deck[0].hash.as_str(), deck[0].status.as_str(), deck[0].summary.as_str()), ("r", "completed", "2 of 3 citations valid"));
        let yara = runs_from_yara(&hits(vec![json!({"yara": {"sha256": "y", "matches": ["a"], "scanned_at": "t"}}), json!({"yara": {}})]));
        assert_eq!((yara.len(), yara[0].summary.as_str()), (1, "1 rule matched"));
        let github = runs_from_github(&hits(vec![
            json!({"github_analysis": {"sha256": "h", "exit_status": "ok", "report_pdf": "x.pdf", "verdict": {"malicious": 3, "total": 60}}}),
            json!({"file": {"hash": {"sha256": "k"}}}),
            json!({}),
        ]));
        assert_eq!(github.len(), 2);
        assert_eq!((github[0].status.as_str(), github[0].summary.as_str()), ("unknown (published)", "3 of 60 engines flagged"));
        assert_eq!(github[1].hash, "k");
    }

    #[test]
    fn merge_keeps_the_workbench_row_and_drops_the_index_copy() {
        let merged = merge(vec![
            vec![run("workbench:r:cape", "cape", "2026-12-11T01:00:00Z", Some("/cape/x"))],
            vec![run("cape:x:t", "cape", "2026-12-11T03:00:00Z", Some("/cape/x")), run("cape:y:t", "cape", "2026-12-11T02:00:00Z", Some("/cape/y"))],
            vec![run("workbench:r:cape", "cape", "2026-12-11T05:00:00Z", None)],
        ]);
        let ids: Vec<&str> = merged.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["cape:y:t", "workbench:r:cape"]);
    }

    #[test]
    fn merge_sorts_newest_first_and_keeps_order_on_ties() {
        let merged = merge(vec![vec![
            run("a", "yara", "2026-12-11T01:00:00Z", None),
            run("b", "yara", "2026-12-11T03:00:00Z", None),
            run("c", "yara", "", None),
            run("d", "yara", "2026-12-11T03:00:00Z", None),
        ]]);
        let ids: Vec<&str> = merged.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["b", "d", "a", "c"]);
    }

    fn merged(runs: Vec<Run>) -> Merged {
        Merged { runs, missing: vec![], capped: vec![], workbench_runs: 3 }
    }

    #[test]
    fn a_page_is_filtered_paged_counted_and_formatted() {
        let mut runs = Vec::new();
        for i in 0..120 {
            let mut r = run(&format!("sandbox:{i}"), if i % 2 == 0 { "linux-sandbox" } else { "cape" }, "2026-12-11T08:05:09Z", Some("/x"));
            if i % 3 == 0 {
                r.status = "failed".into();
            }
            runs.push(r);
        }
        let m = merged(runs);
        let q = RunsQuery { tab: Some("sandbox".into()), page: Some(2), size: Some(25), ..Default::default() };
        let answer = page_answer(&m, &q, &TimeDisplay::absolute_utc()).unwrap();
        assert_eq!(answer["total"], 60);
        assert_eq!(answer["pages"], 3);
        assert_eq!(answer["rows"].as_array().unwrap().len(), 25);
        assert_eq!(answer["range_text"], "26–50 of 60");
        assert_eq!(answer["rows"][0]["at_display"], "11 Dec, 08:05:09 UTC");
        assert_eq!(answer["rows"][0]["path_label"], "Linux sandbox");
        assert_eq!(answer["rows"][0]["hash_display"], format!("{}…", "a".repeat(16)));
        assert_eq!(answer["rows"][0]["result_label"], format!("Open result for Linux sandbox {}", "a".repeat(12)));
        assert_eq!(answer["options"]["show_path_filter"], false);
        assert_eq!(answer["tabs"]["sandbox"], 60);
        assert_eq!(answer["tabs"]["cape"], 60);
        assert_eq!(answer["tabs"]["workbench"], 3);
        // Status facet within the tab: 20 of the 60 linux-sandbox runs failed.
        let failed = answer["options"]["statuses"].as_array().unwrap().iter().find(|o| o["value"] == "failed").unwrap()["count"].clone();
        assert_eq!(failed, 20);
        let q = RunsQuery { status: Some("failed".into()), page: Some(99), ..Default::default() };
        let answer = page_answer(&m, &q, &TimeDisplay::absolute_utc()).unwrap();
        assert_eq!((answer["total"].clone(), answer["page"].clone()), (json!(40), json!(1)));
        assert_eq!(answer["empty_text"], "No run matches these filters.");
        let cape = answer["options"]["paths"].as_array().unwrap().iter().find(|o| o["value"] == "cape").unwrap()["count"].clone();
        assert_eq!(cape, 20);
    }

    #[test]
    fn bad_filters_are_refused() {
        let m = merged(vec![]);
        for q in [
            RunsQuery { tab: Some("nope".into()), ..Default::default() },
            RunsQuery { path: Some("nope".into()), ..Default::default() },
            RunsQuery { status: Some("nope".into()), ..Default::default() },
        ] {
            assert!(page_answer(&m, &q, &TimeDisplay::default()).is_err());
        }
        assert!(check_hash(Some("abc' OR 1")).is_err());
        assert_eq!(check_hash(Some(" ABC ")).unwrap().as_deref(), Some("abc"));
        let empty = page_answer(&m, &RunsQuery::default(), &TimeDisplay::default()).unwrap();
        assert_eq!((empty["total"].clone(), empty["pages"].clone(), empty["range_text"].clone()), (json!(0), json!(1), json!("")));
        assert_eq!(empty["empty_text"], "No analysis run is recorded yet.");
    }

    #[test]
    fn cursors_walk_the_merged_list_and_keep_their_row_when_newer_runs_arrive() {
        let at = |i: usize| format!("2026-12-11T08:{:02}:00Z", 59 - i);
        let runs: Vec<Run> = (0..30).map(|i| run(&format!("sandbox:{i:02}"), "cape", &at(i), None)).collect();
        let m = merged(runs.clone());
        let q = RunsQuery { size: Some(10), ..Default::default() };
        let first = page_answer(&m, &q, &TimeDisplay::absolute_utc()).unwrap();
        assert!(first["prev"].is_null());
        assert_eq!(first["rows"][9]["id"], "sandbox:09");
        let q2 = RunsQuery { size: Some(10), cursor: first["next"].as_str().map(String::from), ..Default::default() };
        let second = page_answer(&m, &q2, &TimeDisplay::absolute_utc()).unwrap();
        assert_eq!((second["rows"][0]["id"].clone(), second["page"].clone(), second["range_text"].clone()), (json!("sandbox:10"), json!(2), json!("11–20 of 30")));
        // Two newer runs arrive; the same cursor still continues after sandbox:09.
        let mut newer = runs;
        newer.push(run("sandbox:new1", "cape", "2026-12-11T09:30:00Z", None));
        newer.push(run("sandbox:new2", "cape", "2026-12-11T09:31:00Z", None));
        let moved = page_answer(&merged(merge(vec![newer])), &q2, &TimeDisplay::absolute_utc()).unwrap();
        assert_eq!(moved["rows"][0]["id"], "sandbox:10");
        let q3 = RunsQuery { size: Some(10), cursor: second["prev"].as_str().map(String::from), ..Default::default() };
        let back = page_answer(&m, &q3, &TimeDisplay::absolute_utc()).unwrap();
        assert_eq!(back["rows"][0]["id"], "sandbox:00");
        let junk = RunsQuery { cursor: Some("not a cursor".into()), ..Default::default() };
        assert!(page_answer(&m, &junk, &TimeDisplay::absolute_utc()).is_err());
    }

    #[test]
    fn a_payloads_paths_show_the_newest_run_or_why_there_is_none() {
        let hash = "a".repeat(64);
        let mut old = run("cape:1", "cape", "2026-12-01T08:00:00Z", Some("/reports/cape/1"));
        old.summary = "malscore 2".into();
        let mut new = run("cape:2", "cape", "2026-12-11T08:00:00Z", Some("/reports/cape/2"));
        new.summary = "malscore 9".into();
        let mut other = run("cape:3", "cape", "2026-12-12T08:00:00Z", None);
        other.hash = "b".repeat(64);
        let m = merged(merge(vec![vec![old, new, other]]));
        let catalog = vec![
            crate::workbench_domain::WorkbenchAnalyzer { id: "windows-sandbox".into(), applicable: false, reason: "not a Windows sample".into(), ..Default::default() },
            crate::workbench_domain::WorkbenchAnalyzer { id: "linux-sandbox".into(), applicable: true, availability: "unconfigured".into(), reason: "no golden image".into(), ..Default::default() },
            crate::workbench_domain::WorkbenchAnalyzer { id: "ghidra".into(), applicable: true, availability: "configured".into(), ..Default::default() },
        ];
        let answer = paths_answer(&hash, &m.runs, Some(&catalog), &TimeDisplay::absolute_utc());
        let row = |id: &str| answer["rows"].as_array().unwrap().iter().find(|r| r["id"] == id).unwrap().clone();
        assert_eq!(answer["rows"].as_array().unwrap().len(), PATHS.len());
        let cape = row("cape");
        assert_eq!((cape["status"].clone(), cape["detail"].clone(), cape["result_href"].clone()), (json!("completed"), json!("malscore 9"), json!("/reports/cape/2")));
        assert_eq!(cape["at_display"], "11 Dec, 08:00:00 UTC");
        assert_eq!(cape["result_label"], "CAPE result");
        assert_eq!(row("windows-sandbox")["detail"], "Not applicable to this payload: not a Windows sample");
        assert_eq!(row("linux-sandbox")["detail"], "unavailable: no golden image");
        assert_eq!(row("ghidra")["detail"], "No run recorded on this payload.");
        assert_eq!(row("yara")["detail"], "No run recorded on this payload.");
        assert!(row("yara")["status"].is_null());
        let unread = paths_answer(&hash, &[], None, &TimeDisplay::absolute_utc());
        assert_eq!(unread["rows"][5]["detail"], "No run recorded on this payload.");
    }

    #[test]
    fn notices_name_missing_and_capped_sources() {
        let m = Merged { runs: vec![], missing: vec![("cape", "the store did not answer".into())], capped: vec![("yara", 7000)], workbench_runs: 0 };
        let notes = missing_json(&m);
        assert_eq!(notes["missing_notice"]["title"], "Some results are missing: CAPE results");
        assert_eq!(notes["capped"][0]["total"], 7000);
        assert!(notes["capped_notice"].as_str().unwrap().contains("YARA results holds 7,000"));
    }
}
