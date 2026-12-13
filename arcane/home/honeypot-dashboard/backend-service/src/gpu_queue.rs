//! /api/v1/gpu-queue — visibility into, and abort control over, the shared
//! GPU job queue (#1611 workstream E.6, abort added in #1692). Ported from
//! dashboard/gpu_queue.go's loadGPUQueue: analysis/gpu-queue/gpu_queue.py's
//! queued/running/completed jobs, invisible before this (the issue's live
//! audit found 2 stuck queued jobs with nothing surfacing them).

use axum::{
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::analysis_runs::run_state;
use crate::contract;
use crate::display::{self, TimeDisplay};
use crate::trust::VerifiedActor;
use crate::AppState;

const INDEX: &str = "gpu-job-queue";

#[derive(Serialize)]
pub struct GpuJob {
    pub job_id: String,
    pub job_type: String,
    #[serde(rename = "ref")]
    pub reference: String,
    pub model: String,
    pub estimated_vram_mib: i64,
    pub status: String,
    pub requested_at: String,
    pub started_at: String,
    pub finished_at: String,
    pub abort_requested: bool,
    pub error: String,
    pub attempts: i64,
    /// #2928: what a completed job produced when it has nowhere else to
    /// land -- a drained `vault-rag` job's `{"answer", "citations"}`.
    /// Null for job types whose output lives elsewhere (ghidra-triage
    /// patches its result file).
    pub result: serde_json::Value,
}

#[utoipa::path(
    get,
    path = "/api/v1/gpu-queue",
    summary = "The GPU analysis queue as it stands.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list(State(state): State<AppState>) -> Result<Json<Vec<GpuJob>>, (StatusCode, String)> {
    let body = json!({
        "size": 500,
        "sort": [{"requested_at": {"order": "desc", "unmapped_type": "date"}}]
    });
    let result = state
        .es
        .search_index(&[INDEX], body)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    let text = |value: &serde_json::Value| value.as_str().unwrap_or("").to_string();
    let jobs = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|hit| {
            let source = &hit["_source"];
            GpuJob {
                job_id: text(&source["job_id"]),
                job_type: text(&source["job_type"]),
                reference: text(&source["ref"]),
                model: text(&source["model"]),
                estimated_vram_mib: source["estimated_vram_mib"].as_i64().unwrap_or(0),
                status: text(&source["status"]),
                requested_at: text(&source["requested_at"]),
                started_at: text(&source["started_at"]),
                finished_at: text(&source["finished_at"]),
                abort_requested: source["abort_requested"].as_bool().unwrap_or(false),
                error: text(&source["error"]),
                attempts: source["attempts"].as_i64().unwrap_or(0),
                result: source["result"].clone(),
            }
        })
        .collect();
    Ok(Json(jobs))
}

/// Jobs per page of `/api/v1/gpu-queue/page` unless the caller asks for another size.
pub const PAGE_SIZE: usize = 20;
/// The largest page a caller may ask for.
pub const MAX_PAGE_SIZE: usize = 100;
/// Elasticsearch's result window: no page starts past it.
const WINDOW: usize = 10_000;

/// Where a finished job of a type leaves its result: a page and the link's
/// words, or why it has none.
enum JobResult {
    Page { label: &'static str, href: fn(&str) -> String },
    None(&'static str),
}

/// A run report's page: a CAPE run is named by its SHA-256, a Linux run by its job id.
fn run_report_href(reference: &str) -> String {
    if reference.len() == 64 && reference.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)) {
        format!("/reports/cape/{reference}")
    } else {
        format!("/reports/sandbox/{reference}")
    }
}

/// Every job type the queue carries: the name it is shown by and where its
/// result is. Moved here from the dashboard's `analysisPaths.ts` (#578). The
/// drainer runs ghidra-triage, revdeck and vault-rag; the run report's
/// summary and Sigma jobs (#4146) and the LLM benchmark's leases (#4245)
/// queue here too, and so do the rules model's YARA jobs (llm_rules.py). A
/// type missing here shows by its raw name with "No page for this job type".
fn job_type(job_type: &str) -> Option<(&'static str, JobResult)> {
    Some(match job_type {
        "ghidra-triage" => {
            ("Ghidra triage", JobResult::Page { label: "Triage result", href: |r| format!("/payloads/{r}/ghidra") })
        }
        "revdeck" => ("Rev·Deck", JobResult::Page { label: "RevDeck result", href: |r| format!("/payloads/{r}/revdeck") }),
        "sandbox-report-summary" => ("Run report summary", JobResult::Page { label: "Run report", href: run_report_href }),
        "sandbox-report-sigma" => ("Run report Sigma rules", JobResult::Page { label: "Run report", href: run_report_href }),
        "vault-rag" => ("Vault question", JobResult::None("The answer is on the job itself")),
        // llm_rules.py (#4245 phase 3): the rule and its three checks land on the job.
        "rules-yara" => ("YARA rule", JobResult::None("The rule and its checks are on the job itself")),
        "llm-bench" => {
            ("LLM benchmark", JobResult::None("Benchmark lease: the scores are in the benchmark run, not on a page"))
        }
        _ => return None,
    })
}

#[derive(Deserialize, Default, Debug)]
pub struct PageQuery {
    /// A status word as the queue stores it, or `all`.
    #[serde(default)]
    pub status: Option<String>,
    /// 1-based page; past the last page answers the last.
    #[serde(default)]
    pub page: Option<usize>,
    /// A `next` or `prev` cursor of an earlier answer (apiary-dashboard#579);
    /// it replaces `page`.
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub size: Option<usize>,
    /// The IANA zone the browser reports, for the "browser" time-zone preference.
    #[serde(default)]
    pub tz: Option<String>,
}

/// A status filter as the queue stores it: one plain word of at most 64 characters.
fn status_filter(status: Option<&str>) -> Result<Option<String>, String> {
    match status.map(str::trim).filter(|s| !s.is_empty() && *s != "all") {
        None => Ok(None),
        Some(word) if word.len() <= 64 && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') => {
            Ok(Some(word.to_string()))
        }
        Some(_) => Err("status takes a single word".into()),
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

/// One job as the queue's table shows it: the raw values, and beside them
/// every cell already written out for the operator.
fn job_row(source: &Value, time: &TimeDisplay, now: DateTime<Utc>) -> Value {
    let kind = text(&source["job_type"]);
    let reference = text(&source["ref"]);
    let raw_status = text(&source["status"]);
    let requested = text(&source["requested_at"]);
    let started = text(&source["started_at"]);
    let finished = text(&source["finished_at"]);
    let error = text(&source["error"]);
    let vram = source["estimated_vram_mib"].as_i64().unwrap_or(0);
    let known = job_type(kind);
    let type_label = known.as_ref().map_or(kind, |(name, _)| name).to_string();
    // When it ran: how long it has been running, when it finished, or that it waits.
    let ran = if raw_status == "running" && !started.is_empty() {
        match DateTime::parse_from_rfc3339(started) {
            Ok(at) => format!("running {}", display::duration_ms((now - at.with_timezone(&Utc)).num_milliseconds())),
            Err(_) => format!("since {}", time.absolute(started)),
        }
    } else if !finished.is_empty() {
        format!("finished {}", time.absolute(finished))
    } else if !started.is_empty() {
        format!("since {}", time.absolute(started))
    } else {
        "waiting".to_string()
    };
    let short = reference.get(..12).unwrap_or(reference);
    let mut result = json!({"href": null, "text": null, "label": null, "note": "—"});
    match (&known, raw_status) {
        (Some((name, JobResult::Page { label, href })), "completed") => {
            result = json!({"href": href(reference), "text": label, "label": format!("{label} for {name} {short}"), "note": null});
        }
        (Some((_, JobResult::None(why))), "completed") => result["note"] = json!(why),
        (None, "completed") => result["note"] = json!("No page for this job type"),
        (_, "failed") => {
            result["note"] = json!(format!("Failed: {}", if error.is_empty() { "no reason recorded" } else { error }))
        }
        _ => {}
    }
    json!({
        "job_id": text(&source["job_id"]),
        "job_type": kind,
        "type_label": type_label,
        "ref": reference,
        "model": text(&source["model"]),
        "status": run_state(raw_status),
        "status_raw": raw_status,
        "attempts": source["attempts"].as_i64().unwrap_or(0),
        "vram_mib": vram,
        "vram_display": display::gib_from_mib(vram),
        "requested_at": requested,
        "requested_display": time.absolute(requested),
        "started_at": started,
        "finished_at": finished,
        "ran_display": ran,
        "error": error,
        "abort_requested": source["abort_requested"].as_bool().unwrap_or(false),
        "abortable": raw_status == "queued",
        "abort_label": format!("Abort {kind} {}", text(&source["job_id"])),
        "result_href": result["href"],
        "result_text": result["text"],
        "result_label": result["label"],
        "result_note": result["note"],
    })
}

/// Where a page of jobs starts: an offset (the first page, or a page number
/// from an old link), or the rows after or before a job a cursor names
/// (`search_after` on the sort, so a page continues from that job).
#[derive(Debug, Clone, PartialEq)]
enum Start {
    Offset(usize),
    After(Vec<Value>),
    Before(Vec<Value>),
}

/// The search for one page of jobs, newest first, with the status counts.
/// A page before a job reads backwards from it; the caller turns it round.
fn page_search(status: Option<&str>, start: &Start, size: usize) -> Value {
    let query = match status {
        Some(word) => json!({"bool": {"filter": [{"term": {"status.keyword": word}}]}}),
        None => json!({"match_all": {}}),
    };
    let order = if matches!(start, Start::Before(_)) { "asc" } else { "desc" };
    let mut body = json!({
        "from": 0,
        "size": size,
        "track_total_hits": true,
        "query": query,
        "sort": [
            {"requested_at": {"order": order, "unmapped_type": "date"}},
            {"job_id": {"order": order, "unmapped_type": "keyword"}}
        ],
        // Over every job, whatever the status filter: the filter's own choices.
        "aggs": {"all": {"global": {}, "aggs": {"statuses": {"terms": {"field": "status.keyword", "size": 50}}}}},
    });
    match start {
        Start::Offset(from) => body["from"] = json!(from),
        Start::After(key) | Start::Before(key) => body["search_after"] = json!(key),
    }
    body
}

/// The answer for one page: the rows, the pager, the status filter with its
/// counts (over the whole queue), and the texts.
/// `start` is the position of the page's first job in the whole list; a
/// page read backwards (`reversed`) is turned round here.
fn page_answer(
    result: &Value,
    status: Option<&str>,
    start: usize,
    reversed: bool,
    size: usize,
    time: &TimeDisplay,
    now: DateTime<Utc>,
) -> Value {
    let total = result["hits"]["total"]["value"].as_u64().unwrap_or(0) as usize;
    let pages = total.div_ceil(size).max(1);
    let mut hits: Vec<&Value> = result["hits"]["hits"].as_array().into_iter().flatten().collect();
    if reversed {
        hits.reverse();
    }
    let rows: Vec<Value> = hits.iter().map(|hit| job_row(&hit["_source"], time, now)).collect();
    let key = |hit: &Value| hit["sort"].as_array().cloned().unwrap_or_default();
    use crate::keyset_cursor::{encode, Dir};
    let next = match hits.last() {
        Some(last) if start + hits.len() < total && !key(last).is_empty() => Some(encode(Dir::After, key(last), start + hits.len() - 1)),
        _ => None,
    };
    let prev = match hits.first() {
        Some(first) if start > 0 && !key(first).is_empty() => Some(encode(Dir::Before, key(first), start)),
        _ => None,
    };
    let page = (start.div_ceil(size) + 1).min(pages);
    let buckets: Vec<(String, u64)> = result["aggregations"]["all"]["statuses"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|b| (text(&b["key"]).to_string(), b["doc_count"].as_u64().unwrap_or(0)))
        .collect();
    let all: u64 = buckets.iter().map(|(_, n)| n).sum();
    let mut statuses = vec![json!({"value": "all", "label": format!("All statuses ({})", display::count(all)), "count": all})];
    statuses.extend(buckets.iter().filter(|(word, _)| !word.is_empty()).map(|(word, n)| {
        json!({"value": word, "label": format!("{} ({})", run_state(word), display::count(*n)), "count": n})
    }));
    if let Some(word) = status {
        if !buckets.iter().any(|(w, _)| w == word) {
            statuses.push(json!({"value": word, "label": format!("{} (0)", run_state(word)), "count": 0}));
        }
    }
    let range_text = crate::keyset_cursor::range_text(start, rows.len(), total);
    json!({
        "rows": rows,
        "page": page,
        "pages": pages,
        "size": size,
        "total": total,
        "next": next,
        "prev": prev,
        "range_text": range_text,
        "filters": {"status": status.unwrap_or("all")},
        "options": {"statuses": statuses},
        "empty_text": if status.is_some() { "No job has this status." } else { "The GPU queue holds no job." },
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/gpu-queue/page",
    summary = "One page of the GPU queue, newest first, filtered by status, with the status counts and every value formatted for the caller (apiary-dashboard#578).",
    params(
        ("status" = inline(Option<String>), Query, description = "A status word as the queue stores it (`queued`, `running`, `completed`, `failed`, `aborted`, ...), or `all`."),
        ("page" = inline(Option<contract::PositiveCount>), Query, description = "1-based page; past the last page answers the last."),
        ("cursor" = inline(Option<String>), Query, description = "The `next` or `prev` cursor of an earlier answer (apiary-dashboard#579): the jobs after (or before) the job it names, read with search_after. Replaces `page`. Cursors do not expire."),
        ("size" = inline(Option<contract::PositiveCount>), Query, description = "Jobs per page, default 20, at most 100."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// GET /api/v1/gpu-queue/page: the queue as the workbench tab shows it. The
/// dashboard used to read all of it (`list`: about 140 KB for 276 jobs) and
/// format every row in the browser, which held the tab's main thread for
/// about 1.4 s; it now renders this page as it comes.
pub async fn page(
    State(state): State<AppState>,
    verified: Option<Extension<VerifiedActor>>,
    Query(q): Query<PageQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let status = status_filter(q.status.as_deref()).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    let size = q.size.unwrap_or(PAGE_SIZE).clamp(1, MAX_PAGE_SIZE);
    let cursor = crate::keyset_cursor::decode(q.cursor.as_deref()).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    let subject = verified.as_ref().map(|Extension(v)| v.subject.as_str());
    let bad = |error: anyhow::Error| {
        tracing::warn!(error = %error, "gpu queue page: search failed");
        (StatusCode::BAD_GATEWAY, "the GPU queue could not be read".to_string())
    };
    use crate::keyset_cursor::Dir;
    // Where the page starts, and its first job's position in the list.
    let (start, at) = match cursor {
        Some(c) if c.dir == Dir::After => (Start::After(c.key), c.at + 1),
        // The page before a job near the top is the first page, whole.
        Some(c) if c.at > size => (Start::Before(c.key), c.at - size),
        Some(_) => (Start::Offset(0), 0),
        None => {
            let from = ((q.page.unwrap_or(1).max(1) - 1) * size).min(WINDOW - size);
            (Start::Offset(from), from)
        }
    };
    let search = |start: Start| state.es.search_index(&[INDEX], page_search(status.as_deref(), &start, size));
    let reversed = matches!(start, Start::Before(_));
    let (result, time) = tokio::join!(search(start), crate::preferences::time_display(&state, subject, q.tz.as_deref()));
    let mut result = result.map_err(bad)?;
    let mut at = at;
    let total = result["hits"]["total"]["value"].as_u64().unwrap_or(0) as usize;
    let empty = result["hits"]["hits"].as_array().is_none_or(Vec::is_empty);
    if empty && total > 0 && !reversed && at > 0 {
        // Past the end (an old page number, or a cursor at the last job): the last page.
        at = ((total - 1) / size * size).min(WINDOW - size);
        result = search(Start::Offset(at)).await.map_err(bad)?;
    }
    Ok(Json(page_answer(&result, status.as_deref(), at, reversed, size, &time, Utc::now())))
}

#[utoipa::path(
    post,
    path = "/api/v1/gpu-queue/{job_id}/abort",
    summary = "Abort a queued or running GPU job.",
    params(
        ("job_id" = inline(String), Path, description = "GPU job to abort."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// POST /api/v1/gpu-queue/{job_id}/abort — request cancellation of a queued job.
///
/// This is the exact equivalent of gpu_queue.py's `request_abort`: set
/// `abort_requested` on the job document, whose `_id` is the job_id itself
/// (see that module's `enqueue`). Deliberately nothing more.
///
/// **It only has an effect while the job is still `queued`.** The drainer
/// checks the flag once, before committing to the Ollama call
/// (analysis/ghidra/worker/gpu-queue-drain.py:53, which moves the job to
/// `aborted`); cancelling an in-flight generation is out of scope by the same
/// contract documented at analysis/gpu-queue/gpu_queue.py:51. Setting it on a
/// running or finished job is harmless and simply does nothing, which is why
/// this does not read the job first to reject those states — the queue is
/// racy by nature and a job can finish between the operator seeing the row
/// and clicking. Refusing here would only convert a harmless no-op into a
/// confusing error.
pub async fn abort(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    state
        .es
        .update_doc(INDEX, &job_id, json!({"abort_requested": true}))
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(json!({"ok": true, "job_id": job_id, "abort_requested": true})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-11T18:00:00Z").unwrap().with_timezone(&Utc)
    }

    fn job(kind: &str, status: &str) -> Value {
        json!({
            "job_id": format!("{kind}-{status}"), "job_type": kind, "ref": "a".repeat(64), "model": "qwen",
            "estimated_vram_mib": 18_000, "status": status, "requested_at": "2026-12-11T17:00:00Z",
            "started_at": "", "finished_at": "", "error": "", "attempts": 1, "abort_requested": false,
        })
    }

    #[test]
    fn rows_carry_every_cell_written_out() {
        let utc = TimeDisplay::absolute_utc();
        let mut done = job("ghidra-triage", "completed");
        done["finished_at"] = json!("2026-12-11T17:30:00Z");
        let row = job_row(&done, &utc, now());
        assert_eq!(row["type_label"], "Ghidra triage");
        assert_eq!(row["vram_display"], "17.6 GB");
        assert_eq!(row["requested_display"], "11 Dec, 17:00:00 UTC");
        assert_eq!(row["ran_display"], "finished 11 Dec, 17:30:00 UTC");
        assert_eq!(row["result_href"], format!("/payloads/{}/ghidra", "a".repeat(64)));
        assert_eq!(row["result_text"], "Triage result");
        assert_eq!(row["result_label"], "Triage result for Ghidra triage aaaaaaaaaaaa");
        assert_eq!(row["result_note"], Value::Null);
        assert_eq!(row["abortable"], false);

        let mut running = job("revdeck", "running");
        running["started_at"] = json!("2026-12-11T17:54:57Z");
        let row = job_row(&running, &utc, now());
        assert_eq!(row["ran_display"], "running 5 m 3 s");
        assert_eq!(row["result_note"], "—");

        let queued = job_row(&job("revdeck", "queued"), &utc, now());
        assert_eq!((queued["ran_display"].as_str(), queued["abortable"].as_bool()), (Some("waiting"), Some(true)));
        assert_eq!(queued["abort_label"], "Abort revdeck revdeck-queued");

        assert_eq!(job_row(&job("revdeck", "failed"), &utc, now())["result_note"], "Failed: no reason recorded");
        assert_eq!(job_row(&job("vault-rag", "completed"), &utc, now())["result_note"], "The answer is on the job itself");
        assert_eq!(job_row(&job("rules-yara", "completed"), &utc, now())["type_label"], "YARA rule");
        let strange = job_row(&job("new-kind", "published"), &utc, now());
        assert_eq!((strange["type_label"].as_str(), strange["status"].as_str()), (Some("new-kind"), Some("unknown (published)")));
        assert_eq!(job_row(&job("new-kind", "completed"), &utc, now())["result_note"], "No page for this job type");
    }

    #[test]
    fn run_reports_link_cape_by_digest_and_sandbox_by_job() {
        assert_eq!(run_report_href(&"b".repeat(64)), format!("/reports/cape/{}", "b".repeat(64)));
        assert_eq!(run_report_href("job-17"), "/reports/sandbox/job-17");
        assert_eq!(run_report_href(&"B".repeat(64)), format!("/reports/sandbox/{}", "B".repeat(64)));
    }

    #[test]
    fn the_page_counts_every_status_and_says_where_it_is() {
        let result = json!({
            "hits": {"total": {"value": 45}, "hits": [{"_source": job("revdeck", "queued")}]},
            "aggregations": {"all": {"statuses": {"buckets": [
                {"key": "completed", "doc_count": 40}, {"key": "queued", "doc_count": 5}
            ]}}},
        });
        let answer = page_answer(&result, None, 40, false, 20, &TimeDisplay::absolute_utc(), now());
        assert_eq!(answer["pages"], 3);
        assert_eq!(answer["range_text"], "41–41 of 45");
        assert_eq!(answer["options"]["statuses"][0]["label"], "All statuses (45)");
        assert_eq!(answer["options"]["statuses"][2]["label"], "queued (5)");
        let filtered = page_answer(&result, Some("aborted"), 0, false, 20, &TimeDisplay::absolute_utc(), now());
        assert_eq!(filtered["options"]["statuses"][3]["value"], "aborted");
        assert_eq!(filtered["filters"]["status"], "aborted");
        assert_eq!(filtered["empty_text"], "No job has this status.");
    }

    #[test]
    fn a_status_is_one_plain_word() {
        assert_eq!(status_filter(Some("all")), Ok(None));
        assert_eq!(status_filter(None), Ok(None));
        assert_eq!(status_filter(Some("queued")), Ok(Some("queued".into())));
        assert!(status_filter(Some("queued\" OR *")).is_err());
    }

    #[test]
    fn the_search_filters_on_the_keyword_form_and_counts_globally() {
        let body = page_search(Some("queued"), &Start::Offset(40), 20);
        assert_eq!(body["query"]["bool"]["filter"][0]["term"]["status.keyword"], "queued");
        assert_eq!((body["from"].as_u64(), body["size"].as_u64()), (Some(40), Some(20)));
        assert!(body["aggs"]["all"]["global"].is_object());
        assert!(body.get("search_after").is_none());
    }

    #[test]
    fn a_cursor_reads_after_its_job_and_a_page_before_reads_backwards() {
        let key = vec![json!(1_797_000_000_000_i64), json!("job-9")];
        let after = page_search(None, &Start::After(key.clone()), 20);
        assert_eq!((after["search_after"].clone(), after["sort"][0]["requested_at"]["order"].clone()), (json!(key), json!("desc")));
        let before = page_search(None, &Start::Before(key.clone()), 20);
        assert_eq!(before["sort"][0]["requested_at"]["order"], "asc");
        assert_eq!(before["sort"][1]["job_id"]["order"], "asc");
        // Read backwards, the answer is turned round and names both neighbours.
        let hit = |id: &str, t: i64| json!({"_source": job("revdeck", "completed"), "sort": [t, id]});
        let result = json!({"hits": {"total": {"value": 60}, "hits": [hit("b", 2), hit("a", 3)]},
            "aggregations": {"all": {"statuses": {"buckets": []}}}});
        let answer = page_answer(&result, None, 20, true, 2, &TimeDisplay::absolute_utc(), now());
        let next = crate::keyset_cursor::decode(answer["next"].as_str()).unwrap().unwrap();
        assert_eq!((next.key, next.at), (vec![json!(2), json!("b")], 21));
        let prev = crate::keyset_cursor::decode(answer["prev"].as_str()).unwrap().unwrap();
        assert_eq!((prev.key, prev.at), (vec![json!(3), json!("a")], 20));
        assert_eq!(answer["page"], 11);
        assert_eq!(answer["range_text"], "21–22 of 60");
    }
}
