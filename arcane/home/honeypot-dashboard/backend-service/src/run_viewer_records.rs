//! `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/files` and
//! `.../debug` (apiary-dashboard#612, step 4): the run viewer's bottom
//! panel, Files and Debug sections. The run's records (#4182) reshaped into
//! rows, each table written out as a display region, filtered and paged the
//! way the Network section is (`run_viewer_network::paged_region`).
//!
//! Files: every file the guest created, changed or deleted. A Windows run
//! lists `files_written` (time, operation, path, writing process and the
//! capture's origin tag); a Linux or Android run lists `changed_files`
//! (path, size and modification time). The Android runner's previews of the
//! files the app wrote (stdout, "files written by the app") fill the
//! Preview column. Important: what the sample wrote (`origin: sample`), an
//! executable or script, an alternate data stream, or a file with a preview.
//!
//! Debug: the guest's output line by line: each stdout section (the runner
//! prints `## <title>` headers, logcat among them) and stderr. Important:
//! the lines that name an error, an exception, a denial or a crash, and the
//! marker-file proofs. Per-process debug output (OutputDebugString) is not
//! captured yet (dash#612 capture need 11).

use std::collections::HashMap;

use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use crate::display::{bytes, count};
use crate::display_regions::Column;
use crate::run_viewer::{list, offset_text, payload_start, text, Failure};
use crate::run_viewer_network::{paged_region, Line, NetworkQuery};
use crate::trust::VerifiedActor;
use crate::AppState;

/// Longest cell the Debug and Preview columns show, in characters.
const CELL_CHARS: usize = 400;

/// Extensions that run code.
const RUNNABLE: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "cpl", "msi", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk", "jar", "py",
    "sh", "elf", "so", "apk", "dex",
];

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/files",
    summary = "The run viewer's Files section (apiary-dashboard#612, step 4): the files the guest created, changed or deleted, with time from payload start, operation, path, size, writing process, tags and the runner's content preview, written out as a display region, filtered and paged.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("q" = inline(Option<String>), Query, description = "Keeps the rows that contain it in any cell (any case)."),
        ("important" = inline(Option<bool>), Query, description = "`true`: only what the sample wrote, executables and scripts, alternate data streams and previewed files."),
        ("page" = inline(Option<usize>), Query, description = "Page number, from 1; 100 rows a page."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{count, count_text, region: {id, title, description, empty, tables: [{id, columns, rows, empty}], pager}}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, or no sandbox analyzer of that id in it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn files(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Query(q): Query<NetworkQuery>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (_run, child, record) = crate::run_viewer::load(&state, &headers, verified, &id, &analyzer_id).await?;
    let empty = Value::Null;
    Ok(Json(files_answer(record.as_ref().unwrap_or(&empty), &q, notice(&child.job, record.is_some()))))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/debug",
    summary = "The run viewer's Debug section (apiary-dashboard#612, step 4): the guest's output line by line (each stdout section, logcat among them, and stderr), with the section, line number and text, written out as a display region, filtered and paged.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("q" = inline(Option<String>), Query, description = "Keeps the rows that contain it in any cell (any case)."),
        ("important" = inline(Option<bool>), Query, description = "`true`: only lines naming an error, exception, denial or crash, and the marker-file proofs."),
        ("page" = inline(Option<usize>), Query, description = "Page number, from 1; 100 rows a page."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{count, count_text, region: {id, title, description, empty, tables: [{id, columns, rows, empty}], pager}}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, or no sandbox analyzer of that id in it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn debug(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Query(q): Query<NetworkQuery>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (_run, child, record) = crate::run_viewer::load(&state, &headers, verified, &id, &analyzer_id).await?;
    let empty = Value::Null;
    Ok(Json(debug_answer(record.as_ref().unwrap_or(&empty), &q, notice(&child.job, record.is_some()))))
}

fn notice(job: &str, imported: bool) -> &'static str {
    match (job.is_empty(), imported) {
        (true, _) => "This analyzer has not started a sandbox job yet.",
        (false, false) => "The sandbox has not stored this job's record yet: it is written when the job ends.",
        (false, true) => "",
    }
}

fn clip(line: &str) -> String {
    if line.chars().count() > CELL_CHARS {
        let cut: String = line.chars().take(CELL_CHARS).collect();
        format!("{cut}…")
    } else {
        line.to_string()
    }
}

fn origin_label(origin: &str) -> &'static str {
    match origin {
        "sample" => "Sample",
        "baseline" => "Baseline",
        "system" => "System",
        "tooling" => "Sandbox tooling",
        _ => "",
    }
}

/// The runner's previews of the files the app wrote: "path (N bytes): text"
/// lines under the "files written by the app" header.
fn previews(stdout: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut inside = false;
    for line in stdout.lines() {
        if let Some(title) = line.strip_prefix("## ") {
            inside = title.starts_with("files written by the app");
            continue;
        }
        if !inside {
            continue;
        }
        let Some((head, content)) = line.split_once(" bytes): ") else { continue };
        let Some((path, _size)) = head.rsplit_once(" (") else { continue };
        out.insert(path.to_string(), clip(content.trim_end()));
    }
    out
}

/// What a path is: runnable code, an alternate data stream.
fn path_tags(path: &str) -> Vec<&'static str> {
    let mut tags = Vec::new();
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let stream = name.contains(':');
    let ext = name.split(':').next().unwrap_or(name).rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    if RUNNABLE.contains(&ext.as_str()) && !stream {
        tags.push("Executable or script");
    }
    if stream {
        tags.push("Alternate data stream");
    }
    tags
}

pub(crate) fn epoch_iso(seconds: f64) -> String {
    DateTime::<Utc>::from_timestamp_millis((seconds * 1000.0) as i64).map(|at| at.to_rfc3339()).unwrap_or_default()
}

fn file_lines(sandbox: &Value) -> (Vec<Line>, &'static str) {
    let t0 = payload_start(sandbox);
    let previews = previews(text(sandbox, "stdout"));
    let written = list(sandbox, "files_written");
    if !written.is_empty() {
        let lines = written
            .iter()
            .map(|entry| {
                let path = text(entry, "path");
                let origin = text(entry, "origin");
                let mut tags: Vec<&str> = Vec::new();
                if !origin_label(origin).is_empty() {
                    tags.push(origin_label(origin));
                }
                tags.extend(path_tags(path));
                let preview = previews.get(path).cloned().unwrap_or_default();
                let important = origin == "sample" || tags.contains(&"Executable or script") || tags.contains(&"Alternate data stream") || !preview.is_empty();
                Line {
                    cells: vec![
                        ("time", offset_text(t0, text(entry, "at"))),
                        ("operation", text(entry, "op").to_string()),
                        ("path", path.to_string()),
                        ("size", entry["size"].as_u64().map(bytes).unwrap_or_default()),
                        ("process", text(entry, "process").to_string()),
                        ("tags", tags.join(", ")),
                        ("preview", preview),
                    ],
                    important,
                }
            })
            .collect();
        return (lines, "Every file the guest created, changed or deleted while it ran, with the process that wrote it and the capture's origin tag. Writes carry no PID yet (dash#612 capture need 1).");
    }
    let lines = list(sandbox, "changed_files")
        .iter()
        .filter_map(Value::as_str)
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let (path, operation, size, at) = if fields.len() >= 3 {
                let at = fields[2].trim().parse::<f64>().ok().map(epoch_iso).unwrap_or_default();
                (fields[0].to_string(), String::new(), fields[1].trim().parse::<u64>().map(bytes).unwrap_or_default(), at)
            } else {
                match line.split_once(' ') {
                    Some((op, path)) if !op.contains(['/', '\\']) => (path.to_string(), op.to_string(), String::new(), String::new()),
                    _ => (line.to_string(), String::new(), String::new(), String::new()),
                }
            };
            let tags = path_tags(&path);
            let preview = previews.get(&path).cloned().unwrap_or_default();
            let important = !tags.is_empty() || !preview.is_empty();
            Line {
                cells: vec![
                    ("time", if at.is_empty() { String::new() } else { offset_text(t0, &at) }),
                    ("operation", operation),
                    ("path", path),
                    ("size", size),
                    ("process", String::new()),
                    ("tags", tags.join(", ")),
                    ("preview", preview),
                ],
                important,
            }
        })
        .collect();
    (lines, "The files the guest changed while the run ran, from the runner's before/after listing (path, size, modification time). The writing process is not recorded for these runs (dash#612 capture need 1).")
}

/// Rows in the Files section, for the shell's count.
pub fn files_count(sandbox: &Value) -> usize {
    file_lines(sandbox).0.len()
}

fn files_answer(sandbox: &Value, q: &NetworkQuery, notice: &str) -> Value {
    let (lines, description) = file_lines(sandbox);
    let n = lines.len();
    let columns = vec![
        Column::narrow("time", "Time"),
        Column::narrow("operation", "Operation"),
        Column::code("path", "Path"),
        Column::number("size", "Size"),
        Column::code("process", "Process"),
        Column::text("tags", "Tags"),
        Column::code("preview", "Preview"),
    ];
    let region = paged_region("files", "files", "File modifications", description.into(), columns, lines, "The guest changed no file the runner recorded.", q, notice);
    json!({"count": n, "count_text": count(n as u64), "region": region})
}

fn noteworthy(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    ["error", "exception", "denied", "fatal", "crash", "failed", "marker"].iter().any(|word| lower.contains(word))
}

fn debug_lines(sandbox: &Value) -> Vec<Line> {
    let mut lines = Vec::new();
    let mut section = "Standard output".to_string();
    let mut number = 0usize;
    for line in text(sandbox, "stdout").lines() {
        if let Some(title) = line.strip_prefix("## ") {
            section = title.trim().to_string();
            number = 0;
            continue;
        }
        number += 1;
        if line.trim().is_empty() {
            continue;
        }
        lines.push(Line {
            cells: vec![("section", section.clone()), ("line", count(number as u64)), ("text", clip(line))],
            important: noteworthy(line),
        });
    }
    for (number, line) in text(sandbox, "stderr").lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        lines.push(Line {
            cells: vec![("section", "Standard error".into()), ("line", count(number as u64 + 1)), ("text", clip(line))],
            important: noteworthy(line),
        });
    }
    lines
}

/// Rows in the Debug section, for the shell's count.
pub fn debug_count(sandbox: &Value) -> usize {
    debug_lines(sandbox).len()
}

fn debug_answer(sandbox: &Value, q: &NetworkQuery, notice: &str) -> Value {
    let lines = debug_lines(sandbox);
    let n = lines.len();
    let columns = vec![Column::text("section", "Section"), Column::number("line", "Line"), Column::code("text", "Text")];
    let region = paged_region(
        "debug",
        "debug",
        "Debug output",
        "The guest's output line by line: each section the runner printed (logcat among them) and standard error. Per-process debug messages (OutputDebugString) are not captured yet (dash#612 capture need 11).".into(),
        columns,
        lines,
        "The guest wrote no output for this run.",
        q,
        notice,
    );
    json!({"count": n, "count_text": count(n as u64), "region": region})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(text: Option<&str>, important: Option<bool>) -> NetworkQuery {
        NetworkQuery { q: text.map(str::to_string), important, page: None }
    }

    fn cells(answer: &Value, column: &str) -> Vec<String> {
        answer["region"]["tables"][0]["rows"].as_array().unwrap().iter().map(|r| r["cells"][column].as_str().unwrap().to_string()).collect()
    }

    fn windows() -> Value {
        json!({
            "started_at": "2026-12-11T02:54:00Z",
            "process_tree": [{"pid": 1, "origin": "sample", "started_at": "2026-12-11T02:55:00Z"}],
            "files_written": [
                {"at": "2026-12-11T02:54:49.7Z", "op": "create", "origin": "system", "path": "C:\\Users\\u\\Downloads\\a.dll", "process": "C:\\WINDOWS\\powershell.exe"},
                {"at": "2026-12-11T02:54:49.8Z", "op": "create", "origin": "system", "path": "C:\\Users\\u\\Downloads\\a.dll:Zone.Identifier", "process": "C:\\WINDOWS\\powershell.exe"},
                {"at": "2026-12-11T02:55:01.25Z", "op": "write", "origin": "baseline", "path": "C:\\Windows\\Temp\\x.log", "process": "C:\\WINDOWS\\svchost.exe"}
            ],
            "changed_files": ["create C:\\Users\\u\\Downloads\\a.dll"]
        })
    }

    #[test]
    fn windows_files_carry_time_process_and_tags() {
        let a = files_answer(&windows(), &q(None, None), "");
        assert_eq!(a["count"], 3);
        assert_eq!(cells(&a, "time"), ["BEFORE", "BEFORE", "+1,250 ms"]);
        assert_eq!(cells(&a, "tags"), ["System, Executable or script", "System, Alternate data stream", "Baseline"]);
        assert_eq!(cells(&a, "important"), ["yes", "yes", ""]);
        let important = files_answer(&windows(), &q(None, Some(true)), "");
        assert_eq!(important["region"]["pager"]["total"], 2);
        let found = files_answer(&windows(), &q(Some("svchost"), None), "");
        assert_eq!(cells(&found, "path"), ["C:\\Windows\\Temp\\x.log"]);
    }

    #[test]
    fn android_files_come_from_the_listing_with_the_runner_previews() {
        let android = json!({
            "started_at": "2026-12-12T13:24:40Z",
            "stdout": "## install\nSuccess\n## files written by the app (small text files, first 256 bytes)\n/data/data/org.example/files/apiary-test-marker.txt (17 bytes): apiary marker ok\n## logcat lines of the app (pid-tagged), first 200\n12-12 13:25:01.000  900  900 E Example: boom exception\n12-12 13:25:02.000  900  900 I Example: fine\n",
            "stderr": "warning: something\n",
            "changed_files": ["/data/data/org.example/files/apiary-test-marker.txt\t17\t1797081941", "/data/local/tmp/x.bin\t4096\t1797081800"]
        });
        let f = files_answer(&android, &q(None, None), "");
        assert_eq!(cells(&f, "path"), ["/data/data/org.example/files/apiary-test-marker.txt", "/data/local/tmp/x.bin"]);
        assert_eq!(cells(&f, "size"), ["17 B", "4.0 KB"]);
        assert_eq!(cells(&f, "preview")[0], "apiary marker ok");
        assert_eq!(cells(&f, "important"), ["yes", ""]);
        assert_eq!(cells(&f, "time")[0], "+61,000 ms");
        let d = debug_answer(&android, &q(None, None), "");
        assert_eq!(d["count"], 5);
        assert_eq!(cells(&d, "section")[0], "install");
        assert_eq!(cells(&d, "section")[3], "logcat lines of the app (pid-tagged), first 200");
        assert_eq!(cells(&d, "section")[4], "Standard error");
        let important = debug_answer(&android, &q(None, Some(true)), "");
        assert_eq!(cells(&important, "text").len(), 2);
        assert!(cells(&important, "text")[0].contains("apiary-test-marker"));
        assert!(cells(&important, "text")[1].contains("exception"));
    }

    #[test]
    fn a_run_without_a_record_says_so() {
        let a = files_answer(&Value::Null, &q(None, None), "The sandbox has not stored this job's record yet: it is written when the job ends.");
        assert_eq!(a["count"], 0);
        assert!(a["region"]["empty"].as_str().unwrap().starts_with("The sandbox has not stored"));
    }
}
