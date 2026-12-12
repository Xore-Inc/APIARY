//! `GET /api/v1/workbench/runs/{id}/records/{analyzer_id}` (#4182): what one
//! sandbox analyzer of a run recorded, written out for the run view.
//!
//! Three regions, each ready to print:
//! - `output`: the guest's standard output cut at its `## ` headings (the
//!   Android runner's install, launch, files and logcat sections), then
//!   standard error and the runner's log. Each is an excerpt: its first
//!   `OUTPUT_LINES` lines, each at most `LINE_CHARS` characters, with a note
//!   saying how much was left out.
//! - `files`: the files the run created or changed, from the record's
//!   `changed_files` (the runner's `files-created-or-changed.tsv`, or the
//!   Windows guest's `op path` lines), with the operation, writing process
//!   and time from `files_written`, and the content preview the runner
//!   printed for a small text file.
//! - `artifacts`: the files the job exported (`sandbox-export-artifacts-v1`),
//!   each with its download link.
//!
//! The record is `sandbox-analysis-v1/_doc/sandbox:{job}`, the job the child
//! names. Scoped like the run view: the caller's own runs, every account's
//! for a verified administrator. An administrator's read only
//! (`trust::ADMIN_READ_ROUTES`): it lists raw guest output and the run's
//! downloads.

use std::collections::HashMap;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::display::{bytes, TimeDisplay};
use crate::trust::VerifiedActor;
use crate::workbench_domain::WorkbenchChild;
use crate::AppState;

const SANDBOX_INDEX: &str = "sandbox-analysis-v1";
/// Lines shown per output section.
const OUTPUT_LINES: usize = 80;
/// Characters shown per output line.
const LINE_CHARS: usize = 400;
/// File rows shown.
const FILE_ROWS: usize = 200;

#[derive(Deserialize, Default, Debug)]
pub struct RecordsQuery {
    #[serde(default)]
    pub tz: Option<String>,
}

fn error(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error": message.into()})))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/records/{analyzer_id}",
    summary = "What one sandbox analyzer of a run recorded, for the run view (#4182): its output excerpts (standard output by section, logcat included; standard error; the runner's log), the files it created or changed with their content previews, and the files it exported with their download links.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run: linux-sandbox, windows-sandbox, windows-ghosts or browser-check."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{job, imported, notice, output: [{title, text, note, open}], files: {rows: [{id, path, operation, size, modified, process, preview}], note, empty_text}, artifacts: {rows: [{filename, kind, size, href}], empty_text}}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, or no sandbox analyzer of that id in it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn records(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Query(q): Query<RecordsQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    let scope = crate::workbench_api::run_list_scope(verified, &actor);
    let run = crate::workbench_es::view_run_in_scope(&state.es, &id, scope)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "workbench record not found"))?;
    let child = sandbox_child(&run.children, &analyzer_id).ok_or_else(|| error(StatusCode::NOT_FOUND, "no such sandbox analyzer in this run"))?;
    let time = crate::preferences::time_display(&state, verified.map(|v| v.subject.as_str()), q.tz.as_deref()).await;
    if child.job.is_empty() {
        return Ok(Json(answer("", None, Vec::new(), &time)));
    }
    let doc_id = format!("sandbox:{}", child.job);
    let (record, artifacts) = tokio::join!(
        state.es.get_doc(SANDBOX_INDEX, &doc_id),
        crate::artifacts::sandbox_rows(&state.es, &child.job),
    );
    let record = record.map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
    let artifacts = artifacts.map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
    Ok(Json(answer(&child.job, record.as_ref().map(|doc| &doc["sandbox"]), artifacts, &time)))
}

fn sandbox_child<'a>(children: &'a [WorkbenchChild], analyzer_id: &str) -> Option<&'a WorkbenchChild> {
    children
        .iter()
        .find(|child| child.analyzer_id == analyzer_id && crate::payload_runs::SANDBOX_ANALYZERS.contains(&analyzer_id))
}

/// The answer for one job. `sandbox` is the record's `sandbox` object, `None`
/// before the importer has stored it. Pure.
fn answer(job: &str, sandbox: Option<&Value>, artifacts: Vec<Value>, time: &TimeDisplay) -> Value {
    let notice = match (job.is_empty(), sandbox.is_some()) {
        (true, _) => "This analyzer has not started a sandbox job yet.",
        (false, false) => "The sandbox has not stored this job's record yet: it is written when the job ends.",
        (false, true) => "",
    };
    let empty = Value::Null;
    let sandbox = sandbox.unwrap_or(&empty);
    let stdout = text_field(sandbox, "stdout");
    let previews = previews(stdout);
    let (files, files_total) = file_rows(sandbox, &previews, time);
    let files_note = if files_total > files.len() {
        format!("The first {} of {} files.", files.len(), files_total)
    } else {
        String::new()
    };
    let artifact_rows: Vec<Value> = artifacts
        .iter()
        .map(|row| {
            let filename = row["filename"].as_str().unwrap_or("");
            json!({
                "filename": filename,
                "kind": row["kind"].as_str().unwrap_or(""),
                "size": row["size_bytes"].as_u64().map(bytes).unwrap_or_default(),
                "href": format!("/api/artifact/sandbox/{}/{}", encode(job), encode(filename)),
            })
        })
        .collect();
    json!({
        "job": job,
        "imported": !sandbox.is_null(),
        "notice": notice,
        "output": output_sections(sandbox),
        "files": {
            "rows": files,
            "note": files_note,
            "empty_text": "This run recorded no created or changed files.",
        },
        "artifacts": {
            "rows": artifact_rows,
            "empty_text": "This job exported no files (yet: they are imported when the job ends).",
        },
    })
}

fn text_field<'a>(sandbox: &'a Value, key: &str) -> &'a str {
    sandbox[key].as_str().unwrap_or("")
}

/// Standard output cut at its `## ` headings, then standard error and the
/// runner's log, each an excerpt. Empty ones are left out.
fn output_sections(sandbox: &Value) -> Vec<Value> {
    let mut sections: Vec<(String, Vec<&str>)> = Vec::new();
    let mut current = ("Standard output".to_string(), Vec::new());
    for line in text_field(sandbox, "stdout").lines() {
        if let Some(title) = line.strip_prefix("## ") {
            sections.push(std::mem::replace(&mut current, (title.trim().to_string(), Vec::new())));
        } else {
            current.1.push(line);
        }
    }
    sections.push(current);
    for (key, title) in [("stderr", "Standard error"), ("runner_log", "Runner log")] {
        sections.push((title.into(), text_field(sandbox, key).lines().collect()));
    }
    sections
        .into_iter()
        .filter(|(_, lines)| lines.iter().any(|line| !line.trim().is_empty()))
        .enumerate()
        .map(|(index, (title, lines))| excerpt(&title, &lines, index == 0 || title.contains("logcat") || title.starts_with("files written by")))
        .collect()
}

/// One section's excerpt. `open`: the view shows it unfolded (the first
/// section, the logcat lines and the files the run wrote with their content,
/// the proof most runs are opened for).
fn excerpt(title: &str, lines: &[&str], open: bool) -> Value {
    let shown: Vec<String> = lines.iter().take(OUTPUT_LINES).map(|line| clip(line, LINE_CHARS)).collect();
    let note = if lines.len() > OUTPUT_LINES {
        format!("The first {OUTPUT_LINES} of {} lines.", lines.len())
    } else {
        String::new()
    };
    json!({"title": title, "text": shown.join("\n"), "note": note, "open": open})
}

fn clip(line: &str, max: usize) -> String {
    match line.char_indices().nth(max) {
        Some((at, _)) => format!("{}…", &line[..at]),
        None => line.to_string(),
    }
}

/// The content previews the runners print under "files written by the app"
/// (Android) or "files written by the run" (Linux, the ELF runner):
/// `path (N bytes): first bytes`, by path.
fn previews(stdout: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut inside = false;
    for line in stdout.lines() {
        if let Some(title) = line.strip_prefix("## ") {
            inside = title.starts_with("files written by");
            continue;
        }
        if !inside {
            continue;
        }
        let Some((head, content)) = line.split_once(" bytes): ") else { continue };
        let Some((path, _size)) = head.rsplit_once(" (") else { continue };
        out.insert(path.to_string(), clip(content.trim_end(), LINE_CHARS));
    }
    out
}

/// One row per created or changed file, at most `FILE_ROWS`, and how many
/// there were. `changed_files` holds `path\tsize\tmtime` lines (Linux and
/// Android runners) or `op path` lines (Windows guest); `files_written`
/// adds the operation, the process and the time where a path matches.
fn file_rows(sandbox: &Value, previews: &HashMap<String, String>, time: &TimeDisplay) -> (Vec<Value>, usize) {
    let written: HashMap<&str, &Value> = sandbox["files_written"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry["path"].as_str().map(|path| (path, entry)))
        .collect();
    let lines: Vec<&str> = sandbox["changed_files"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|line| !line.trim().is_empty())
        .collect();
    let rows = lines
        .iter()
        .take(FILE_ROWS)
        .enumerate()
        .map(|(index, line)| {
            let (path, operation, size, modified) = parse_changed(line, time);
            let entry = written.get(path.as_str()).copied().unwrap_or(&Value::Null);
            let operation = if operation.is_empty() { entry["op"].as_str().unwrap_or("").to_string() } else { operation };
            let modified = if modified.is_empty() {
                entry["at"].as_str().map(|at| time.absolute(at)).unwrap_or_default()
            } else {
                modified
            };
            json!({
                "id": index,
                "path": path,
                "operation": operation,
                "size": size,
                "modified": modified,
                "process": entry["process"].as_str().unwrap_or(""),
                "preview": previews.get(&path).cloned().unwrap_or_default(),
            })
        })
        .collect();
    (rows, lines.len())
}

/// `(path, operation, size, modified)` of one `changed_files` line.
fn parse_changed(line: &str, time: &TimeDisplay) -> (String, String, String, String) {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() >= 3 {
        let size = fields[1].trim().parse::<u64>().map(bytes).unwrap_or_default();
        let modified = fields[2]
            .trim()
            .parse::<f64>()
            .ok()
            .and_then(|secs| chrono::DateTime::from_timestamp(secs.trunc() as i64, 0))
            .map(|at| time.absolute(&at.to_rfc3339()))
            .unwrap_or_default();
        return (fields[0].to_string(), String::new(), size, modified);
    }
    match line.split_once(' ') {
        Some((op, path)) if !op.contains(['/', '\\']) => (path.to_string(), op.to_string(), String::new(), String::new()),
        _ => (line.to_string(), String::new(), String::new(), String::new()),
    }
}

/// A path segment, percent-encoded like the dashboard's
/// `encodeURIComponent`.
pub(crate) fn encode(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn android() -> Value {
        json!({
            "stdout": "## install\nSuccess\n## files written by the app (small text files, first 256 bytes)\n/data/data/app/files/marker.txt (70 bytes): APIARY-TEST token=abc \n## logcat lines of the app (pid-tagged), first 200\n12-12 14:25:06.983 W app: started\n## new processes\n",
            "stderr": "",
            "runner_log": "",
            "changed_files": [
                "/data/data/app/cache/base.art\t12288\t1797081912",
                "/data/data/app/files/marker.txt\t70\t1797081907"
            ],
            "files_written": [
                {"at": "2026-12-12T13:25:07Z", "op": "written", "path": "/data/data/app/files/marker.txt", "process": ""}
            ]
        })
    }

    #[test]
    fn android_output_splits_at_headings_and_drops_empty_sections() {
        let out = output_sections(&android());
        let titles: Vec<&str> = out.iter().map(|s| s["title"].as_str().unwrap()).collect();
        assert_eq!(titles, ["install", "files written by the app (small text files, first 256 bytes)", "logcat lines of the app (pid-tagged), first 200"]);
        assert_eq!(out[2]["text"], "12-12 14:25:06.983 W app: started");
        assert_eq!(out[2]["note"], "");
        assert_eq!(out.iter().map(|s| s["open"].as_bool().unwrap()).collect::<Vec<_>>(), [true, true, true]);
    }

    /// The Linux runner (an ELF run, #4182) heads its previews "files written
    /// by the run"; the content reaches the file's row and its section is
    /// unfolded.
    #[test]
    fn linux_elf_files_carry_their_content_preview() {
        let elf = json!({
            "stdout": "APIARY-TEST benign linux/arm64 pid 721\nAPIARY-TEST done\n\n## files written by the run (small text files, first 256 bytes)\n/home/u/apiary-test-marker.txt (80 bytes): APIARY-TEST token=f1 arch=arm64 \n",
            "changed_files": ["/home/u/26a34c7d\t5636256\t1797109976.7280000000", "/home/u\t4096\t1797109978.4440000000", "/home/u/apiary-test-marker.txt\t80\t1797109978.4640000000"],
        });
        let out = output_sections(&elf);
        assert_eq!(out[1]["title"], "files written by the run (small text files, first 256 bytes)");
        assert_eq!(out[1]["text"], "/home/u/apiary-test-marker.txt (80 bytes): APIARY-TEST token=f1 arch=arm64 ");
        assert_eq!(out[1]["open"], true);
        let time = TimeDisplay::absolute_utc();
        let (rows, total) = file_rows(&elf, &previews(elf["stdout"].as_str().unwrap()), &time);
        assert_eq!(total, 3);
        assert_eq!(rows[2]["preview"], "APIARY-TEST token=f1 arch=arm64");
        assert_eq!(rows[0]["preview"], "");
    }

    #[test]
    fn long_output_is_an_excerpt_that_says_so() {
        let many: Vec<String> = (0..100).map(|i| format!("line {i} {}", "x".repeat(500))).collect();
        let out = output_sections(&json!({"runner_log": many.join("\n")}));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["title"], "Runner log");
        assert_eq!(out[0]["note"], "The first 80 of 100 lines.");
        let first = out[0]["text"].as_str().unwrap().lines().next().unwrap();
        assert_eq!(first.chars().count(), LINE_CHARS + 1);
        assert!(first.ends_with('…'));
    }

    #[test]
    fn android_files_carry_size_time_operation_and_preview() {
        let time = TimeDisplay::absolute_utc();
        let a = android();
        let (rows, total) = file_rows(&a, &previews(a["stdout"].as_str().unwrap()), &time);
        assert_eq!(total, 2);
        assert_eq!(rows[1]["path"], "/data/data/app/files/marker.txt");
        assert_eq!(rows[1]["id"], 1);
        assert_eq!(rows[1]["size"], "70 B");
        assert_eq!(rows[1]["operation"], "written");
        assert_eq!(rows[1]["preview"], "APIARY-TEST token=abc");
        assert_eq!(rows[1]["modified"], time.absolute("2026-12-12T13:25:07Z"));
        assert_eq!(rows[0]["preview"], "");
    }

    #[test]
    fn windows_lines_carry_the_operation_and_the_writing_process() {
        let time = TimeDisplay::absolute_utc();
        let doc = json!({
            "changed_files": ["create C:\\Users\\u\\Downloads\\a.dll"],
            "files_written": [{"at": "2026-12-11T02:54:49.7114702Z", "op": "create", "path": "C:\\Users\\u\\Downloads\\a.dll", "process": "C:\\Windows\\powershell.exe"}]
        });
        let (rows, _) = file_rows(&doc, &HashMap::new(), &time);
        assert_eq!(rows[0]["path"], "C:\\Users\\u\\Downloads\\a.dll");
        assert_eq!(rows[0]["operation"], "create");
        assert_eq!(rows[0]["process"], "C:\\Windows\\powershell.exe");
        assert_eq!(rows[0]["modified"], time.absolute("2026-12-11T02:54:49.7114702Z"));
    }

    #[test]
    fn the_answer_links_each_artifact_and_says_when_the_record_is_missing() {
        let time = TimeDisplay::absolute_utc();
        let artifacts = vec![json!({"filename": "a b.pcap", "kind": "host_pcap", "size_bytes": 2048})];
        let answer = answer("linux-1", None, artifacts, &time);
        assert_eq!(answer["imported"], false);
        assert!(answer["notice"].as_str().unwrap().contains("has not stored"));
        assert_eq!(answer["artifacts"]["rows"][0]["href"], "/api/artifact/sandbox/linux-1/a%20b.pcap");
        assert_eq!(answer["artifacts"]["rows"][0]["size"], "2.0 KB");
        assert_eq!(answer["output"], json!([]));
        let none = super::answer("", None, Vec::new(), &time);
        assert!(none["notice"].as_str().unwrap().contains("not started"));
    }

    #[test]
    fn only_a_sandbox_analyzer_has_records() {
        let child = |id: &str| WorkbenchChild { analyzer_id: id.into(), ..Default::default() };
        let children = vec![child("static"), child("linux-sandbox")];
        assert!(sandbox_child(&children, "static").is_none());
        assert!(sandbox_child(&children, "linux-sandbox").is_some());
        assert!(sandbox_child(&children, "windows-sandbox").is_none());
    }
}
