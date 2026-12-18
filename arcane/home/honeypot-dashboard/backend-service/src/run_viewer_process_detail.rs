//! The run viewer's "Advanced details of process" (apiary-dashboard#612,
//! steps 7 to 9): one process of the payload's tree in full.
//!
//! - `GET .../viewer/{analyzer_id}/processes/{pid}/detail`: the header
//!   (`[PID] image` and the full path), the left navigation with a count or
//!   state on each item, the score and its label with how it is computed,
//!   the process and file facts, the command line, the lifetime bar, the
//!   detected behaviours grouped by severity and ATT&CK technique (and as a
//!   flat "Deep" list), the code-signing verdict and the process dumps.
//! - `GET .../processes/{pid}/events/{kind}?from=&to=&q=&view=&page=`: one
//!   events table of the process (modified files, registry keys,
//!   synchronization, HTTP requests, connections, network threats, modules,
//!   debug), each row's time as an offset from payload start, filtered to the
//!   time segment the slider picks, by text, and paged. `view=raw` gives each
//!   row's record as captured.
//! - `GET .../processes/{pid}/behaviours/{behaviour}?event=N`: the Behavior
//!   activities dialog: one evidence event of the behaviour with its place
//!   ("1 of 7") and the neighbours, and the AI Sigma rules the local model
//!   wrote for the run that name the behaviour's technique, with each rule's
//!   own-run/baseline gate result (#4417).
//!
//! The capture records no per-process detections yet (dash#612 capture need
//! 6), so the behaviours come from this process's own record: how it was
//! started (its image and command line), the files its image wrote and the
//! registry values its image changed (matched by image until events carry a
//! PID, capture need 1). The score adds 30 for each warning and 5 for each
//! other behaviour, at most 100. A process a user started inside the VM, and
//! everything it started, has no verdict of its own (refs 19–20).
//!
//! What the capture does not record says so, with the capture need: code
//! signing (13), process dumps (15), synchronization objects (9), modules
//! (10), debug output (11), exit times (12), and network events by process
//! (1, 17). Every route is an administrator's read (`trust::ADMIN_READ_ROUTES`).

use std::collections::HashMap;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::display::count;
use crate::display_regions::Column;
use crate::run_viewer::{error, list, offset_text, parse_time, payload_start, text, Failure};
use crate::run_viewer_network::{paged_region, Line, NetworkQuery};
use crate::trust::VerifiedActor;
use crate::AppState;

const QUEUE_INDEX: &str = "gpu-job-queue";
/// Evidence events one behaviour keeps (the dialog pages through them).
const EVENTS_CAP: usize = 1000;

/// The events tables of the process, in the navigation's order.
pub const EVENT_KINDS: [(&str, &str); 8] = [
    ("files", "Modified files"),
    ("registry", "Registry keys"),
    ("sync", "Synchronization"),
    ("http", "HTTP requests"),
    ("connections", "Connections"),
    ("threats", "Network threats"),
    ("modules", "Modules"),
    ("debug", "Debug"),
];

fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn fact(label: &str, value: impl Into<String>, code: bool) -> Value {
    json!({"label": label, "value": value.into(), "code": code})
}

// ---------------------------------------------------------------------------
// One process's own events.

/// One event of a process, as its tables and the behaviour dialog show it.
#[derive(Clone, Debug)]
pub(crate) struct Event {
    /// The capture's time (ISO), empty where it records none.
    pub at: String,
    pub source: &'static str,
    pub operation: String,
    pub object: String,
    pub value: String,
    pub facts: Vec<Value>,
    pub raw: Value,
}

/// The files the process's image wrote (`files_written`, matched by image).
fn file_events(sandbox: &Value, image: &str) -> Vec<Event> {
    let image = image.to_ascii_lowercase();
    list(sandbox, "files_written")
        .iter()
        .filter(|entry| !image.is_empty() && text(entry, "process").to_ascii_lowercase() == image)
        .map(|entry| Event {
            at: text(entry, "at").to_string(),
            source: "file",
            operation: text(entry, "op").to_ascii_uppercase(),
            object: text(entry, "path").to_string(),
            value: text(entry, "origin").to_string(),
            facts: vec![
                fact("Source", "file", false),
                fact("Operation", text(entry, "op").to_ascii_uppercase(), false),
                fact("Path", text(entry, "path"), true),
                fact("Process image", text(entry, "process"), true),
                fact("Origin", text(entry, "origin"), false),
            ],
            raw: entry.clone(),
        })
        .collect()
}

/// A registry line `Operation key[ = data] (image.exe)`, split.
fn registry_parts(line: &str) -> Option<(String, String, String, String)> {
    let open = line.rfind(" (")?;
    let image = line[open + 2..].trim_end_matches(')').to_string();
    let body = &line[..open];
    let (op, rest) = body.split_once(' ').unwrap_or((body, ""));
    let (key, data) = rest.split_once(" = ").map(|(k, d)| (k.to_string(), d.to_string())).unwrap_or((rest.to_string(), String::new()));
    Some((op.to_string(), key, data, image))
}

fn registry_operation(op: &str) -> String {
    match op {
        "CreateKey" => "CREATE".into(),
        "SetValue" => "WRITE".into(),
        "DeleteKey" | "DeleteValue" => "DELETE".into(),
        "RenameKey" => "RENAME".into(),
        other => other.to_ascii_uppercase(),
    }
}

/// The registry changes of the process's image name (`registry_changes`
/// lines name the image only, and carry no time).
fn registry_events(sandbox: &Value, image: &str) -> Vec<Event> {
    let name = basename(image).to_ascii_lowercase();
    list(sandbox, "registry_changes")
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|line| registry_parts(line).map(|parts| (line, parts)))
        .filter(|(_, (_, _, _, owner))| !name.is_empty() && owner.to_ascii_lowercase() == name)
        .map(|(line, (op, key, data, owner))| Event {
            at: String::new(),
            source: "registry",
            operation: registry_operation(&op),
            object: key.clone(),
            value: data.clone(),
            facts: vec![
                fact("Source", "registry", false),
                fact("Operation", op.clone(), false),
                fact("Key", key, true),
                fact("Data", if data.is_empty() { "—".to_string() } else { data }, true),
                fact("Process", owner, true),
                fact("Time", "not recorded: registry changes carry no time yet (dash#612 capture need 8)", false),
            ],
            raw: Value::String(line.to_string()),
        })
        .collect()
}

/// The process start itself, as an event.
fn start_event(row: &Value) -> Event {
    Event {
        at: text(row, "started_at").to_string(),
        source: "process",
        operation: "START".into(),
        object: text(row, "path").to_string(),
        value: text(row, "command_line").to_string(),
        facts: vec![
            fact("Source", "process", false),
            fact("Image", text(row, "path"), true),
            fact("Command line", text(row, "command_line"), true),
            fact("PID", row["pid"].as_i64().unwrap_or(-1).to_string(), true),
            fact("Parent PID", row["ppid"].as_i64().map(|p| p.to_string()).unwrap_or_default(), true),
        ],
        raw: json!({
            "pid": row["pid"], "ppid": row["ppid"], "image": row["path"], "command_line": row["command_line"],
            "started_at": row["started_at"], "user": row["user"], "integrity": row["integrity"], "started_by": row["started_by"],
        }),
    }
}

// ---------------------------------------------------------------------------
// Behaviours, from the process's own record.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Severity {
    Warning,
    Other,
}

impl Severity {
    fn id(self) -> &'static str {
        match self {
            Severity::Warning => "warning",
            Severity::Other => "other",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Severity::Warning => "Warning",
            Severity::Other => "Other",
        }
    }
    fn weight(self) -> u64 {
        match self {
            Severity::Warning => 30,
            Severity::Other => 5,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Behaviour {
    pub id: &'static str,
    pub severity: Severity,
    pub category: &'static str,
    pub title: String,
    pub technique: Option<(&'static str, &'static str)>,
    pub events: Vec<Event>,
}

fn technique_href(id: &str) -> String {
    format!("https://attack.mitre.org/techniques/{}/", id.replace('.', "/"))
}

/// Whether a path in a command line lies outside the Windows directory.
fn names_a_path_outside_windows(command_line: &str) -> bool {
    let lower = command_line.to_ascii_lowercase();
    lower
        .split([' ', '"', ','])
        .skip(1)
        .any(|token| (token.contains(":\\") || token.starts_with("\\\\")) && !token.contains("\\windows\\"))
}

/// The behaviours of one process of the tree (a row of
/// `run_viewer_processes::rows`): its start, its image's file writes and
/// registry changes, by the rules below. Pure.
pub(crate) fn behaviours(sandbox: &Value, row: &Value, sample_names: &[String]) -> Vec<Behaviour> {
    let image = text(row, "path");
    let name = basename(image).to_ascii_lowercase();
    let command = text(row, "command_line").to_ascii_lowercase();
    let mut out: Vec<Behaviour> = Vec::new();
    let mut started = |id: &'static str, severity, category, title: &str, technique| {
        out.push(Behaviour { id, severity, category, title: title.to_string(), technique, events: vec![start_event(row)] });
    };
    match name.as_str() {
        "rundll32.exe" => started(
            "proxy-rundll32",
            if names_a_path_outside_windows(&command) { Severity::Warning } else { Severity::Other },
            "Defense evasion / System binary proxy execution",
            "Runs a DLL through rundll32",
            Some(("T1218.011", "System Binary Proxy Execution: Rundll32")),
        ),
        "regsvr32.exe" => started(
            "proxy-regsvr32",
            if command.contains("/i:") || command.contains("scrobj") || command.contains("http") { Severity::Warning } else { Severity::Other },
            "Defense evasion / System binary proxy execution",
            "Registers or runs a DLL through regsvr32",
            Some(("T1218.010", "System Binary Proxy Execution: Regsvr32")),
        ),
        "mshta.exe" => started("proxy-mshta", Severity::Warning, "Defense evasion / System binary proxy execution", "Runs an HTML application through mshta", Some(("T1218.005", "System Binary Proxy Execution: Mshta"))),
        "powershell.exe" | "pwsh.exe" => {
            let encoded = command.contains(" -enc") || command.contains(" -e ") || command.contains("encodedcommand");
            let downloads = ["downloadstring", "downloadfile", "invoke-webrequest", "iwr ", "net.webclient", "start-bitstransfer"].iter().any(|k| command.contains(k));
            if encoded {
                started("powershell-encoded", Severity::Warning, "Execution / Command and scripting interpreter", "Runs an encoded PowerShell command", Some(("T1059.001", "Command and Scripting Interpreter: PowerShell")));
            } else {
                started("powershell", Severity::Other, "Execution / Command and scripting interpreter", "Runs PowerShell", Some(("T1059.001", "Command and Scripting Interpreter: PowerShell")));
            }
            if downloads {
                started("powershell-download", Severity::Warning, "Command and control / Ingress tool transfer", "Downloads a file with PowerShell", Some(("T1105", "Ingress Tool Transfer")));
            }
        }
        "cmd.exe" => started("cmd", Severity::Other, "Execution / Command and scripting interpreter", "Runs a Windows command shell", Some(("T1059.003", "Command and Scripting Interpreter: Windows Command Shell"))),
        "wscript.exe" | "cscript.exe" => started("wsh", Severity::Other, "Execution / Command and scripting interpreter", "Runs a script through Windows Script Host", Some(("T1059.005", "Command and Scripting Interpreter: Visual Basic"))),
        "schtasks.exe" if command.contains("/create") => started("schtasks-create", Severity::Warning, "Persistence / Scheduled task", "Creates a scheduled task", Some(("T1053.005", "Scheduled Task/Job: Scheduled Task"))),
        "certutil.exe" if command.contains("urlcache") || command.contains("-split") => started("certutil-download", Severity::Warning, "Command and control / Ingress tool transfer", "Downloads a file with certutil", Some(("T1105", "Ingress Tool Transfer"))),
        "certutil.exe" if command.contains("-decode") => started("certutil-decode", Severity::Warning, "Defense evasion / Deobfuscation", "Decodes a file with certutil", Some(("T1140", "Deobfuscate/Decode Files or Information"))),
        "bitsadmin.exe" if command.contains("/transfer") => started("bits-transfer", Severity::Warning, "Defense evasion / BITS jobs", "Downloads a file with a BITS job", Some(("T1197", "BITS Jobs"))),
        "curl" | "wget" | "curl.exe" => started("download-tool", Severity::Other, "Command and control / Ingress tool transfer", "Downloads with a command-line client", Some(("T1105", "Ingress Tool Transfer"))),
        "sh" | "bash" | "dash" if command.contains(" -c ") => started("unix-shell", Severity::Other, "Execution / Command and scripting interpreter", "Runs a shell command", Some(("T1059.004", "Command and Scripting Interpreter: Unix Shell"))),
        _ => {}
    }
    if text(row, "started_by") == "user" {
        let opened_payload = sample_names.iter().any(|sample| !sample.is_empty() && (command.contains(sample.as_str()) || image.to_ascii_lowercase().contains(sample.as_str())));
        if opened_payload {
            started("user-execution", Severity::Other, "Other / Unusual activities", "Manual execution by a user", Some(("T1204.002", "User Execution: Malicious File")));
        } else {
            started("user-started", Severity::Other, "Other / Unusual activities", "Started by a user inside the VM", None);
        }
    }

    let files = file_events(sandbox, image);
    let (startup, other_files): (Vec<Event>, Vec<Event>) =
        files.into_iter().partition(|e| e.object.to_ascii_lowercase().contains("\\start menu\\programs\\startup\\"));
    if !startup.is_empty() {
        out.push(Behaviour { id: "startup-folder", severity: Severity::Warning, category: "Persistence / Boot or logon autostart", title: "Drops a file into a Startup folder".into(), technique: Some(("T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder")), events: startup });
    }
    if !other_files.is_empty() {
        out.push(Behaviour { id: "writes-files", severity: Severity::Other, category: "Other / File system", title: "Writes files".into(), technique: None, events: other_files.into_iter().take(EVENTS_CAP).collect() });
    }
    let registry = registry_events(sandbox, image);
    let (run_keys, other_keys): (Vec<Event>, Vec<Event>) =
        registry.into_iter().partition(|e| e.object.to_ascii_lowercase().contains("\\currentversion\\run"));
    if !run_keys.is_empty() {
        out.push(Behaviour { id: "run-key", severity: Severity::Warning, category: "Persistence / Boot or logon autostart", title: "Adds a Run key entry".into(), technique: Some(("T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder")), events: run_keys });
    }
    if !other_keys.is_empty() {
        out.push(Behaviour { id: "modifies-registry", severity: Severity::Other, category: "Defense evasion / Modify registry", title: "Modifies the registry".into(), technique: Some(("T1112", "Modify Registry")), events: other_keys.into_iter().take(EVENTS_CAP).collect() });
    }
    out.sort_by_key(|b| b.severity);
    out
}

/// The run's sample names, lower-case, for "the user opened the payload".
pub(crate) fn sample_names(sandbox: &Value) -> Vec<String> {
    let mut names: Vec<String> = [text(&sandbox["run_options"]["applied"]["applied"], "run_name"), text(sandbox, "capture_name")]
        .into_iter()
        .filter(|n| !n.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    for entry in list(sandbox, "files_written").iter().filter(|e| text(e, "origin") == "sample") {
        names.push(basename(text(entry, "path")).to_ascii_lowercase());
    }
    names
}

/// A process's score: 30 per warning, 5 per other behaviour, at most 100;
/// none for a process a user started inside the VM (or one it started).
pub(crate) fn score(found: &[Behaviour], user_started: bool) -> Value {
    if user_started {
        return json!({
            "state": "user", "value": 0, "value_text": "0 / 100", "label": "No verdict", "tone": "neutral",
            "text": "A user started this process inside the VM (or it descends from one), so it counts toward the run's timeline but not toward the payload's verdict.",
        });
    }
    let value = found.iter().map(|b| b.severity.weight()).sum::<u64>().min(100);
    let (label, tone) = match value {
        0 => ("No verdict", "neutral"),
        1..=40 => ("Low", "info"),
        41..=70 => ("Suspicious", "warning"),
        _ => ("Malicious", "danger"),
    };
    json!({
        "state": "scored", "value": value, "value_text": format!("{value} / 100"), "label": label, "tone": tone,
        "text": "The backend scores the process from the behaviours it found in the process's own record: 30 for each warning, 5 for each other behaviour, at most 100. The capture records no per-process detections yet (dash#612 capture need 6), so this covers how the process was started, the files its image wrote and the registry values its image changed.",
    })
}

/// Whether the process, or an ancestor in the tree, was started by a user.
pub(crate) fn user_started(rows: &[Value], pid: i64) -> bool {
    let by_pid: HashMap<i64, &Value> = rows.iter().filter_map(|r| r["pid"].as_i64().map(|p| (p, r))).collect();
    let mut at = by_pid.get(&pid).copied();
    let mut hops = 0;
    while let Some(row) = at {
        if text(row, "started_by") == "user" {
            return true;
        }
        hops += 1;
        if hops > rows.len() {
            break;
        }
        at = row["ppid"].as_i64().filter(|p| *p != row["pid"].as_i64().unwrap_or(-1)).and_then(|p| by_pid.get(&p).copied());
    }
    false
}

fn events_text(n: usize) -> String {
    if n == 1 { "1 event".into() } else { format!("{} events", count(n as u64)) }
}

/// The behaviours grouped by severity, then by technique (Group view), and
/// as a flat list (Deep view).
pub(crate) fn grouped(found: &[Behaviour]) -> Value {
    let mut groups: Vec<Value> = Vec::new();
    for severity in [Severity::Warning, Severity::Other] {
        let mine: Vec<&Behaviour> = found.iter().filter(|b| b.severity == severity).collect();
        if mine.is_empty() {
            continue;
        }
        let item = |b: &Behaviour| json!({"id": b.id, "title": b.title, "category": b.category, "events_text": events_text(b.events.len())});
        let mut techniques: Vec<(&str, &str, Vec<Value>)> = Vec::new();
        let mut loose: Vec<Value> = Vec::new();
        for b in &mine {
            match b.technique {
                Some((id, name)) => match techniques.iter_mut().find(|(t, _, _)| *t == id) {
                    Some((_, _, items)) => items.push(item(b)),
                    None => techniques.push((id, name, vec![item(b)])),
                },
                None => loose.push(item(b)),
            }
        }
        groups.push(json!({
            "severity": severity.id(),
            "label": severity.label(),
            "tone": if severity == Severity::Warning { "warning" } else { "neutral" },
            "count": mine.len(),
            "count_text": count(mine.len() as u64),
            "techniques": techniques.into_iter().map(|(id, name, items)| json!({
                "id": id, "name": name, "href": technique_href(id),
                "label": format!("{id} {name} ({})", items.len()), "items": items,
            })).collect::<Vec<_>>(),
            "items": loose,
        }));
    }
    let deep: Vec<Value> = found
        .iter()
        .map(|b| json!({
            "id": b.id, "title": b.title, "category": b.category, "severity_label": b.severity.label(),
            "technique": b.technique.map(|(id, _)| id).unwrap_or(""), "events_text": events_text(b.events.len()),
        }))
        .collect();
    json!({
        "count": found.len(),
        "count_text": count(found.len() as u64),
        "groups": groups,
        "deep": deep,
        "empty_text": "No behaviour found in this process's record: its start, its image's file writes and registry changes match no rule. Per-process detections are not captured yet (dash#612 capture need 6).",
    })
}

/// How many processes of the payload's tree score malicious and suspicious,
/// for the shell's Key findings.
pub(crate) fn verdict_counts(sandbox: &Value) -> (u64, u64) {
    let rows = crate::run_viewer_processes::rows(sandbox);
    let names = sample_names(sandbox);
    let mut counts = (0, 0);
    for row in &rows {
        let pid = row["pid"].as_i64().unwrap_or(-1);
        let s = score(&behaviours(sandbox, row, &names), user_started(&rows, pid));
        match s["label"].as_str() {
            Some("Malicious") => counts.0 += 1,
            Some("Suspicious") => counts.1 += 1,
            _ => {}
        }
    }
    counts
}

/// The behaviours of every process of the payload's tree, for the Actions
/// tab: `(severity, behaviour, "[PID] name", detail)`, user-started
/// processes left out.
pub(crate) fn run_behaviours(sandbox: &Value) -> Vec<(Severity, Behaviour, String)> {
    let rows = crate::run_viewer_processes::rows(sandbox);
    let names = sample_names(sandbox);
    let mut out = Vec::new();
    for row in &rows {
        let pid = row["pid"].as_i64().unwrap_or(-1);
        if user_started(&rows, pid) {
            continue;
        }
        for b in behaviours(sandbox, row, &names) {
            out.push((b.severity, b, format!("[{pid}] {}", text(row, "name"))));
        }
    }
    out
}

impl Severity {
    /// The Actions tab's priority: a warning is medium, the rest low.
    pub(crate) fn priority(self) -> (u8, &'static str) {
        match self {
            Severity::Warning => (1, "Medium"),
            Severity::Other => (2, "Low"),
        }
    }
}

// ---------------------------------------------------------------------------
// The detail view (step 7).

fn run_end(sandbox: &Value) -> Option<DateTime<Utc>> {
    let start = parse_time(text(sandbox, "started_at"))?;
    let seconds = sandbox["duration_seconds"].as_f64()?;
    Some(start + Duration::milliseconds((seconds * 1000.0) as i64))
}

/// The run's span from payload start, in ms (at least 1).
fn span_ms(sandbox: &Value, t0: Option<DateTime<Utc>>) -> i64 {
    match (t0, run_end(sandbox)) {
        (Some(t0), Some(end)) => (end - t0).num_milliseconds().max(1),
        _ => 1,
    }
}

fn ms_from(t0: Option<DateTime<Utc>>, at: &str) -> Option<i64> {
    Some((parse_time(at)? - t0?).num_milliseconds())
}

fn ms_text(ms: i64) -> String {
    if ms < 0 { "BEFORE".into() } else { format!("+{} ms", count(ms as u64)) }
}

fn lifetime(sandbox: &Value, row: &Value, t0: Option<DateTime<Utc>>) -> Value {
    let span = span_ms(sandbox, t0);
    let start = ms_from(t0, text(row, "started_at"));
    match start {
        Some(start) => {
            let pct = |ms: i64| ((ms.clamp(0, span) as f64 / span as f64) * 1000.0).round() / 10.0;
            json!({
                "state": "start_only",
                "start_pct": pct(start), "end_pct": 100.0,
                "start_text": ms_text(start), "end_text": "end of the run",
                "run_text": format!("0 s to {}", crate::display::duration_ms(span)),
                "label": format!("Alive from {} to the end of the run", ms_text(start)),
                "note": "The capture records no exit time per process yet (dash#612 capture need 12), so the bar runs to the end of the run.",
            })
        }
        None => json!({
            "state": "not_captured", "start_pct": 0.0, "end_pct": 100.0, "start_text": "", "end_text": "",
            "run_text": "", "label": "Not recorded",
            "note": "This run's process listing records no start time.",
        }),
    }
}

fn not_captured(id: &str) -> Option<(&'static str, &'static str)> {
    match id {
        "sync" => Some(("not_captured", "Mutexes and events per process are not captured yet (dash#612 capture need 9).")),
        "modules" => Some(("not_captured", "Image loads per process are not captured yet (dash#612 capture need 10).")),
        "debug" => Some(("not_captured", "Debug output per process is not captured yet (dash#612 capture need 11); the run's Debug section lists the guest's whole output.")),
        "http" | "connections" => Some(("not_attributed", "The capture does not link network events to individual processes. The Network section lists connections and any endpoint candidates.")),
        "threats" => Some(("not_attributed", "IDS alerts carry no process yet (dash#612 capture needs 1 and 17); the run's Network threats tab lists them all.")),
        _ => None,
    }
}

fn kind_events(sandbox: &Value, row: &Value, kind: &str) -> Vec<Event> {
    match kind {
        "files" => file_events(sandbox, text(row, "path")),
        "registry" => registry_events(sandbox, text(row, "path")),
        _ => Vec::new(),
    }
}

fn sections(sandbox: &Value, row: &Value) -> Vec<Value> {
    let mut out = vec![
        json!({"id": "main", "label": "Main information", "group": "", "count": null, "count_text": "", "state": "ok", "note": ""}),
        json!({"id": "signing", "label": "Code signing", "group": "", "count": null, "count_text": "Not captured", "state": "not_captured", "note": "Authenticode verdicts and chains per image are not captured yet (dash#612 capture need 13)."}),
        json!({"id": "dump", "label": "Process dump", "group": "", "count": 0, "count_text": "0", "state": "not_captured", "note": "Process dumps are not exported for sandbox runs yet (dash#612 capture need 15)."}),
    ];
    for (id, label) in EVENT_KINDS {
        let (state, note) = not_captured(id).unwrap_or(("ok", ""));
        let n = kind_events(sandbox, row, id).len();
        let note = match id {
            "files" => "Matched by image: file events carry no PID yet (dash#612 capture need 1).",
            "registry" => "Matched by image name; registry changes carry no PID or time yet (dash#612 capture needs 1 and 8).",
            _ => note,
        };
        out.push(json!({
            "id": id, "label": label, "group": "Events", "count": n,
            "count_text": if state == "ok" { count(n as u64) } else { "—".to_string() },
            "state": state, "note": note,
        }));
    }
    out
}

/// The detail view of one process. Pure.
pub(crate) fn detail_answer(sandbox: &Value, rows: &[Value], pid: i64, payload_sha256: &str) -> Option<Value> {
    let row = rows.iter().find(|r| r["pid"].as_i64() == Some(pid))?;
    let t0 = payload_start(sandbox);
    let found = behaviours(sandbox, row, &sample_names(sandbox));
    let by_user = user_started(rows, pid);
    let mut score = score(&found, by_user);
    score["indicators"] = if payload_sha256.is_empty() {
        Value::Null
    } else {
        json!({"label": "Indicators", "href": format!("/payloads/{payload_sha256}/indicators")})
    };
    let or_missing = |value: &str, missing: &str| if value.is_empty() { missing.to_string() } else { value.to_string() };
    let mut tags = Vec::new();
    if by_user {
        tags.push(json!({"label": "User-started", "tone": "purple"}));
    }
    if row["important"].as_bool() == Some(true) {
        tags.push(json!({"label": "Important", "tone": "orange"}));
    }
    if let Some(spawn) = row["spawn"]["label"].as_str() {
        tags.push(json!({"label": spawn, "tone": "gray"}));
    }
    Some(json!({
        "pid": pid,
        "name": row["name"],
        "path": row["path"],
        "title": format!("[{pid}] {}", text(row, "name")),
        "tags": tags,
        "sections": sections(sandbox, row),
        "score": score,
        "process_facts": [
            fact("User", or_missing(text(row, "user"), "not recorded"), false),
            fact("SID", "not captured (dash#612 capture need 14)", false),
            fact("Integrity level", or_missing(text(row, "integrity"), "not recorded"), false),
            fact("Start", or_missing(&offset_text(t0, text(row, "started_at")), "not recorded"), true),
            fact("Parent PID", row["ppid"].as_i64().filter(|p| *p >= 0).map(|p| p.to_string()).unwrap_or_else(|| "not recorded".into()), true),
        ],
        "file_facts": [
            fact("Company", "not captured (dash#612 capture need 13)", false),
            fact("Description", "not captured (dash#612 capture need 13)", false),
            fact("Version", "not captured (dash#612 capture need 13)", false),
        ],
        "command_line": row["command_line"],
        "lifetime": lifetime(sandbox, row, t0),
        "behaviours": grouped(&found),
        "signing": {
            "state": "not_captured",
            "label": "Not captured",
            "text": "The capture does not record whether this image is signed: its Authenticode verdict, subject and issuer chain and the certificate are not captured yet (dash#612 capture need 13).",
            "chain": [],
            "download": null,
        },
        "dumps": {
            "items": [],
            "empty_text": "No memory dump of this process: sandbox runs do not export process dumps yet (dash#612 capture need 15). CAPE runs keep theirs on the CAPE report.",
        },
    }))
}

// ---------------------------------------------------------------------------
// The events tables (step 8).

#[derive(Deserialize, Default, Debug)]
pub struct EventsQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub from: Option<i64>,
    #[serde(default)]
    pub to: Option<i64>,
    #[serde(default)]
    pub view: Option<String>,
    #[serde(default)]
    pub page: Option<usize>,
}

/// One events table of a process. Pure.
pub(crate) fn events_answer(sandbox: &Value, row: &Value, kind: &str, q: &EventsQuery) -> Value {
    let label = EVENT_KINDS.iter().find(|(id, _)| *id == kind).map(|(_, l)| *l).unwrap_or("Events");
    let t0 = payload_start(sandbox);
    let events = kind_events(sandbox, row, kind);
    let timed: Vec<Option<i64>> = events.iter().map(|e| ms_from(t0, &e.at)).collect();
    let min = timed.iter().flatten().copied().min().unwrap_or(0).min(0);
    let max = span_ms(sandbox, t0).max(timed.iter().flatten().copied().max().unwrap_or(0));
    let from = q.from.unwrap_or(min).clamp(min, max);
    let to = q.to.unwrap_or(max).clamp(from, max);
    let narrowed = from > min || to < max;
    let untimed = timed.iter().filter(|t| t.is_none()).count();
    let raw = q.view.as_deref() == Some("raw");
    let lines: Vec<Line> = events
        .iter()
        .zip(&timed)
        .filter(|(_, at)| !narrowed || at.is_some_and(|ms| ms >= from && ms <= to))
        .map(|(event, at)| {
            let time = at.map(ms_text).unwrap_or_else(|| "not recorded".into());
            let cells = if raw {
                vec![("time", time), ("record", event.raw.as_str().map(str::to_string).unwrap_or_else(|| event.raw.to_string()))]
            } else {
                vec![("time", time), ("operation", event.operation.clone()), ("object", event.object.clone()), ("value", event.value.clone())]
            };
            Line { cells, important: false }
        })
        .collect();
    let (value_label, object_label) = if kind == "registry" { ("Data", "Key") } else { ("Origin", "Path") };
    let columns = if raw {
        vec![Column::narrow("time", "Time"), Column::code("record", "Record")]
    } else {
        vec![Column::narrow("time", "Time"), Column::narrow("operation", "Operation"), Column::code("object", object_label), Column::code("value", value_label)]
    };
    let (state, missing) = not_captured(kind).unwrap_or(("ok", ""));
    let description = match kind {
        "files" => "The files this process's image wrote, matched by image until file events carry a PID (dash#612 capture need 1).".to_string(),
        "registry" => "The registry changes of this process's image name, matched by name until registry events carry a PID and a time (dash#612 capture needs 1 and 8).".to_string(),
        _ => missing.to_string(),
    };
    let empty = if state == "ok" { "No events of this kind for this process." } else { missing };
    let nq = NetworkQuery { q: q.q.clone(), important: None, page: q.page };
    let region = paged_region("process_events", kind, label, description, columns, lines, empty, &nq, "");
    let segment_note = if untimed > 0 && untimed == events.len() {
        "These events carry no time, so the segment does not filter them."
    } else if untimed > 0 && narrowed {
        "Events without a time are left out while a segment is picked."
    } else {
        ""
    };
    json!({
        "kind": kind,
        "label": label,
        "count": events.len(),
        "count_text": count(events.len() as u64),
        "state": state,
        "view": if raw { "raw" } else { "simple" },
        "views": [{"id": "simple", "label": "Simple"}, {"id": "raw", "label": "Raw"}],
        "segment": {
            "enabled": events.len() > untimed,
            "min": min, "max": max, "from": from, "to": to,
            "step": (max - min).div_euclid(200).max(1),
            "min_text": ms_text(min), "max_text": ms_text(max), "from_text": ms_text(from), "to_text": ms_text(to),
            "narrowed": narrowed,
            "note": segment_note,
        },
        "region": region,
    })
}

// ---------------------------------------------------------------------------
// The Behavior activities dialog (step 9).

fn sigma_answer(job: Option<&Value>, technique: Option<(&str, &str)>) -> Value {
    let Some(job) = job else {
        return json!({"state": "not_requested", "text": "The local model has not written Sigma rules for this run yet: open Results › AI Sigma rules to have it write them.", "rules": []});
    };
    let status = text(job, "status");
    if status != "completed" {
        return json!({"state": "pending", "text": format!("The local model's Sigma rules for this run are {}.", if status.is_empty() { "not ready" } else { status }), "rules": []});
    }
    let Some((id, _)) = technique else {
        return json!({"state": "none", "text": "This behaviour names no ATT&CK technique, so no rule of the run is tied to it.", "rules": []});
    };
    let tag = format!("attack.{}", id.to_ascii_lowercase());
    let rules: Vec<Value> = list(&job["result"], "rules")
        .iter()
        .filter(|rule| list(rule, "tags").iter().filter_map(Value::as_str).any(|t| t.eq_ignore_ascii_case(&tag)))
        .map(|rule| {
            let gate = &rule["gate"];
            let gate_text = if gate.is_object() {
                let own = gate["own"].as_u64().unwrap_or(0);
                let baseline = gate["baseline"].as_u64().unwrap_or(0);
                let runs = gate["baseline_runs"].as_u64().unwrap_or(0);
                if own > 0 && baseline == 0 {
                    format!("Passed the gate: fires on {} of its own run's events and on none of {} baseline run(s).", count(own), count(runs))
                } else {
                    format!("Did not pass the gate: fires on {} of its own run's events and on {} event(s) of {} baseline run(s).", count(own), count(baseline), count(runs))
                }
            } else {
                "No gate result is recorded for this rule (written before the own-run/baseline gate, #4417).".to_string()
            };
            json!({"title": text(rule, "title"), "level": text(rule, "level"), "gate_text": gate_text, "gate_passed": gate.is_object() && gate["own"].as_u64().unwrap_or(0) > 0 && gate["baseline"].as_u64().unwrap_or(0) == 0, "rule": text(rule, "rule")})
        })
        .collect();
    let text = if rules.is_empty() {
        format!("The local model wrote no Sigma rule for {id} in this run.")
    } else {
        format!("The local model's Sigma rules for this run tagged {id}, each checked by the Sigma linter.")
    };
    json!({"state": if rules.is_empty() { "none" } else { "ready" }, "text": text, "rules": rules})
}

/// One behaviour's dialog, at one of its events. Pure.
pub(crate) fn behaviour_answer(sandbox: &Value, row: &Value, behaviour: &str, event: usize, sigma_job: Option<&Value>) -> Option<Value> {
    let found = behaviours(sandbox, row, &sample_names(sandbox));
    let b = found.into_iter().find(|b| b.id == behaviour)?;
    let total = b.events.len();
    let index = event.clamp(1, total.max(1));
    let t0 = payload_start(sandbox);
    let current = b.events.get(index - 1)?;
    let mut facts = vec![fact("Time", if current.at.is_empty() { "not recorded".to_string() } else { offset_text(t0, &current.at) }, true)];
    facts.extend(current.facts.iter().cloned());
    Some(json!({
        "id": b.id,
        "title": b.title,
        "category": b.category,
        "severity_label": b.severity.label(),
        "tone": if b.severity == Severity::Warning { "warning" } else { "neutral" },
        "technique": b.technique.map(|(id, name)| json!({"id": id, "name": name, "href": technique_href(id)})),
        "pid": row["pid"],
        "process": format!("[{}] {}", row["pid"].as_i64().unwrap_or(-1), text(row, "name")),
        "index": index,
        "total": total,
        "position_text": format!("{index} of {}", count(total as u64)),
        "prev": if index > 1 { json!(index - 1) } else { Value::Null },
        "next": if index < total { json!(index + 1) } else { Value::Null },
        "event": {"source": current.source, "facts": facts, "raw": current.raw.as_str().map(str::to_string).unwrap_or_else(|| current.raw.to_string())},
        "sigma": sigma_answer(sigma_job, b.technique),
    }))
}

// ---------------------------------------------------------------------------
// Routes.

async fn record_rows(
    state: &AppState,
    headers: &HeaderMap,
    verified: Option<&VerifiedActor>,
    id: &str,
    analyzer_id: &str,
) -> Result<(crate::workbench_domain::WorkbenchRun, crate::workbench_domain::WorkbenchChild, Value, Vec<Value>), Failure> {
    let (run, child, record) = crate::run_viewer::load(state, headers, verified, id, analyzer_id).await?;
    let record = record.ok_or_else(|| error(StatusCode::NOT_FOUND, "the sandbox has not stored this job's record yet"))?;
    let rows = crate::run_viewer_processes::rows(&record);
    Ok((run, child, record, rows))
}

fn no_process(pid: i64) -> Failure {
    error(StatusCode::NOT_FOUND, format!("no process {pid} in this run's tree"))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes/{pid}/detail",
    summary = "The run viewer's \"Advanced details of process\" (apiary-dashboard#612, step 7): the header, the navigation with counts, the score and how it is computed, process and file facts, the command line, the lifetime bar, the behaviours grouped by severity and ATT&CK technique (and as a flat list), code signing and process dumps, every value written out.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("pid" = inline(i64), Path, description = "The process id, as the tree lists it."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{pid, name, path, title, tags: [{label, tone}], sections: [{id, label, group, count, count_text, state, note}], score: {state, value, value_text, label, tone, text, indicators: {label, href} | null}, process_facts, file_facts, command_line, lifetime: {state, start_pct, end_pct, start_text, end_text, run_text, label, note}, behaviours: {count, count_text, groups: [{severity, label, tone, count, count_text, techniques: [{id, name, href, label, items: [{id, title, category, events_text}]}], items}], deep: [{id, title, category, severity_label, technique, events_text}], empty_text}, signing: {state, label, text, chain, download}, dumps: {items, empty_text}}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, no sandbox analyzer of that id in it, no record yet, or no process of that PID in its tree.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id, pid)): Path<(String, String, i64)>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (run, _child, record, rows) = record_rows(&state, &headers, verified, &id, &analyzer_id).await?;
    let sha = if run.url.is_some() { "" } else { run.payload_sha256.as_str() };
    detail_answer(&record, &rows, pid, sha).map(Json).ok_or_else(|| no_process(pid))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes/{pid}/events/{kind}",
    summary = "One events table of a process in the run viewer's process detail (apiary-dashboard#612, step 8): modified files, registry keys, synchronization, HTTP requests, connections, network threats, modules or debug, each row's time from payload start (BEFORE or +N ms), filtered to a time segment, by text and paged; Simple or Raw view; what the capture does not record says so.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("pid" = inline(i64), Path, description = "The process id, as the tree lists it."),
        ("kind" = inline(String), Path, description = "`files`, `registry`, `sync`, `http`, `connections`, `threats`, `modules` or `debug`."),
        ("from" = inline(Option<i64>), Query, description = "Segment start, ms from payload start (negative is before it)."),
        ("to" = inline(Option<i64>), Query, description = "Segment end, ms from payload start."),
        ("q" = inline(Option<String>), Query, description = "Keeps the rows that contain it in any cell (any case)."),
        ("view" = inline(Option<String>), Query, description = "`simple` (default) or `raw`: each row's record as captured."),
        ("page" = inline(Option<usize>), Query, description = "Page number, from 1; 100 rows a page."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{kind, label, count, count_text, state, view, views: [{id, label}], segment: {enabled, min, max, from, to, step, min_text, max_text, from_text, to_text, narrowed, note}, region}`. `state` is `ok`, `not_captured` or `not_attributed`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable, or an unknown kind.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, no sandbox analyzer of that id in it, no record yet, or no process of that PID in its tree.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn events(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id, pid, kind)): Path<(String, String, i64, String)>,
    Query(q): Query<EventsQuery>,
) -> Result<Json<Value>, Failure> {
    if !EVENT_KINDS.iter().any(|(k, _)| *k == kind) {
        return Err(error(StatusCode::BAD_REQUEST, "unknown events kind"));
    }
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (_run, _child, record, rows) = record_rows(&state, &headers, verified, &id, &analyzer_id).await?;
    let row = rows.iter().find(|r| r["pid"].as_i64() == Some(pid)).ok_or_else(|| no_process(pid))?;
    Ok(Json(events_answer(&record, row, &kind, &q)))
}

#[derive(Deserialize, Default, Debug)]
pub struct BehaviourQuery {
    #[serde(default)]
    pub event: Option<usize>,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes/{pid}/behaviours/{behaviour}",
    summary = "The run viewer's Behavior activities dialog (apiary-dashboard#612, step 9): one evidence event of a process's behaviour (time from payload start, source, operation, object, value), its place (\"N of M\") with the neighbours, and the local model's Sigma rules for the run that name the behaviour's ATT&CK technique with each rule's own-run/baseline gate result (#4417).",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("pid" = inline(i64), Path, description = "The process id, as the tree lists it."),
        ("behaviour" = inline(String), Path, description = "The behaviour's id, as the detail view lists it."),
        ("event" = inline(Option<usize>), Query, description = "Which evidence event, from 1."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{id, title, category, severity_label, tone, technique: {id, name, href} | null, pid, process, index, total, position_text, prev, next, event: {source, facts: [{label, value, code}], raw}, sigma: {state, text, rules: [{title, level, gate_text, gate_passed, rule}]}}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, no sandbox analyzer of that id in it, no record yet, no process of that PID in its tree, or no such behaviour of it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn behaviour(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id, pid, behaviour)): Path<(String, String, i64, String)>,
    Query(q): Query<BehaviourQuery>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (_run, child, record, rows) = record_rows(&state, &headers, verified, &id, &analyzer_id).await?;
    let row = rows.iter().find(|r| r["pid"].as_i64() == Some(pid)).ok_or_else(|| no_process(pid))?;
    let job_id = crate::run_report_llm::job_id(crate::run_report_llm::SIGMA_JOB_TYPE, "sandbox", &child.job);
    let sigma = state.es.get_doc(QUEUE_INDEX, &job_id).await.map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
    behaviour_answer(&record, row, &behaviour, q.event.unwrap_or(1), sigma.as_ref())
        .map(Json)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "no such behaviour of this process"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Value {
        json!({
            "started_at": "2026-12-11T02:52:27Z",
            "duration_seconds": 300.0,
            "run_options": {"applied": {"applied": {"run_name": "a.dll"}}},
            "process_tree": [
                {"pid": 8888, "ppid": 1552, "origin": "sample", "image": "C:\\Windows\\System32\\rundll32.exe", "parent_image": "C:\\Windows\\System32\\svchost.exe", "command_line": "\"C:\\WINDOWS\\System32\\rundll32.exe\" C:\\Users\\u\\Downloads\\a.dll,#1", "started_at": "2026-12-11T02:55:00Z", "user": "PC\\u", "integrity": "Medium"},
                {"pid": 900, "ppid": 8888, "origin": "baseline", "image": "C:\\Windows\\System32\\cmd.exe", "parent_image": "C:\\Windows\\System32\\rundll32.exe", "command_line": "cmd /c whoami", "started_at": "2026-12-11T02:55:01Z"},
                {"pid": 224, "ppid": 8888, "origin": "baseline", "started_by": "user", "image": "C:\\Windows\\System32\\notepad.exe", "parent_image": "C:\\Windows\\explorer.exe", "command_line": "notepad.exe C:\\Users\\u\\Downloads\\a.dll", "started_at": "2026-12-11T02:56:00Z"}
            ],
            "files_written": [
                {"at": "2026-12-11T02:54:50Z", "op": "create", "origin": "system", "path": "C:\\early.txt", "process": "C:\\Windows\\System32\\cmd.exe"},
                {"at": "2026-12-11T02:55:02Z", "op": "write", "origin": "baseline", "path": "C:\\Users\\u\\x.txt", "process": "C:\\Windows\\System32\\cmd.exe"},
                {"at": "2026-12-11T02:55:03Z", "op": "create", "origin": "baseline", "path": "C:\\Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\x.lnk", "process": "C:\\Windows\\System32\\cmd.exe"}
            ],
            "registry_changes": [
                "SetValue HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x = cmd.exe /c x.bat (cmd.exe)",
                "CreateKey HKU\\S-1\\Software\\Foo (cmd.exe)",
                "CreateKey HKU\\S-1\\Software\\Bar (powershell.exe)"
            ]
        })
    }

    fn rows() -> Vec<Value> {
        crate::run_viewer_processes::rows(&record())
    }

    fn row(pid: i64) -> Value {
        rows().into_iter().find(|r| r["pid"] == pid).unwrap()
    }

    #[test]
    fn rundll32_on_a_downloaded_dll_is_a_warning_and_scores() {
        let found = behaviours(&record(), &row(8888), &sample_names(&record()));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "proxy-rundll32");
        assert_eq!(found[0].severity, Severity::Warning);
        let s = score(&found, false);
        assert_eq!(s["value_text"], "30 / 100");
        assert_eq!(s["label"], "Low");
    }

    #[test]
    fn cmd_gets_shell_files_startup_run_key_and_registry() {
        let found = behaviours(&record(), &row(900), &sample_names(&record()));
        let ids: Vec<&str> = found.iter().map(|b| b.id).collect();
        assert_eq!(ids, ["startup-folder", "run-key", "cmd", "writes-files", "modifies-registry"]);
        let s = score(&found, false);
        assert_eq!(s["value"], 75);
        assert_eq!(s["label"], "Malicious");
        let g = grouped(&found);
        assert_eq!(g["groups"][0]["label"], "Warning");
        assert_eq!(g["groups"][0]["techniques"][0]["label"], "T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder (2)");
        assert_eq!(g["groups"][1]["items"][0]["title"], "Writes files");
        assert_eq!(g["deep"].as_array().unwrap().len(), 5);
    }

    #[test]
    fn a_user_started_process_opening_the_payload_has_no_verdict() {
        let r = record();
        let all = rows();
        assert!(user_started(&all, 224));
        assert!(!user_started(&all, 900));
        let found = behaviours(&r, &row(224), &sample_names(&r));
        assert_eq!(found[0].technique.unwrap().0, "T1204.002");
        let d = detail_answer(&r, &all, 224, "70ec").unwrap();
        assert_eq!(d["score"]["label"], "No verdict");
        assert_eq!(d["tags"][0]["label"], "User-started");
        assert!(detail_answer(&r, &all, 1, "").is_none());
    }

    #[test]
    fn the_detail_writes_out_sections_lifetime_and_signing() {
        let d = detail_answer(&record(), &rows(), 900, "70ec").unwrap();
        assert_eq!(d["title"], "[900] cmd.exe");
        let sections = d["sections"].as_array().unwrap();
        assert_eq!(sections.len(), 11);
        let by: HashMap<&str, &Value> = sections.iter().map(|s| (s["id"].as_str().unwrap(), s)).collect();
        assert_eq!(by["files"]["count"], 3);
        assert_eq!(by["registry"]["count"], 2);
        assert_eq!(by["modules"]["state"], "not_captured");
        assert_eq!(by["threats"]["state"], "not_attributed");
        assert_eq!(by["connections"]["state"], "not_attributed");
        assert_eq!(d["lifetime"]["start_text"], "+1,000 ms");
        assert_eq!(d["lifetime"]["start_pct"], 0.7);
        assert_eq!(d["signing"]["state"], "not_captured");
        assert_eq!(d["score"]["indicators"]["href"], "/payloads/70ec/indicators");
    }

    #[test]
    fn events_filter_by_segment_text_and_view() {
        let r = record();
        let cmd = row(900);
        let all = events_answer(&r, &cmd, "files", &EventsQuery::default());
        assert_eq!(all["count"], 3);
        assert_eq!(all["segment"]["min_text"], "BEFORE");
        assert_eq!(all["region"]["tables"][0]["rows"][0]["cells"]["time"], "BEFORE");
        assert_eq!(all["region"]["tables"][0]["rows"][1]["cells"]["operation"], "WRITE");
        let seg = events_answer(&r, &cmd, "files", &EventsQuery { from: Some(2500), to: Some(4000), ..Default::default() });
        assert_eq!(seg["region"]["pager"]["total"], 1);
        assert_eq!(seg["segment"]["narrowed"], true);
        let raw = events_answer(&r, &cmd, "files", &EventsQuery { view: Some("raw".into()), ..Default::default() });
        assert!(raw["region"]["tables"][0]["rows"][0]["cells"]["record"].as_str().unwrap().contains("early.txt"));
        let reg = events_answer(&r, &cmd, "registry", &EventsQuery { from: Some(0), to: Some(10), ..Default::default() });
        assert_eq!(reg["region"]["pager"]["total"], 0);
        assert_eq!(reg["segment"]["enabled"], false);
        let reg_all = events_answer(&r, &cmd, "registry", &EventsQuery::default());
        assert_eq!(reg_all["region"]["tables"][0]["rows"][0]["cells"]["operation"], "WRITE");
        let modules = events_answer(&r, &cmd, "modules", &EventsQuery::default());
        assert_eq!(modules["state"], "not_captured");
        assert!(modules["region"]["tables"][0]["empty"].as_str().unwrap().contains("capture need 10"));
    }

    #[test]
    fn the_behaviour_dialog_pages_its_events_and_ties_sigma_rules() {
        let r = record();
        let cmd = row(900);
        let first = behaviour_answer(&r, &cmd, "writes-files", 1, None).unwrap();
        assert_eq!(first["position_text"], "1 of 2");
        assert_eq!(first["prev"], Value::Null);
        assert_eq!(first["next"], 2);
        assert_eq!(first["event"]["facts"][0]["value"], "BEFORE");
        assert_eq!(first["sigma"]["state"], "not_requested");
        let job = json!({"status": "completed", "result": {"rules": [
            {"title": "Run key", "level": "high", "tags": ["attack.persistence", "attack.t1547.001"], "rule": "title: Run key", "gate": {"own": 2, "baseline": 0, "baseline_runs": 3}},
            {"title": "Other", "tags": ["attack.t1059.003"], "rule": "title: Other"}
        ]}});
        let run_key = behaviour_answer(&r, &cmd, "run-key", 9, Some(&job)).unwrap();
        assert_eq!(run_key["position_text"], "1 of 1");
        assert_eq!(run_key["sigma"]["rules"].as_array().unwrap().len(), 1);
        assert_eq!(run_key["sigma"]["rules"][0]["gate_passed"], true);
        let shell = behaviour_answer(&r, &cmd, "cmd", 1, Some(&job)).unwrap();
        assert!(shell["sigma"]["rules"][0]["gate_text"].as_str().unwrap().starts_with("No gate result"));
        assert!(behaviour_answer(&r, &cmd, "nope", 1, None).is_none());
    }
}
