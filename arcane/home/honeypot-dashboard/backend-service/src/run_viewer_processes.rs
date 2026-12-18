//! `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes`
//! (apiary-dashboard#612, step 2): the run viewer's process tree, from
//! payload start only.
//!
//! The tree is the payload's: the processes the capture tagged
//! `origin: sample` and every process they started (`run_viewer::
//! payload_processes`); Windows boot, setup, sandbox-agent and baseline
//! processes stay out. A Linux run's traced tree is the sample's as a whole.
//! A run without a tree (Android, older Linux) lists the processes running
//! after it that were not running before it, from its `ps` listings.
//!
//! Each node is written out: PID, image name and path, the full command line,
//! the start as an offset from payload start, user and integrity, how it was
//! spawned (from its parent: WMI, COM, service, scheduled task, shell,
//! script host), its counters (files, registry, network) and whether it is
//! "important", with the reason. `q` keeps the processes whose PID, full
//! image path or command line match and their ancestors; `important=true` keeps the
//! important ones and their ancestors. The tree is paged in depth-first
//! order, `PAGE_SIZE` rows a page, and each page comes nested (a node whose
//! parent is on an earlier page is a root marked `continued`).
//!
//! The counters match by image, because the capture records no PID on file
//! and registry events yet (dash#612 capture need 1): a count is the
//! events written by that image within the payload's scope. Network events
//! carry no process at all (capture need 1), so that counter says so.

use std::collections::{HashMap, HashSet};

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::display::count;
use crate::run_viewer::{list, offset_text, parse_time, payload_processes, payload_start, text, Failure};
use crate::trust::VerifiedActor;
use crate::AppState;

/// Rows per page.
pub const PAGE_SIZE: usize = 100;

/// Images analysts look at first when the payload starts one: script hosts,
/// shells and the usual living-off-the-land binaries.
const NOTABLE_IMAGES: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "schtasks.exe",
    "wmic.exe",
    "msiexec.exe",
    "installutil.exe",
    "msbuild.exe",
    "curl.exe",
    "sh",
    "bash",
    "dash",
    "python3",
    "perl",
    "curl",
    "wget",
    "nc",
    "busybox",
];

#[derive(Deserialize, Default, Debug)]
pub struct ProcessesQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub important: Option<bool>,
    #[serde(default)]
    pub page: Option<usize>,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes",
    summary = "The run viewer's process tree from payload start (apiary-dashboard#612, step 2): the payload's processes nested, each with its PID, image, command line, start offset, user, integrity, spawn badge, counters and the important flag; filtered by PID, name or command line and by importance, and paged.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("q" = inline(Option<String>), Query, description = "Keeps the processes whose PID equals it, or whose full image path or command line contains it (any case), and their ancestors."),
        ("important" = inline(Option<bool>), Query, description = "`true`: only the important processes and their ancestors."),
        ("page" = inline(Option<usize>), Query, description = "Page number, from 1; 100 rows a page in depth-first order."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{source, total, total_text, shown_text, page, pages, q, important, note, empty_text, nodes: [{key, pid, ppid, name, path, command_line, started, user, integrity, spawn: {kind, label} | null, started_by, counters: [{id, label, count, count_text, note}], important, important_reason, facts: [{label, value, code}], matched, continued, children: [...]}]}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, or no sandbox analyzer of that id in it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn processes(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Query(q): Query<ProcessesQuery>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (_run, child, record) = crate::run_viewer::load(&state, &headers, verified, &id, &analyzer_id).await?;
    let Some(record) = record else {
        let notice = if child.job.is_empty() {
            "This analyzer has not started a sandbox job yet."
        } else {
            "The sandbox has not stored this job's record yet: it is written when the job ends."
        };
        return Ok(Json(empty_answer(&q, notice)));
    };
    Ok(Json(answer(&record, &q)))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes/{pid}",
    summary = "One process of the run viewer's tree, for the details drawer under it (apiary-dashboard#612, step 2a): its facts written out (PID, parent, image, command line, start offset, user, integrity, how it was spawned, the important flag and why, its counters), its score and behaviours as the process detail computes them (step 7, from the process's own record), and the process-detail switch.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("pid" = inline(i64), Path, description = "The process id, as the tree lists it."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{pid, name, path, facts: [{label, value, code}], important, important_reason, score: {state, value, label, text}, behaviours: {groups: [{severity, label, items: [{label, technique}]}], empty_text}, more_info: {label, href, enabled, reason}}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, no sandbox analyzer of that id in it, or no process of that PID in its tree.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn process(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id, pid)): Path<(String, String, i64)>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (_run, _child, record) = crate::run_viewer::load(&state, &headers, verified, &id, &analyzer_id).await?;
    record
        .as_ref()
        .and_then(|record| detail(record, pid))
        .map(Json)
        .ok_or_else(|| crate::run_viewer::error(StatusCode::NOT_FOUND, format!("no process {pid} in this run's tree")))
}

/// Every process of the payload's tree, written out with its facts, in
/// depth-first order: the base of the drawer and the process detail
/// (`run_viewer_process_detail`). Pure.
pub(crate) fn rows(sandbox: &Value) -> Vec<Value> {
    build(sandbox, None, false).rows.into_iter().map(|(_, _, _, row)| row).collect()
}

/// One process for the details drawer: the process detail's answer, cut
/// down (its facts, score and behaviours). Pure.
fn detail(sandbox: &Value, pid: i64) -> Option<Value> {
    use crate::run_viewer_process_detail as full;
    let all = rows(sandbox);
    let row = all.iter().find(|row| row["pid"].as_i64() == Some(pid))?;
    let found = full::behaviours(sandbox, row, &full::sample_names(sandbox));
    let grouped = full::grouped(&found);
    let groups: Vec<Value> = grouped["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|group| {
            let mut items: Vec<Value> = Vec::new();
            for technique in group["techniques"].as_array().into_iter().flatten() {
                for item in technique["items"].as_array().into_iter().flatten() {
                    items.push(json!({"label": item["title"], "technique": technique["id"]}));
                }
            }
            for item in group["items"].as_array().into_iter().flatten() {
                items.push(json!({"label": item["title"], "technique": ""}));
            }
            json!({"severity": group["severity"], "label": group["label"], "items": items})
        })
        .collect();
    Some(json!({
        "pid": pid,
        "name": row["name"],
        "path": row["path"],
        "facts": row["facts"],
        "important": row["important"],
        "important_reason": row["important_reason"],
        "score": full::score(&found, full::user_started(&all, pid)),
        "behaviours": {"groups": groups, "empty_text": grouped["empty_text"]},
        "more_info": {"label": "More info", "href": null, "enabled": true, "reason": ""},
    }))
}

fn empty_answer(q: &ProcessesQuery, notice: &str) -> Value {
    json!({
        "source": "none", "total": 0, "total_text": "0", "shown_text": "", "page": 1, "pages": 1,
        "q": q.q.clone().unwrap_or_default(), "important": q.important.unwrap_or(false),
        "note": "", "empty_text": notice, "nodes": [],
    })
}

/// One process as the tree holds it, before it is written out.
#[derive(Clone, Debug, Default)]
struct Proc {
    pid: i64,
    ppid: i64,
    image: String,
    command_line: String,
    started_at: String,
    user: String,
    integrity: String,
    parent_image: String,
    started_by: String,
}

fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn from_tree(entry: &Value) -> Proc {
    Proc {
        pid: entry["pid"].as_i64().unwrap_or(-1),
        ppid: entry["ppid"].as_i64().unwrap_or(-1),
        image: text(entry, "image").to_string(),
        command_line: text(entry, "command_line").to_string(),
        started_at: text(entry, "started_at").to_string(),
        user: text(entry, "user").to_string(),
        integrity: text(entry, "integrity").to_string(),
        parent_image: text(entry, "parent_image").to_string(),
        started_by: text(entry, "started_by").to_string(),
    }
}

/// The processes of a `ps` listing after the run that the listing before it
/// does not hold (by PID), read by the header's columns: `PID`, `PPID` (when
/// there is one), `USER`, and the command (`ARGS`, `COMMAND`, `CMD` or
/// `NAME`, the rest of the line).
fn from_ps(sandbox: &Value) -> Vec<Proc> {
    let parse = |key: &str| -> Vec<Proc> {
        let lines: Vec<&str> = list(&sandbox["artifacts"], key).iter().filter_map(Value::as_str).collect();
        let Some(header) = lines.first() else { return Vec::new() };
        let columns: Vec<&str> = header.split_whitespace().collect();
        let at = |name: &str| columns.iter().position(|c| *c == name);
        let (Some(pid), ppid, user) = (at("PID"), at("PPID"), at("USER")) else { return Vec::new() };
        let command = ["ARGS", "COMMAND", "CMD", "NAME"].iter().find_map(|c| at(c)).unwrap_or(columns.len().saturating_sub(1));
        let name = at("NAME");
        lines[1..]
            .iter()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let pid = fields.get(pid)?.parse::<i64>().ok()?;
                let command_line = fields.get(command..).map(|rest| rest.join(" ")).unwrap_or_default();
                let image = name.and_then(|n| fields.get(n)).map(|s| s.to_string()).unwrap_or_else(|| {
                    command_line.split_whitespace().next().unwrap_or("").to_string()
                });
                Some(Proc {
                    pid,
                    ppid: ppid.and_then(|p| fields.get(p)).and_then(|p| p.parse().ok()).unwrap_or(-1),
                    image,
                    command_line,
                    user: user.and_then(|u| fields.get(u)).map(|s| s.to_string()).unwrap_or_default(),
                    ..Default::default()
                })
            })
            .collect()
    };
    let before: HashSet<i64> = parse("processes_before").iter().map(|p| p.pid).collect();
    parse("processes_after").into_iter().filter(|p| !before.contains(&p.pid)).collect()
}

/// How a process was started, from its parent: the parent's image, and its
/// command line where the tree holds the parent.
fn spawn(process: &Proc, parent_command: &str) -> Option<Value> {
    let parent = basename(&process.parent_image).to_ascii_lowercase();
    let command = parent_command.to_ascii_lowercase();
    let (kind, label) = match parent.as_str() {
        "wmiprvse.exe" => ("wmi", "WMI"),
        "svchost.exe" if command.contains("dcomlaunch") => ("com", "COM"),
        "svchost.exe" if command.contains("schedule") => ("task", "Scheduled task"),
        "svchost.exe" => ("service_host", "Service host"),
        "services.exe" => ("service", "Service"),
        "taskeng.exe" | "taskhostw.exe" => ("task", "Scheduled task"),
        "explorer.exe" => ("shell", "Shell"),
        "wscript.exe" | "cscript.exe" | "mshta.exe" => ("script", "Script host"),
        "powershell.exe" | "pwsh.exe" | "cmd.exe" => ("shell_command", "Command shell"),
        "" => return None,
        _ => return None,
    };
    Some(json!({"kind": kind, "label": label}))
}

struct Counters {
    files: HashMap<String, usize>,
    registry: HashMap<String, usize>,
}

/// Files and registry events by writing image (lower-case path for files,
/// lower-case image name for registry lines `... (image.exe)`), within the
/// payload's scope: files tagged `origin: sample`, or written by an image
/// of the payload's tree.
fn counters(sandbox: &Value, images: &HashSet<String>, names: &HashSet<String>) -> Counters {
    let mut files: HashMap<String, usize> = HashMap::new();
    for entry in list(sandbox, "files_written") {
        let image = text(entry, "process").to_ascii_lowercase();
        if text(entry, "origin") == "sample" || images.contains(&image) {
            *files.entry(image).or_default() += 1;
        }
    }
    let mut registry: HashMap<String, usize> = HashMap::new();
    for line in list(sandbox, "registry_changes").iter().filter_map(Value::as_str) {
        let Some(open) = line.rfind(" (") else { continue };
        let name = line[open + 2..].trim_end_matches(')').to_ascii_lowercase();
        if names.contains(&name) {
            *registry.entry(name).or_default() += 1;
        }
    }
    Counters { files, registry }
}

/// Whether a process is important, and why: the payload's first process,
/// one that wrote files or registry values, or a script host, shell or
/// living-off-the-land binary.
fn importance(process: &Proc, root: bool, files: usize, registry: usize) -> (bool, String) {
    let name = basename(&process.image).to_ascii_lowercase();
    if root {
        (true, "Started by the payload's launch.".into())
    } else if NOTABLE_IMAGES.contains(&name.as_str()) {
        (true, format!("{} is a script host, shell or system binary malware often uses.", basename(&process.image)))
    } else if files + registry > 0 {
        (true, "It wrote files or registry values.".into())
    } else {
        (false, String::new())
    }
}

/// The tree's rows for one record, written out, in depth-first order:
/// `(index, parent index, kept by the filter, row)`. Pure.
struct Built {
    source: &'static str,
    note: &'static str,
    rows: Vec<(usize, Option<usize>, bool, Value)>,
}

fn build(sandbox: &Value, needle: Option<&str>, only_important: bool) -> Built {
    let tree = list(sandbox, "process_tree");
    let (source, procs, note): (&'static str, Vec<Proc>, &'static str) = if !tree.is_empty() {
        let note = if tree.iter().any(|p| p.get("origin").is_some()) {
            "From payload start: the processes the payload started and their children. Boot, setup, sandbox-agent and baseline processes are left out."
        } else {
            "The run's traced process tree: every process descends from the sample."
        };
        ("tree", payload_processes(sandbox).into_iter().map(from_tree).collect(), note)
    } else {
        ("ps", from_ps(sandbox), "This run kept no process tree: these are the processes running after it that were not running before it, from its process listings.")
    };
    let t0: Option<DateTime<Utc>> = payload_start(sandbox);
    let full_commands: HashMap<i64, String> = tree.iter().map(|p| (p["pid"].as_i64().unwrap_or(-1), text(p, "command_line").to_string())).collect();
    let images: HashSet<String> = procs.iter().map(|p| p.image.to_ascii_lowercase()).collect();
    let names: HashSet<String> = procs.iter().map(|p| basename(&p.image).to_ascii_lowercase()).collect();
    let counts = counters(sandbox, &images, &names);
    let pids: HashSet<i64> = procs.iter().map(|p| p.pid).collect();

    // Depth-first order from the roots (a process whose parent is not in the
    // tree), children by start time.
    let mut children: HashMap<i64, Vec<usize>> = HashMap::new();
    let mut roots: Vec<usize> = Vec::new();
    let mut order: Vec<usize> = (0..procs.len()).collect();
    order.sort_by_key(|&i| (parse_time(&procs[i].started_at), procs[i].pid));
    for &i in &order {
        if procs[i].ppid >= 0 && procs[i].ppid != procs[i].pid && pids.contains(&procs[i].ppid) {
            children.entry(procs[i].ppid).or_default().push(i);
        } else {
            roots.push(i);
        }
    }
    let mut flat: Vec<(usize, usize, Option<usize>)> = Vec::new(); // (index, depth, parent index)
    let mut seen: HashSet<usize> = HashSet::new();
    let mut stack: Vec<(usize, usize, Option<usize>)> = roots.iter().rev().map(|&r| (r, 0, None)).collect();
    while let Some((i, depth, parent)) = stack.pop() {
        if !seen.insert(i) {
            continue;
        }
        flat.push((i, depth, parent));
        if let Some(kids) = children.get(&procs[i].pid) {
            for &k in kids.iter().rev() {
                stack.push((k, depth + 1, Some(i)));
            }
        }
    }
    let root_set: HashSet<usize> = roots.iter().copied().collect();

    // Rows written out; `keep` says whether the filter matched the row itself.
    let mut rows: Vec<(usize, Option<usize>, bool, Value)> = Vec::new();
    for &(i, depth, parent) in &flat {
        let p = &procs[i];
        let files = counts.files.get(&p.image.to_ascii_lowercase()).copied().unwrap_or(0);
        let registry = counts.registry.get(&basename(&p.image).to_ascii_lowercase()).copied().unwrap_or(0);
        let (important, reason) = importance(p, root_set.contains(&i) && source == "tree", files, registry);
        let parent_command = full_commands.get(&p.ppid).map(String::as_str).unwrap_or("");
        let matched = needle.is_none_or(|n| {
            p.pid.to_string() == n || p.image.to_lowercase().contains(n) || p.command_line.to_lowercase().contains(n)
        });
        let keep = matched && (!only_important || important);
        let counter = |id: &str, label: &str, n: usize, note: &str| json!({"id": id, "label": label, "count": n, "count_text": count(n as u64), "note": note});
        let started = if p.started_at.is_empty() { String::new() } else { offset_text(t0, &p.started_at) };
        let spawn = spawn(p, parent_command);
        let notes = [
            ("Files", files, "matched by image: file events carry no PID yet"),
            ("Registry", registry, "matched by image name: registry events carry no PID yet"),
        ];
        let mut facts: Vec<Value> = [
            ("PID", p.pid.to_string(), true),
            ("Parent PID", if p.ppid >= 0 { p.ppid.to_string() } else { String::new() }, true),
            ("Image", p.image.clone(), true),
            ("Command line", p.command_line.clone(), true),
            ("Started", started.clone(), false),
            ("User", p.user.clone(), false),
            ("Integrity", p.integrity.clone(), false),
            ("Spawned via", spawn.as_ref().and_then(|s| s["label"].as_str()).unwrap_or("").to_string(), false),
            ("Started by", p.started_by.clone(), false),
            ("Important", if important { reason.clone() } else { "No".to_string() }, false),
        ]
        .into_iter()
        .filter(|(_, value, _)| !value.is_empty())
        .map(|(label, value, code)| json!({"label": label, "value": value, "code": code}))
        .collect();
        for (label, n, note) in notes {
            facts.push(json!({"label": label, "value": format!("{} ({note})", count(n as u64)), "code": false}));
        }
        facts.push(json!({"label": "Network", "value": "not attributed: network events carry no process yet (dash#612 capture need 1)", "code": false}));
        let row = json!({
            "key": format!("{}-{}", p.pid, i),
            "pid": p.pid,
            "ppid": p.ppid,
            "depth": depth,
            "name": basename(&p.image),
            "path": p.image,
            "command_line": p.command_line,
            "started": started,
            "started_at": p.started_at,
            "user": p.user,
            "integrity": p.integrity,
            "spawn": spawn.unwrap_or(Value::Null),
            "started_by": if p.started_by.is_empty() { Value::Null } else { json!(p.started_by) },
            "counters": [
                counter("files", "Files", files, "Matched by image: file events carry no PID yet."),
                counter("registry", "Registry", registry, "Matched by image name: registry events carry no PID yet."),
                counter("network", "Network", 0, "Network events carry no process yet (dash#612 capture need 1)."),
            ],
            "important": important,
            "important_reason": reason,
            "facts": facts,
            "matched": needle.is_some() && matched,
        });
        rows.push((i, parent, keep, row));
    }
    Built { source, note, rows }
}

/// The answer for one record. Pure.
fn answer(sandbox: &Value, q: &ProcessesQuery) -> Value {
    let needle = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_lowercase);
    let only_important = q.important.unwrap_or(false);
    let Built { source, note, rows } = build(sandbox, needle.as_deref(), only_important);
    let filtering = needle.is_some() || only_important;
    let kept: HashSet<usize> = if filtering {
        let parent_of: HashMap<usize, Option<usize>> = rows.iter().map(|(i, parent, _, _)| (*i, *parent)).collect();
        let mut kept = HashSet::new();
        for (i, _, keep, _) in &rows {
            if *keep {
                let mut at = Some(*i);
                while let Some(node) = at {
                    if !kept.insert(node) {
                        break;
                    }
                    at = parent_of.get(&node).copied().flatten();
                }
            }
        }
        kept
    } else {
        rows.iter().map(|(i, ..)| *i).collect()
    };
    let visible: Vec<(usize, Option<usize>, Value)> =
        rows.into_iter().filter(|(i, ..)| kept.contains(i)).map(|(i, parent, _, mut row)| {
            // The full record is the drawer's read (`…/processes/{pid}`).
            if let Some(fields) = row.as_object_mut() {
                fields.remove("facts");
            }
            (i, parent, row)
        }).collect();

    let total = visible.len();
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page = q.page.unwrap_or(1).clamp(1, pages);
    let slice: Vec<(usize, Option<usize>, Value)> = visible.into_iter().skip((page - 1) * PAGE_SIZE).take(PAGE_SIZE).collect();
    let on_page: HashSet<usize> = slice.iter().map(|(i, ..)| *i).collect();
    let nodes = nest(slice, &on_page);
    let shown_text = if pages > 1 {
        format!("Page {page} of {pages}: rows {} to {} of {}", (page - 1) * PAGE_SIZE + 1, ((page - 1) * PAGE_SIZE + PAGE_SIZE).min(total), count(total as u64))
    } else if total == 1 {
        "1 process".to_string()
    } else {
        format!("{} processes", count(total as u64))
    };
    let empty_text = if filtering {
        "No process matches the filter."
    } else if source == "tree" {
        "The payload started no process the capture recorded."
    } else {
        "No process was running after the run that was not running before it."
    };
    json!({
        "source": source,
        "total": total,
        "total_text": count(total as u64),
        "shown_text": shown_text,
        "page": page,
        "pages": pages,
        "q": q.q.clone().unwrap_or_default(),
        "important": only_important,
        "note": note,
        "empty_text": empty_text,
        "nodes": nodes,
    })
}

/// Nests one page's rows (depth-first order) under their parents on the
/// page; a row whose parent is not on the page is a root marked
/// `continued` (its parent is on an earlier page or filtered out).
fn nest(slice: Vec<(usize, Option<usize>, Value)>, on_page: &HashSet<usize>) -> Vec<Value> {
    fn take(rows: &mut std::iter::Peekable<std::vec::IntoIter<(usize, Option<usize>, Value)>>, parent: Option<usize>, on_page: &HashSet<usize>) -> Vec<Value> {
        let mut out = Vec::new();
        while let Some((_, row_parent, _)) = rows.peek() {
            let belongs = match parent {
                None => true,
                Some(p) => *row_parent == Some(p),
            };
            if !belongs {
                break;
            }
            let (i, row_parent, mut row) = rows.next().expect("peeked");
            row["continued"] = json!(parent.is_none() && row_parent.is_some_and(|p| !on_page.contains(&p)));
            row["children"] = json!(take(rows, Some(i), on_page));
            out.push(row);
        }
        out
    }
    let mut rows = slice.into_iter().peekable();
    take(&mut rows, None, on_page)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn windows() -> Value {
        json!({
            "started_at": "2026-12-11T02:52:27Z",
            "process_tree": [
                {"pid": 8888, "ppid": 1552, "origin": "sample", "image": "C:\\Windows\\System32\\rundll32.exe", "parent_image": "C:\\Windows\\System32\\svchost.exe", "command_line": "rundll32.exe C:\\Users\\u\\Downloads\\a.dll,#1", "started_at": "2026-12-11T02:55:06Z", "user": "PC\\u", "integrity": "Medium"},
                {"pid": 952, "ppid": 8888, "origin": "sample", "image": "C:\\Windows\\SysWOW64\\rundll32.exe", "parent_image": "C:\\Windows\\System32\\rundll32.exe", "command_line": "rundll32.exe a.dll,#1", "started_at": "2026-12-11T02:55:07Z"},
                {"pid": 4000, "ppid": 952, "origin": "baseline", "image": "C:\\Windows\\System32\\cmd.exe", "parent_image": "C:\\Windows\\SysWOW64\\rundll32.exe", "command_line": "cmd /c whoami", "started_at": "2026-12-11T02:55:08Z"},
                {"pid": 4100, "ppid": 4000, "origin": "baseline", "image": "C:\\Windows\\System32\\whoami.exe", "parent_image": "C:\\Windows\\System32\\cmd.exe", "command_line": "whoami", "started_at": "2026-12-11T02:55:09Z"},
                {"pid": 6172, "ppid": 1016, "origin": "baseline", "image": "C:\\Windows\\System32\\smartscreen.exe", "command_line": "smartscreen.exe -Embedding", "started_at": "2026-12-11T02:54:49Z"},
                {"pid": 1016, "ppid": 700, "origin": "system", "image": "C:\\Windows\\System32\\svchost.exe", "command_line": "svchost.exe -k DcomLaunch -p", "started_at": "2026-12-11T02:50:00Z"},
                {"pid": 7000, "ppid": 1016, "origin": "sample", "image": "C:\\Users\\u\\evil.exe", "parent_image": "C:\\Windows\\System32\\svchost.exe", "command_line": "evil.exe", "started_at": "2026-12-11T02:56:00Z"}
            ],
            "files_written": [
                {"path": "C:\\x.txt", "process": "C:\\Windows\\System32\\cmd.exe", "origin": "baseline"},
                {"path": "C:\\y.txt", "process": "C:\\Windows\\System32\\cmd.exe", "origin": "baseline"},
                {"path": "C:\\z.txt", "process": "C:\\Windows\\explorer.exe", "origin": "baseline"}
            ],
            "registry_changes": ["SetValue HKU\\x = 1 (whoami.exe)", "SetValue HKU\\y = 1 (powershell.exe)"]
        })
    }

    fn q(text: Option<&str>, important: Option<bool>, page: Option<usize>) -> ProcessesQuery {
        ProcessesQuery { q: text.map(str::to_string), important, page }
    }

    fn pids(nodes: &Value) -> Vec<(i64, usize)> {
        let mut out = Vec::new();
        fn walk(nodes: &Value, out: &mut Vec<(i64, usize)>) {
            for n in nodes.as_array().unwrap() {
                out.push((n["pid"].as_i64().unwrap(), n["depth"].as_u64().unwrap() as usize));
                walk(&n["children"], out);
            }
        }
        walk(nodes, &mut out);
        out
    }

    #[test]
    fn the_tree_starts_at_the_payload_nested_with_badges_and_counters() {
        let a = answer(&windows(), &q(None, None, None));
        assert_eq!(a["source"], "tree");
        assert_eq!(a["shown_text"], "5 processes");
        assert_eq!(a["total"], 5);
        assert_eq!(pids(&a["nodes"]), [(8888, 0), (952, 1), (4000, 2), (4100, 3), (7000, 0)]);
        let root = &a["nodes"][0];
        assert_eq!(root["name"], "rundll32.exe");
        assert_eq!(root["started"], "+0 ms");
        assert_eq!(root["spawn"]["label"], "Service host");
        assert_eq!(root["important"], true);
        assert_eq!(a["nodes"][1]["spawn"]["label"], "COM");
        let cmd = &root["children"][0]["children"][0];
        assert_eq!(cmd["name"], "cmd.exe");
        assert_eq!(cmd["counters"][0]["count"], 2);
        assert_eq!(cmd["spawn"], Value::Null);
        assert_eq!(cmd["children"][0]["counters"][1]["count"], 1);
        assert_eq!(cmd["children"][0]["spawn"]["label"], "Command shell");
        assert!(root.get("facts").is_none());
        let drawer = detail(&windows(), 8888).unwrap();
        assert_eq!(drawer["score"]["state"], "scored");
        assert_eq!(drawer["score"]["label"], "Low");
        assert_eq!(drawer["behaviours"]["groups"][0]["items"][0]["technique"], "T1218.011");
        assert_eq!(drawer["more_info"]["enabled"], true);
        assert!(detail(&windows(), 6172).is_none());
        let facts: Vec<(String, String)> = drawer["facts"].as_array().unwrap().iter().map(|f| (f["label"].as_str().unwrap().to_string(), f["value"].as_str().unwrap().to_string())).collect();
        assert!(facts.contains(&("Integrity".into(), "Medium".into())));
        assert!(facts.contains(&("Spawned via".into(), "Service host".into())));
        assert!(facts.contains(&("Files".into(), "0 (matched by image: file events carry no PID yet)".into())));
        assert!(!facts.iter().any(|(label, _)| label == "Started by"));
    }

    #[test]
    fn a_filter_keeps_the_matches_and_their_ancestors() {
        let a = answer(&windows(), &q(Some("WHOAMI"), None, None));
        assert_eq!(pids(&a["nodes"]), [(8888, 0), (952, 1), (4000, 2), (4100, 3)]);
        assert_eq!(a["nodes"][0]["matched"], false);
        assert_eq!(a["nodes"][0]["children"][0]["children"][0]["children"][0]["matched"], true);
        let by_path = answer(&windows(), &q(Some("syswow64"), None, None));
        assert_eq!(pids(&by_path["nodes"]), [(8888, 0), (952, 1)]);
        let by_pid = answer(&windows(), &q(Some("7000"), None, None));
        assert_eq!(pids(&by_pid["nodes"]), [(7000, 0)]);
        let none = answer(&windows(), &q(Some("nothing-here"), None, None));
        assert_eq!(none["total"], 0);
        assert_eq!(none["empty_text"], "No process matches the filter.");
    }

    #[test]
    fn only_important_keeps_the_important_ones_and_their_ancestors() {
        let a = answer(&windows(), &q(None, Some(true), None));
        // whoami wrote a registry value; its ancestors stay for context.
        assert_eq!(pids(&a["nodes"]), [(8888, 0), (952, 1), (4000, 2), (4100, 3), (7000, 0)]);
        let mut w = windows();
        w["registry_changes"] = json!([]);
        let b = answer(&w, &q(None, Some(true), None));
        assert_eq!(pids(&b["nodes"]), [(8888, 0), (952, 1), (4000, 2), (7000, 0)]);
    }

    #[test]
    fn pages_cut_the_depth_first_order_and_mark_continued_roots() {
        let mut tree = vec![json!({"pid": 1, "ppid": 0, "origin": "sample", "image": "/a", "started_at": "2026-12-11T00:00:00Z"})];
        for pid in 2..=150 {
            tree.push(json!({"pid": pid, "ppid": 1, "origin": "baseline", "image": "/b", "started_at": format!("2026-12-11T00:{:02}:{:02}Z", pid / 60, pid % 60)}));
        }
        let doc = json!({"process_tree": tree});
        let first = answer(&doc, &q(None, None, Some(1)));
        assert_eq!(first["pages"], 2);
        assert_eq!(first["total"], 150);
        assert_eq!(first["nodes"].as_array().unwrap().len(), 1);
        assert_eq!(first["nodes"][0]["children"].as_array().unwrap().len(), 99);
        assert_eq!(first["shown_text"], "Page 1 of 2: rows 1 to 100 of 150");
        let second = answer(&doc, &q(None, None, Some(9)));
        assert_eq!(second["page"], 2);
        assert_eq!(second["nodes"].as_array().unwrap().len(), 50);
        assert_eq!(second["nodes"][0]["continued"], true);
    }

    #[test]
    fn a_run_without_a_tree_lists_the_new_processes_from_ps() {
        let android = json!({"artifacts": {
            "processes_before": ["  PID  PPID USER         NAME                        ARGS", "    1     0 root         init                        init second_stage", "  200     1 root         zygote64                    zygote64"],
            "processes_after": ["  PID  PPID USER         NAME                        ARGS", "    1     0 root         init                        init second_stage", "  200     1 root         zygote64                    zygote64", "  900   200 u0_a1        com.example.app             com.example.app --flag"]
        }});
        let a = answer(&android, &q(None, None, None));
        assert_eq!(a["source"], "ps");
        assert_eq!(a["total"], 1);
        assert_eq!(a["nodes"][0]["pid"], 900);
        assert_eq!(a["nodes"][0]["name"], "com.example.app");
        assert_eq!(a["nodes"][0]["user"], "u0_a1");
        assert_eq!(a["nodes"][0]["command_line"], "com.example.app --flag");
        assert_eq!(a["nodes"][0]["started"], "");
    }

    #[test]
    fn linux_ps_aux_reads_its_command_column() {
        let linux = json!({"artifacts": {
            "processes_before": ["USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND", "root           1  1.5  0.5  24952 16016 ?        Ss   08:06   0:01 /sbin/init"],
            "processes_after": ["USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND", "root           1  1.5  0.5  24952 16016 ?        Ss   08:06   0:01 /sbin/init", "rachel      2621  0.0  0.1   8000  3000 ?        S    08:06   0:00 /bin/bash /home/rachel/x.sh"]
        }});
        let a = answer(&linux, &q(None, None, None));
        assert_eq!(a["nodes"][0]["pid"], 2621);
        assert_eq!(a["nodes"][0]["name"], "bash");
        assert_eq!(a["nodes"][0]["command_line"], "/bin/bash /home/rachel/x.sh");
        assert_eq!(a["nodes"][0]["important"], true);
    }
}
