//! `GET /api/v1/payloads/{hash}/runs` (apiary-dashboard#596, #580): one
//! payload's Workbench runs as the payload page's run view shows them.
//!
//! The payload page's "Analysis results" link opened the generic results
//! list. This answers the payload's own runs for the view's run drop-down,
//! newest first (time, analyzers with their guest image, state; a run that
//! is still going says so), and the selected run written out: its facts and
//! each analyzer's state, summary, options, result link and, for a sandbox
//! analyzer, its workspace. `run` selects a run; without one, or with one the
//! caller cannot see, the newest completed run is selected (the newest run
//! when none has completed). `kind=sandbox` keeps only the runs with a
//! sandbox analyzer, for the payload's Sandbox tab.
//!
//! Scoped like the run list (#426): the caller's own runs, every account's
//! for a verified administrator. Read only: a run is reconciled for display
//! and never written here.

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::contract;
use crate::display::TimeDisplay;
use crate::display_regions::Fact;
use crate::run_options::RunOptions;
use crate::trust::VerifiedActor;
use crate::workbench_domain::{is_terminal_state, WorkbenchChild, WorkbenchRun};
use crate::workbench_es::RunScope;
use crate::AppState;

/// The analyzers that detonate in a sandbox guest and have a workspace.
pub const SANDBOX_ANALYZERS: &[&str] = &["linux-sandbox", "windows-sandbox", "windows-ghosts", "cape", "browser-check"];
/// The analyzers whose workspace page (`/live/{run}/{analyzer}`) exists.
const WORKSPACE_ANALYZERS: &[&str] = &["windows-sandbox", "linux-sandbox", "cape"];

#[derive(Deserialize, Default, Debug)]
pub struct RunsQuery {
    #[serde(default)]
    pub run: Option<String>,
    /// `sandbox`: only the runs with a sandbox analyzer.
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub tz: Option<String>,
}

fn guest_label(options: &RunOptions) -> Option<String> {
    let image = options.guest_image.trim();
    if image.is_empty() || image == "default" {
        return None;
    }
    crate::run_options::WINDOWS_GUEST_IMAGES
        .iter()
        .chain(crate::run_options::LINUX_GUEST_IMAGES)
        .find(|(id, _)| *id == image)
        .map(|(_, label)| label.to_string())
        .or_else(|| Some(image.to_string()))
}

/// An analyzer's name in the drop-down: with its guest image when one was chosen.
fn child_name(child: &WorkbenchChild) -> String {
    match child.run_options.as_ref().and_then(guest_label) {
        Some(guest) => format!("{} ({guest})", child.display_name),
        None => child.display_name.clone(),
    }
}

/// The state as the drop-down reads it: a run still going says so.
fn state_label(state: &str) -> String {
    if is_terminal_state(state) { state.replace('_', " ") } else { format!("in progress ({})", state.replace('_', " ")) }
}

fn network_label(options: &RunOptions) -> String {
    let id = if options.network_mode.is_empty() { "isolated" } else { options.network_mode.as_str() };
    let mut text = crate::run_options::NETWORK_MODES
        .iter()
        .find(|(mode, _)| *mode == id)
        .map(|(_, label)| label.to_string())
        .unwrap_or_else(|| id.to_string());
    if id == "guarded" && options.tls_intercept {
        text.push_str(", decrypting HTTPS");
    }
    if id == "tor" {
        let country = options.tor_exit_country.trim();
        text.push_str(&if country.is_empty() || country == "any" { ", exit any country".to_string() } else { format!(", exit {}", country.to_uppercase()) });
    }
    text
}

/// The options a sandbox analyzer ran with, in one line (what the run report lists).
pub fn run_options_line(o: &RunOptions) -> String {
    let mut parts = vec![format!("{} s run", o.duration_seconds), format!("starts in {}", if o.start_location.is_empty() { "the default folder" } else { &o.start_location }), format!("network {}", network_label(o))];
    if let Some(guest) = guest_label(o) {
        parts.push(format!("guest {guest}"));
    }
    if !o.command_line.is_empty() {
        parts.push(format!("arguments “{}”", o.command_line));
    }
    if o.change_extension {
        parts.push("extension fixed".into());
    }
    if o.hide_source {
        parts.push("source hidden".into());
    }
    if o.elevate {
        parts.push("elevated".into());
    }
    if o.interactivity == "live" {
        parts.push("analyst control".into());
    } else if !o.interactivity.is_empty() && o.interactivity != "default" {
        parts.push(format!("interaction {}", o.interactivity));
    }
    if o.live_video {
        parts.push("live video".into());
    }
    if !o.automation_profile.is_empty() {
        parts.push(format!("automation {}", o.automation_profile));
    }
    parts.join(", ")
}

fn plural(n: i64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn child_answer(run: &WorkbenchRun, child: &WorkbenchChild, time: &TimeDisplay) -> Value {
    let mut detail: Vec<String> = Vec::new();
    if let Some(options) = &child.run_options {
        detail.push(run_options_line(options));
    }
    if child.options.timeout_seconds > 0 {
        detail.push(format!("{} s limit", child.options.timeout_seconds));
    }
    detail.push(plural(child.attempts, "attempt", "attempts"));
    detail.push(format!("updated {}", time.date_time(&child.updated_at)));
    let workspace = WORKSPACE_ANALYZERS.contains(&child.analyzer_id.as_str());
    json!({
        "analyzer_id": child.analyzer_id,
        "label": child.display_name,
        "state": child.state,
        "summary": if child.summary.is_empty() { child.reason.clone() } else { child.summary.clone() },
        "detail": detail.join(" · "),
        "result_href": child.result_url,
        "result_label": format!("Result of {}", child.display_name),
        "workspace_href": if workspace { format!("/live/{}/{}", run.id, child.analyzer_id) } else { String::new() },
        "workspace_label": if !workspace { String::new() } else if is_terminal_state(&child.state) { "Open the workspace (replay)".to_string() } else { "Open the workspace (live)".to_string() },
        "sandbox": SANDBOX_ANALYZERS.contains(&child.analyzer_id.as_str()),
    })
}

fn run_answer(run: &WorkbenchRun, time: &TimeDisplay) -> Value {
    let fact = |label: &str, value: String| Fact { label: label.into(), value, code: false };
    let mut facts = vec![
        Fact { label: "Run".into(), value: run.id.clone(), code: true },
        fact("State", state_label(&run.state)),
        fact("Started", time.absolute(&run.created_at)),
        fact("Updated", time.absolute(&run.updated_at)),
        fact("Owner", run.owner.clone()),
        fact("Recipe", if run.recipe_name.is_empty() { "Chosen analyzers (no saved recipe)".into() } else { run.recipe_name.clone() }),
        fact("Visible to", if run.visibility == "team" { "The team".into() } else { "Its owner and administrators".into() }),
    ];
    if !run.expires_at.is_empty() {
        facts.push(fact("Kept until", time.absolute(&run.expires_at)));
    }
    if let Some(url) = &run.url {
        facts.push(Fact { label: "Target URL".into(), value: url.url.clone(), code: true });
    }
    if run.archived {
        let when = if run.archived_at.is_empty() { String::new() } else { time.absolute(&run.archived_at) };
        let by = if run.archived_by.is_empty() { String::new() } else { format!(" by {}", run.archived_by) };
        facts.push(fact("Archived", format!("{when}{by} (out of the owner's run count)").trim().to_string()));
    }
    json!({
        "id": run.id,
        "state": run.state,
        "archived": run.archived,
        "title": format!("Run of {}", time.absolute(&run.created_at)),
        "facts": facts,
        "children": run.children.iter().map(|c| child_answer(run, c, time)).collect::<Vec<_>>(),
    })
}

fn has_sandbox(run: &WorkbenchRun) -> bool {
    run.children.iter().any(|c| SANDBOX_ANALYZERS.contains(&c.analyzer_id.as_str()))
}

/// The answer over the payload's runs (newest first), already scoped.
pub fn answer(hash: &str, runs: Vec<WorkbenchRun>, q: &RunsQuery, all_accounts: bool, time: &TimeDisplay) -> Value {
    let sandbox_only = q.kind.as_deref() == Some("sandbox");
    let runs: Vec<WorkbenchRun> = runs
        .into_iter()
        .map(|run| crate::workbench_orchestrator::reconcile_run(run).0)
        .filter(|run| !sandbox_only || has_sandbox(run))
        .collect();
    let options: Vec<Value> = runs
        .iter()
        .map(|run| {
            let children: Vec<&WorkbenchChild> =
                run.children.iter().filter(|c| !sandbox_only || SANDBOX_ANALYZERS.contains(&c.analyzer_id.as_str())).collect();
            let names: Vec<String> = children.iter().map(|c| child_name(c)).collect();
            json!({
                "value": run.id,
                "label": format!(
                    "{} · {} · {}{}",
                    time.absolute(&run.created_at),
                    names.join(", "),
                    state_label(&run.state),
                    if run.archived { " · archived" } else { "" }
                ),
                "state": run.state,
            })
        })
        .collect();
    let asked = q.run.as_deref().filter(|id| !id.is_empty());
    let chosen = asked.and_then(|id| runs.iter().find(|run| run.id == id));
    let notice = match (asked, chosen) {
        (Some(_), None) if !runs.is_empty() => "That run is not one of this payload's runs you can see; the newest completed run is shown.".to_string(),
        _ => String::new(),
    };
    let selected = chosen.or_else(|| runs.iter().find(|run| run.state == "completed")).or_else(|| runs.first());
    let whose = if all_accounts { "every account's" } else { "your" };
    let what = if sandbox_only { "sandbox runs" } else { "analysis runs" };
    json!({
        "hash": hash,
        "scope_text": format!("Showing {whose} {what} of this payload, newest first."),
        "options": options,
        "selected": selected.map(|run| run.id.clone()),
        "notice": notice,
        "empty_text": if all_accounts {
            format!("No {what} have examined this payload yet.")
        } else {
            format!("You have no {what} on this payload. Runs are visible to their owner and to administrators.")
        },
        "run": selected.map(|run| run_answer(run, time)),
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads/{hash}/runs",
    summary = "One payload's Workbench runs for the payload page's run view: the drop-down's runs, newest first, and the selected run written out (apiary-dashboard#596, #580).",
    params(
        ("hash" = inline(contract::PayloadHash), Path, description = "Payload id: 32 or 64 lower-case hex characters."),
        ("run" = inline(Option<String>), Query, description = "The run to select. Without one, or one the caller cannot see, the newest completed run (the newest run when none has completed)."),
        ("kind" = inline(Option<String>), Query, description = "`sandbox`: only the runs with a sandbox analyzer."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards. The caller's own runs; a verified administrator's include every account's."),
    ),
    responses(
        (status = 200, description = "Success: `{hash, scope_text, options: [{value, label, state}], selected, notice, empty_text, run: {id, state, title, facts, children: [{analyzer_id, label, state, summary, detail, result_href, result_label, workspace_href, workspace_label, sandbox}]} | null}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No valid service token (or, on the Workbench, no actor identity).", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn runs(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(hash): Path<String>,
    Query(q): Query<RunsQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let actor = crate::workbench_api::require_actor(&headers).map_err(|(status, body)| (status, body.0["error"].as_str().unwrap_or("refused").to_string()))?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    let scope = crate::workbench_api::run_list_scope(verified, &actor);
    let hash = crate::payload_paths::canonical_key(&hash);
    let (runs, time) = tokio::join!(
        crate::workbench_es::list_runs_in_scope(&state.es, scope, &hash, crate::workbench_domain::MAX_RUNS, None, crate::workbench_es::Archived::Include),
        crate::preferences::time_display(&state, verified.map(|v| v.subject.as_str()), q.tz.as_deref()),
    );
    let runs = runs.map_err(|error| {
        tracing::warn!(error = %error, "payload runs: search failed");
        (StatusCode::BAD_GATEWAY, "the payload's runs could not be read".to_string())
    })?;
    Ok(Json(answer(&hash, runs, &q, scope == RunScope::AllAccounts, &time)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn child(id: &str, name: &str, state: &str) -> WorkbenchChild {
        WorkbenchChild {
            analyzer_id: id.into(),
            display_name: name.into(),
            state: state.into(),
            summary: format!("{name} summary"),
            result_url: format!("/r/{id}"),
            created_at: "2026-12-12T05:44:24Z".into(),
            updated_at: "2026-12-12T05:45:00Z".into(),
            attempts: 1,
            // Far ahead, so reconciling for display leaves a running child running.
            deadline: "2099-01-01T00:00:00Z".into(),
            queue_deadline: "2099-01-01T00:00:00Z".into(),
            ..Default::default()
        }
    }

    fn run(id: &str, at: &str, children: Vec<WorkbenchChild>) -> WorkbenchRun {
        let mut run = WorkbenchRun {
            id: id.into(),
            payload_sha256: "a".repeat(64),
            owner: "xore".into(),
            state: String::new(),
            created_at: at.into(),
            updated_at: at.into(),
            children,
            ..Default::default()
        };
        crate::workbench_domain::update_run_state(&mut run);
        run.updated_at = at.into();
        run
    }

    fn q(run: Option<&str>, kind: Option<&str>) -> RunsQuery {
        RunsQuery { run: run.map(String::from), kind: kind.map(String::from), tz: None }
    }

    #[test]
    fn the_newest_completed_run_is_selected_and_a_running_one_is_labelled() {
        let runs = vec![
            run("run_new", "2026-12-12T06:00:00Z", vec![child("linux-sandbox", "Linux sandbox", "running")]),
            run("run_done", "2026-12-12T05:44:24Z", vec![child("deterministic", "Deterministic local analysis", "completed")]),
        ];
        let answer = answer("h", runs, &q(None, None), false, &TimeDisplay::absolute_utc());
        assert_eq!(answer["selected"], "run_done");
        assert_eq!(answer["options"][0]["label"], "12 Dec, 06:00:00 UTC · Linux sandbox · in progress (running)");
        assert_eq!(answer["options"][1]["label"], "12 Dec, 05:44:24 UTC · Deterministic local analysis · completed");
        assert_eq!(answer["run"]["children"][0]["result_href"], "/r/deterministic");
        assert_eq!(answer["run"]["children"][0]["workspace_href"], "");
    }

    #[test]
    fn an_archived_run_stays_listed_and_says_it_is_archived() {
        let mut old = run("run_old", "2026-12-12T05:00:00Z", vec![child("deterministic", "Deterministic local analysis", "completed")]);
        crate::workbench_domain::set_archived(&mut old, true, "admin", "2026-12-12T07:00:00Z");
        let answer = answer("h", vec![old], &q(None, None), false, &TimeDisplay::absolute_utc());
        assert_eq!(answer["options"][0]["label"], "12 Dec, 05:00:00 UTC · Deterministic local analysis · completed · archived");
        assert_eq!(answer["run"]["archived"], true);
        let facts = answer["run"]["facts"].as_array().unwrap();
        let archived = facts.iter().find(|f| f["label"] == "Archived").unwrap();
        assert_eq!(archived["value"], "12 Dec, 07:00:00 UTC by admin (out of the owner's run count)");
    }

    #[test]
    fn a_run_in_the_url_is_selected_and_an_unknown_one_says_so() {
        let runs = vec![
            run("run_a", "2026-12-12T06:00:00Z", vec![child("linux-sandbox", "Linux sandbox", "completed")]),
            run("run_b", "2026-12-12T05:00:00Z", vec![child("deterministic", "Deterministic local analysis", "completed")]),
        ];
        let picked = answer("h", runs.clone(), &q(Some("run_b"), None), true, &TimeDisplay::absolute_utc());
        assert_eq!(picked["selected"], "run_b");
        assert_eq!(picked["notice"], "");
        let unknown = answer("h", runs, &q(Some("run_x"), None), true, &TimeDisplay::absolute_utc());
        assert_eq!(unknown["selected"], "run_a");
        assert!(unknown["notice"].as_str().unwrap().contains("not one of this payload's runs"));
        let child = &unknown["run"]["children"][0];
        assert_eq!(child["workspace_href"], "/live/run_a/linux-sandbox");
        assert_eq!(child["workspace_label"], "Open the workspace (replay)");
    }

    #[test]
    fn no_runs_answers_an_empty_view_naming_the_scope() {
        let mine = answer("h", vec![], &q(None, None), false, &TimeDisplay::absolute_utc());
        assert!(mine["run"].is_null());
        assert!(mine["selected"].is_null());
        assert!(mine["empty_text"].as_str().unwrap().starts_with("You have no analysis runs"));
        let all = answer("h", vec![], &q(None, Some("sandbox")), true, &TimeDisplay::absolute_utc());
        assert_eq!(all["empty_text"], "No sandbox runs have examined this payload yet.");
    }

    #[test]
    fn the_sandbox_kind_keeps_runs_with_a_sandbox_analyzer_and_names_their_guest() {
        let mut windows = child("windows-sandbox", "Windows sandbox", "completed");
        windows.run_options = Some(RunOptions { duration_seconds: 300, guest_image: "win10".into(), network_mode: "tor".into(), ..Default::default() });
        let runs = vec![
            run("run_static", "2026-12-12T06:00:00Z", vec![child("deterministic", "Deterministic local analysis", "completed")]),
            run("run_win", "2026-12-12T05:00:00Z", vec![child("deterministic", "Deterministic local analysis", "completed"), windows]),
        ];
        let answer = answer("h", runs, &q(None, Some("sandbox")), true, &TimeDisplay::absolute_utc());
        assert_eq!(answer["options"].as_array().unwrap().len(), 1);
        assert_eq!(answer["options"][0]["label"], "12 Dec, 05:00:00 UTC · Windows sandbox (Windows 10 Pro 22H2) · completed");
        let detail = answer["run"]["children"][1]["detail"].as_str().unwrap();
        assert!(detail.starts_with("300 s run, starts in the default folder, network Tor (exit country choice), exit any country, guest Windows 10 Pro 22H2"), "{detail}");
    }
}
