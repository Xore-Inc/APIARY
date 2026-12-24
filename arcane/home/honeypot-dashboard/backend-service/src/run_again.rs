//! Run a run again (apiary-dashboard#683):
//! `POST /api/v1/workbench/runs/{id}/again`.
//!
//! The new run has every setting of the old one: the sample or URL, the
//! analyzers with their limits and options, the automation profile as it was
//! then, the tools, who may see it and how long it is kept. It belongs to the
//! caller and goes through `create_run` like any other, so the caller's rights
//! and today's limits are checked again.
//!
//! Nothing changes silently. A setting that is no longer allowed or available
//! refuses the run with its reason, and [`unchanged`] compares what would be
//! queued with the old run as the last step before it is.
//!
//! A run shared by link gets new links with the same labels and lifetimes.
//! Their access codes are new and answered once; an old code is never read
//! (only its hash exists) and never copied.

use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde_json::{json, Value};

use crate::caller_limits::Refusal;
use crate::run_options::{QueueShareLink, RunPrivacy};
use crate::run_viewer::{error, parse_time, Failure};
use crate::trust::VerifiedActor;
use crate::workbench_domain::{WorkbenchRun, WorkbenchSelection};
use crate::workbench_orchestrator::{CreateRunError, CreateRunRequest};
use crate::AppState;

#[utoipa::path(
    post,
    path = "/api/v1/workbench/runs/{id}/again",
    summary = "Run a run again with exactly its settings (apiary-dashboard#683): target, analyzers, limits, options, automation profile, tools, visibility and retention. The new run is the caller's. Anything no longer allowed or available refuses it.",
    params(
        ("id" = inline(String), Path, description = "The Workbench run to repeat."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{run, reused, shares}`, as for a new run. `reused` is true when an identical run queued moments ago is still going. `shares` holds the new share links of a run shared by link, each with its new access code, shown only here.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Not repeated: a setting is no longer allowed or available, named in `error`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No valid service token or actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 429, description = "The account is at its run limit; `Retry-After` says when the window opens.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn run_again(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, Refusal> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    // The write scope: a developer credential repeats its own runs only.
    let scope = crate::workbench_api::share_write_scope(verified.as_ref().map(|Extension(v)| v), &actor);
    let run = crate::workbench_es::view_run_in_scope(&state.es, &id, scope)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "workbench record not found"))?;
    // The stored states may lag behind the workers (read only: another
    // account's run is not written on its behalf).
    let (run, _) = crate::workbench_orchestrator::reconcile_run(run);
    let request = request_of(run, &actor).map_err(refused)?;
    crate::workbench_api::queue_run(&state, request, &actor).await.map_err(|failure| match failure {
        CreateRunError::Validation(message) => refused(message).into(),
        CreateRunError::NotFound => refused("the sample's file is no longer stored".into()).into(),
        CreateRunError::Storage(err) => error(StatusCode::BAD_GATEWAY, err.to_string()).into(),
        CreateRunError::Limited(limited) => Refusal::Limited(limited),
    })
}

fn refused(reason: String) -> Failure {
    error(StatusCode::BAD_REQUEST, format!("This run cannot be repeated with the same settings: {reason}"))
}

/// Why a run cannot be repeated yet. Two of the same at once would run the
/// sample twice side by side, on the same request marker.
pub fn still_going(run: &WorkbenchRun) -> Option<&'static str> {
    let ended = |state: &str| crate::workbench_domain::is_terminal_state(state);
    (!run.children.iter().all(|child| ended(&child.state))).then_some("The run is still going.")
}

/// The old run as a request by `actor`.
fn request_of(run: WorkbenchRun, actor: &str) -> Result<CreateRunRequest, String> {
    if still_going(&run).is_some() {
        return Err("it is still going".into());
    }
    if run.recipe_snapshot.is_empty() {
        return Err("it does not record what it was submitted with".into());
    }
    let (payload_sha256, target_url, url_mode) = match &run.url {
        Some(url) => (String::new(), url.url.clone(), url.mode.clone()),
        None => (run.payload_sha256.clone(), String::new(), String::new()),
    };
    Ok(CreateRunRequest {
        payload_sha256,
        target_url,
        url_mode,
        tools: run.tools.clone(),
        owner: actor.to_string(),
        recipe_id: String::new(),
        recipe_revision: 0,
        recipe_name: run.recipe_name.clone(),
        analyzers: Vec::new(),
        privacy: RunPrivacy {
            visibility: run.visibility.clone(),
            auto_delete_days: days_between(&run.created_at, &run.expires_at)?,
            share_links: share_links(&run)?,
        },
        repeats: Some(Box::new(run)),
    })
}

/// The whole days a run or link was asked to live; 0 when it does not end.
/// The end is written a moment before or after the start, hence the rounding.
fn days_between(created_at: &str, expires_at: &str) -> Result<u32, String> {
    if expires_at.is_empty() {
        return Ok(0);
    }
    parse_time(created_at)
        .zip(parse_time(expires_at))
        .map(|(created, expires)| ((expires - created).num_seconds() + 43_200) / 86_400)
        .and_then(|days| u32::try_from(days).ok())
        .filter(|days| *days > 0)
        .ok_or_else(|| "how long it was to be kept cannot be read".into())
}

/// The links of a run shared by link, to be made anew. Only the owner's: the
/// ones an administrator added later are not part of the run's settings.
fn share_links(run: &WorkbenchRun) -> Result<Vec<QueueShareLink>, String> {
    if run.visibility != "link" {
        return Ok(Vec::new());
    }
    let links = run
        .shares
        .iter()
        .filter(|share| share.revoked_at.is_empty() && share.created_by == run.owner)
        .map(|share| {
            Ok(QueueShareLink { label: share.label.clone(), expires_in_days: days_between(&share.created_at, &share.expires_at)? })
        })
        .collect::<Result<Vec<_>, String>>()?;
    if links.is_empty() {
        return Err("it was shared by link and all of its links were revoked".into());
    }
    Ok(links)
}

/// The old run's analyzers as `create_run` takes them. The automation spec is
/// the server's own and never part of a request; `create_run` puts the old
/// run's back.
pub fn selections_of(run: &WorkbenchRun) -> Vec<WorkbenchSelection> {
    let mut selections = run.recipe_snapshot.clone();
    for selection in &mut selections {
        selection.run.automation = None;
    }
    selections
}

/// The old run's automation for one analyzer: the actions it ran with, not
/// what the profile says today.
pub fn automation_of(run: &WorkbenchRun, analyzer_id: &str) -> Option<crate::automation_profiles::AutomationSpec> {
    run.recipe_snapshot.iter().find(|s| s.analyzer_id == analyzer_id)?.run.automation.clone()
}

/// Refuses when anything about to be queued differs from the old run. A value
/// the old run left blank (its record is older than the option) is no
/// difference: blank always meant the route's default.
pub fn unchanged(run: &WorkbenchRun, now: &[WorkbenchSelection]) -> Result<(), String> {
    let blank = |value: &Value| match value {
        Value::Null => true,
        Value::Bool(on) => !on,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(text) => text.is_empty() || text == "default",
        _ => false,
    };
    if now.len() != run.recipe_snapshot.len() {
        return Err("its analyzers would not be the same".into());
    }
    for was in &run.recipe_snapshot {
        let is = now
            .iter()
            .find(|s| s.analyzer_id == was.analyzer_id)
            .ok_or_else(|| format!("{} would be left out", was.analyzer_id))?;
        for (was_part, is_part) in [(json!(was.options), json!(is.options)), (json!(was.run), json!(is.run))] {
            for (setting, value) in was_part.as_object().into_iter().flatten() {
                if !blank(value) && is_part[setting] != *value {
                    return Err(format!("{} would change on {}", setting.replace('_', " "), was.analyzer_id));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automation_profiles::AutomationSpec;
    use crate::run_options::RunOptions;
    use crate::run_target::UrlTarget;
    use crate::run_tools::ToolRef;
    use crate::workbench_domain::{default_options, RunShare};

    fn old_run() -> WorkbenchRun {
        WorkbenchRun {
            id: "run_1".into(),
            owner: "alice".into(),
            payload_sha256: "b".repeat(64),
            recipe_name: "Quick look".into(),
            visibility: "team".into(),
            created_at: "2026-12-01T10:00:00.900Z".into(),
            expires_at: "2026-12-08T10:00:00.100Z".into(),
            tools: vec![ToolRef { sha256: "a".repeat(64), name: "procmon.exe".into(), size: 5, kind: "pe-exe".into() }],
            recipe_snapshot: vec![WorkbenchSelection {
                analyzer_id: "windows-sandbox".into(),
                options: default_options("windows-sandbox"),
                run: RunOptions {
                    duration_seconds: 120,
                    network_mode: "guarded".into(),
                    automation_profile: "office".into(),
                    automation: Some(AutomationSpec { id: "office".into(), name: "As it was".into(), ..Default::default() }),
                    ..Default::default()
                },
            }],
            ..Default::default()
        }
    }

    fn share(label: &str, revoked: bool, by: &str) -> RunShare {
        RunShare {
            id: format!("share-{label}"),
            label: label.into(),
            created_by: by.into(),
            created_at: "2026-12-01T10:00:01Z".into(),
            expires_at: "2026-12-04T10:00:01Z".into(),
            revoked_at: if revoked { "2026-12-02T10:00:00Z".into() } else { String::new() },
            ..Default::default()
        }
    }

    #[test]
    fn every_setting_is_carried_over_and_the_run_is_the_callers() {
        let request = request_of(old_run(), "bob").ok().unwrap();
        assert_eq!(request.owner, "bob");
        assert_eq!(request.payload_sha256, "b".repeat(64));
        assert_eq!(request.recipe_name, "Quick look");
        assert_eq!(request.tools, old_run().tools);
        assert_eq!(request.privacy, RunPrivacy { visibility: "team".into(), auto_delete_days: 7, share_links: Vec::new() });
    }

    #[test]
    fn a_kept_run_stays_kept_and_a_url_run_repeats_its_url() {
        let mut run = old_run();
        run.expires_at = String::new();
        run.url = Some(UrlTarget { url: "https://example.test/".into(), mode: "download".into(), sha256: "b".repeat(64) });
        let request = request_of(run, "bob").ok().unwrap();
        assert_eq!(request.privacy.auto_delete_days, 0);
        assert_eq!((request.payload_sha256.as_str(), request.target_url.as_str(), request.url_mode.as_str()), ("", "https://example.test/", "download"));
    }

    /// An unreadable end is not "keep it for ever".
    #[test]
    fn an_unreadable_retention_refuses() {
        let mut run = old_run();
        run.expires_at = "soon".into();
        assert!(request_of(run, "bob").is_err());
    }

    #[test]
    fn links_are_asked_for_anew_without_revoked_or_administrators_ones() {
        let mut run = old_run();
        run.visibility = "link".into();
        run.shares = vec![share("vendor", false, "alice"), share("gone", true, "alice"), share("later", false, "root")];
        let request = request_of(run.clone(), "bob").ok().unwrap();
        assert_eq!(request.privacy.share_links, vec![QueueShareLink { label: "vendor".into(), expires_in_days: 3 }]);
        run.shares.remove(0);
        assert!(request_of(run, "bob").err().unwrap().contains("revoked"));
    }

    #[test]
    fn a_run_without_recorded_settings_is_refused() {
        let run = WorkbenchRun { recipe_snapshot: Vec::new(), ..old_run() };
        assert!(request_of(run, "bob").is_err());
    }

    #[test]
    fn a_run_that_is_still_going_is_not_repeated() {
        for (state, refused) in [("running", true), ("unknown", true), ("completed", false), ("failed", false)] {
            let mut run = old_run();
            run.children = vec![crate::workbench_domain::WorkbenchChild { state: state.into(), ..Default::default() }];
            assert_eq!(request_of(run, "bob").is_err(), refused, "{state}");
        }
    }

    #[test]
    fn the_automation_is_the_old_runs_own() {
        let run = old_run();
        assert!(selections_of(&run)[0].run.automation.is_none());
        assert_eq!(automation_of(&run, "windows-sandbox").unwrap().name, "As it was");
        assert!(automation_of(&run, "cape").is_none());
    }

    #[test]
    fn a_changed_setting_is_named() {
        let run = old_run();
        assert_eq!(unchanged(&run, &run.recipe_snapshot), Ok(()));

        let mut now = run.recipe_snapshot.clone();
        now[0].run.network_mode = "isolated".into();
        assert_eq!(unchanged(&run, &now), Err("network mode would change on windows-sandbox".into()));

        let mut now = run.recipe_snapshot.clone();
        now[0].run.automation.as_mut().unwrap().name = "Edited since".into();
        assert_eq!(unchanged(&run, &now), Err("automation would change on windows-sandbox".into()));

        let mut now = run.recipe_snapshot.clone();
        now[0].options.timeout_seconds += 1;
        assert_eq!(unchanged(&run, &now), Err("timeout seconds would change on windows-sandbox".into()));

        let mut now = run.recipe_snapshot.clone();
        now.push(WorkbenchSelection { analyzer_id: "ghidra".into(), ..Default::default() });
        assert!(unchanged(&run, &now).is_err());

        // Older than the option: blank then, the default's name now.
        let mut now = run.recipe_snapshot.clone();
        now[0].run.guest_image = "windows11".into();
        assert_eq!(unchanged(&run, &now), Ok(()));
    }

    /// Normalizing what was normalized once changes nothing, so a run that is
    /// still allowed is never refused by [`unchanged`].
    #[test]
    fn normalizing_again_keeps_the_settings() {
        for route in ["windows-sandbox", "linux-sandbox", "cape"] {
            let raw = RunOptions { duration_seconds: 120, ..Default::default() };
            let once = crate::run_options::normalize_target(route, true, false, raw).unwrap();
            let twice = crate::run_options::normalize_target(route, true, false, once.clone()).unwrap();
            assert_eq!(json!(once), json!(twice), "{route}");
        }
    }
}
