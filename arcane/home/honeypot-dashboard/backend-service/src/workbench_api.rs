//! Payload Workbench HTTP surface over workbench_orchestrator.rs's run/child
//! logic and workbench_es.rs's recipe storage.
//!
//! #3110: ownership used to be a plain BFF-supplied `owner` body/query
//! field, same precedent as preferences.rs/services_control.rs — fine for
//! those (audit logging, admin-only panes), but here it was also the
//! *authorization* check, so anyone who could reach this service (the
//! shared x-service-token, not a per-user secret) could act on any
//! operator's runs by naming them. Identity is now taken from
//! x-actor-username, a header only the BFF's serviceFetch/proxyToRust seam
//! sets (see backend.server.ts) from its own verified session — never from
//! client-controlled JSON/query. The `owner` field
//! stays on the wire so existing request bodies don't break, but nothing
//! here reads it: it isn't deserialized at all, so no handler can make an
//! access decision out of request data. There is deliberately no
//! "act as another operator" override either — every mutation is
//! admin-gated at the BFF, so a wire-level override would hand the whole
//! authorization decision back to anyone holding the shared service
//! token. An admin UI for another operator's runs gets added when it
//! exists, with its own authorization.

use crate::caller_limits::{self, Kind, Refusal};
use crate::contract;
use std::collections::BTreeMap;
use crate::run_options::{RunOptions, RunPrivacy};
use crate::run_presets;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::trust::{Role, VerifiedActor};
use crate::workbench_domain::{self, WorkbenchRecipe, WorkbenchRun, WorkbenchSelection};
use crate::workbench_es::{self, RunScope, SaveRecipeError, UpdateRunError};
use crate::workbench_orchestrator::{self, CreateRunError, CreateRunRequest};
use crate::AppState;

fn error(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error": message.into()})))
}

/// The caller identity the BFF verified and forwarded — see the module doc
/// comment. This username is the only owner any handler below acts on; the
/// forwarded role claim is not read here, so no request can widen its own
/// reach past the operator it authenticated as.
pub(crate) fn require_actor(headers: &HeaderMap) -> Result<String, (StatusCode, Json<Value>)> {
    headers
        .get("x-actor-username")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "actor identity required"))
}

/// Which runs a listing reads (#426). Only a verified administrator, a
/// `trust::VerifiedActor` with the admin role that the actor gate attaches
/// under `enforce`, sees every account's runs. Everyone else, a viewer, a
/// caller in `off`/`log` mode with no verified extension, is scoped to the
/// operator they authenticated as: the pre-#426 behaviour. The forwarded
/// `x-actor-role` header is never read here (see the module doc).
pub fn run_list_scope<'a>(verified: Option<&VerifiedActor>, actor: &'a str) -> RunScope<'a> {
    match verified {
        Some(verified) if verified.role == Role::Admin => RunScope::AllAccounts,
        _ => RunScope::Owner(actor),
    }
}

/// Which runs a share-link write (create, revoke) may change (dash#557). Only
/// a verified production administrator reaches every account's run. A
/// developer on the dev credential pair (#3866) keeps the admin role in its
/// assertion, but its actor is `dev:`-prefixed and it writes to its own runs
/// only: the dev key must never open a path into production records.
pub fn share_write_scope<'a>(verified: Option<&VerifiedActor>, actor: &'a str) -> RunScope<'a> {
    match verified {
        Some(verified) if verified.role == Role::Admin && !verified.username.starts_with(crate::trust::DEV_ACTOR_PREFIX) => RunScope::AllAccounts,
        _ => RunScope::Owner(actor),
    }
}

#[derive(Deserialize)]
pub struct AnalyzersQuery {
    #[serde(default)]
    hash: String,
    /// #4221: the catalog for a URL target instead of a sample.
    #[serde(default)]
    url: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/analyzers",
    summary = "Analyzers available for one payload.",
    params(
        ("hash" = inline(Option<String>), Query, description = "Payload id."),
        ("url" = inline(Option<String>), Query, description = "A URL target (#4221), checked server-side and never fetched; instead of hash."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", content((String = "text/plain"), (inline(serde_json::Value) = "application/json"))),
        (status = 404, description = "No such record, store, or route for the values given.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn analyzers(
    Query(query): Query<AnalyzersQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !query.url.trim().is_empty() {
        let target = crate::run_target::url_target(&query.url, "")
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let classification = workbench_domain::url_classification();
        let registry = workbench_domain::registry(&classification);
        return Ok(Json(json!({"classification": classification, "analyzers": registry, "url": target})));
    }
    let hash = query.hash.trim().to_lowercase();
    if !crate::payload_paths::is_valid_hash(&hash) {
        return Err(error(StatusCode::BAD_REQUEST, "invalid payload hash"));
    }
    let payload = crate::payload_paths::resolve_payload(&hash)
        .map_err(|_| error(StatusCode::NOT_FOUND, "captured payload not found"))?;
    let (head, total_size) = crate::payload_paths::read_payload_head_with_size(&payload)
        .map_err(|_| error(StatusCode::NOT_FOUND, "captured payload is unreadable"))?;
    let classification = crate::payload_kind::classify_payload_sized(&head, total_size);
    let registry = workbench_domain::registry(&classification);
    Ok(Json(
        json!({"classification": classification, "analyzers": registry}),
    ))
}

#[derive(Deserialize)]
pub struct CreateRunBody {
    #[serde(default)]
    payload_sha256: String,
    /// #4221: a URL target (instead of payload_sha256) and "open" or "download".
    #[serde(default)]
    target_url: String,
    #[serde(default)]
    url_mode: String,
    /// #4223: the tools collection, files uploaded through /workbench/tools.
    #[serde(default)]
    tools: Vec<crate::run_tools::ToolRef>,
    #[serde(default)]
    recipe_id: String,
    #[serde(default)]
    recipe_revision: i64,
    #[serde(default)]
    recipe_name: String,
    #[serde(default)]
    analyzers: Vec<WorkbenchSelection>,
    /// Run-level privacy and retention (#4102).
    #[serde(default)]
    privacy: crate::run_options::RunPrivacy,
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/runs",
    summary = "Start a Workbench run over one payload.",
    params(
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards; workbench_api.rs's require_actor rejects a missing or blank value with a JSON 401."),
    ),
    request_body(content = inline(serde_json::Value), description = "Deserialized by the handler into `CreateRunBody`. The shape is left open here on purpose -- see the module doc."),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No valid service token (or, on the Workbench, no actor identity).", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 429, description = "The account is at its run limit; `Retry-After` says when the window opens.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "Well-formed but unprocessable. Two causes, both text/plain: the Json<T> extractor refused the body before the handler ran, or the route's own domain check rejected the reference it was asked to resolve (the reports store answers this for an unresolvable scope or an unexpected storage failure).", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateRunBody>,
) -> Result<Json<Value>, Refusal> {
    let actor = require_actor(&headers)?;
    let request = CreateRunRequest {
        payload_sha256: body.payload_sha256,
        target_url: body.target_url,
        url_mode: body.url_mode,
        tools: body.tools,
        owner: actor.clone(),
        recipe_id: body.recipe_id,
        recipe_revision: body.recipe_revision,
        recipe_name: body.recipe_name,
        analyzers: body.analyzers,
        privacy: body.privacy,
        repeats: None,
    };
    queue_run(&state, request, &actor).await.map_err(|failure| match failure {
        CreateRunError::Validation(message) => error(StatusCode::BAD_REQUEST, message).into(),
        CreateRunError::NotFound => error(StatusCode::NOT_FOUND, "captured payload not found").into(),
        CreateRunError::Storage(err) => error(StatusCode::BAD_GATEWAY, err.to_string()).into(),
        CreateRunError::Limited(limited) => Refusal::Limited(limited),
    })
}

/// Queues a run and makes the share links asked for with it: what starting a
/// run and repeating one (run_again.rs) both answer.
pub(crate) async fn queue_run(
    state: &AppState,
    request: CreateRunRequest,
    actor: &str,
) -> Result<Json<Value>, CreateRunError> {
    let share_links = request.privacy.share_links.clone();
    let slot = caller_limits::take(Kind::Run, actor).map_err(CreateRunError::Limited)?;
    let created = workbench_orchestrator::create_run(state, request).await;
    // A refused request and a repeated submit of a run still going start
    // nothing, so they are not counted.
    if !matches!(created, Ok((_, false))) {
        caller_limits::give_back(slot);
    }
    let (run, reused) = created?;
    // #4228: the share links asked for at queue time, each with its own
    // access code (shown once here; only its hash is kept). A reused run
    // gets them too: it is the same owner's run (the owner is part of its
    // id), and the codes of any links it got before were shown only then.
    // The live-link cap applies as on the report.
    let mut shares = Vec::new();
    for link in &share_links {
        match issue_share(state, &run.id, actor, RunScope::Owner(actor), link.expires_in_days, &link.label).await {
            Ok(issued) => shares.push(issued),
            Err((_, Json(err))) => shares.push(json!({"label": link.label, "error": err["error"]})),
        }
    }
    let run = if shares.is_empty() { run } else { workbench_es::find_run(&state.es, &run.id, actor).await.unwrap_or(run) };
    Ok(Json(json!({"run": run, "reused": reused, "shares": shares})))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}",
    summary = "One Workbench run, with its children.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards; workbench_api.rs's require_actor rejects a missing or blank value with a JSON 401."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No valid service token (or, on the Workbench, no actor identity).", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn get_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let scope = run_list_scope(verified.as_ref().map(|Extension(v)| v), &actor);
    if scope == RunScope::AllAccounts {
        // #426: an administrator opens another account's run read only. The
        // owner's own path reconciles and persists the run; that is not done
        // on someone else's behalf here.
        let run = workbench_es::view_run_in_scope(&state.es, &id, scope)
            .await
            .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
        match run {
            None => return Err(error(StatusCode::NOT_FOUND, "workbench record not found")),
            Some(run) if run.owner != actor => {
                return Ok(Json(
                    json!({"run": workbench_orchestrator::reconcile_run(run).0}),
                ));
            }
            Some(_) => {}
        }
    }
    match workbench_orchestrator::get_run(&state, &id, &actor).await {
        Ok(run) => Ok(Json(json!({"run": run}))),
        Err(UpdateRunError::NotFound) => {
            Err(error(StatusCode::NOT_FOUND, "workbench record not found"))
        }
        Err(UpdateRunError::Mutate(message)) => Err(error(StatusCode::BAD_REQUEST, message)),
        Err(UpdateRunError::Storage(err)) => Err(error(StatusCode::BAD_GATEWAY, err.to_string())),
    }
}

#[derive(Deserialize)]
pub struct ListRunsQuery {
    #[serde(default)]
    hash: String,
    #[serde(default)]
    limit: usize,
    /// The window of the runs' created_at (store_window.rs): `all`, a duration
    /// such as `24h`, or `from`/`to` (RFC 3339) which replace it.
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
    /// `cursor` pages the list (apiary-dashboard#554); the answer then
    /// carries `total` and `next`.
    #[serde(default)]
    paging: Option<String>,
    /// The `next` cursor of the page before, with `paging=cursor`.
    #[serde(default)]
    after: Option<String>,
    /// apiary-dashboard#607: `exclude` (the default), `include` or `only`
    /// archived runs.
    #[serde(default)]
    archived: Option<String>,
    /// `oldest` lists oldest first (to pick runs to archive); newest first otherwise.
    #[serde(default)]
    order: Option<String>,
    /// `true`: only the caller's own runs, also for an administrator.
    #[serde(default)]
    mine: bool,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs",
    summary = "Payload Workbench runs: the calling operator's own, or every account's for a verified administrator.",
    params(
        ("hash" = inline(Option<String>), Query, description = "Narrow to one payload id."),
        ("limit" = inline(Option<contract::PositiveCount>), Query, description = "How many runs to return, newest first."),
        ("since" = inline(Option<String>), Query, description = "Window of the runs' created_at: `all`, or a duration such as `24h` or `7d`. from/to replace it."),
        ("from" = inline(Option<String>), Query, description = "Window start, RFC 3339, inclusive. Replaces since."),
        ("to" = inline(Option<String>), Query, description = "Window end, RFC 3339, inclusive. Replaces since."),
        ("paging" = inline(Option<String>), Query, description = "`cursor` pages the list by search_after on one point-in-time snapshot, newest first (`limit` is then the page size, at most 100); the answer carries `total` and `next` (apiary-dashboard#554)."),
        ("after" = inline(Option<String>), Query, description = "The `next` cursor of the page before (with paging=cursor). A cursor older than two minutes is answered 410."),
        ("archived" = inline(Option<String>), Query, description = "apiary-dashboard#607: `exclude` (default) leaves archived runs out, `include` lists them too, `only` lists only them."),
        ("order" = inline(Option<String>), Query, description = "`oldest` lists oldest first (with paging=cursor); newest first otherwise."),
        ("mine" = inline(Option<bool>), Query, description = "`true` lists only the caller's own runs, also for an administrator."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards; workbench_api.rs's require_actor rejects a missing or blank value with a JSON 401. A verified administrator (the actor assertion) lists every account's runs; any other caller lists its own."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No valid service token (or, on the Workbench, no actor identity).", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 410, description = "The cursor has expired; start the list again.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list_runs(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Query(query): Query<ListRunsQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let window = crate::store_window::window_clause(
        "created_at",
        query.since.as_deref(),
        query.from.as_deref(),
        query.to.as_deref(),
    )
    .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    let archived = workbench_es::Archived::parse(query.archived.as_deref()).map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    let oldest_first = match query.order.as_deref().map(str::trim).unwrap_or("") {
        "" | "newest" => false,
        "oldest" => true,
        other => return Err(error(StatusCode::BAD_REQUEST, format!("unknown order {other}; use newest or oldest"))),
    };
    let scope = if query.mine { RunScope::Owner(&actor) } else { run_list_scope(verified.as_ref().map(|Extension(v)| v), &actor) };
    // apiary-dashboard#607: the caller's own runs that count toward the limit.
    let quota = match workbench_es::count_runs_for_owner(&state.es, &actor).await {
        Ok(active) => json!({"active": active, "max": workbench_domain::MAX_RUNS_PER_OWNER}),
        Err(err) => {
            tracing::warn!(error = %err, "workbench runs: owner count failed");
            Value::Null
        }
    };
    if query.paging.as_deref() == Some("cursor") {
        let after = query.after.as_deref().filter(|text| !text.is_empty());
        if let Some(after) = after {
            crate::store_window::check_cursor_shape(after).map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        }
        let size = if query.limit == 0 { workbench_es::RUN_PAGE_MAX } else { query.limit };
        let list = workbench_es::RunListFilter { hash: query.hash.clone(), window, archived, oldest_first };
        let page = workbench_es::list_runs_page(&state.es, scope, &list, size, after)
            .await
            .map_err(|err| {
                let text = err.to_string();
                if text == crate::store_window::CURSOR_EXPIRED {
                    error(StatusCode::GONE, text)
                } else if text == crate::store_window::CURSOR_FOREIGN {
                    error(StatusCode::BAD_REQUEST, text)
                } else {
                    error(StatusCode::BAD_GATEWAY, text)
                }
            })?;
        return Ok(Json(json!({"runs": page.runs, "total": page.total, "next": page.next, "quota": quota})));
    }
    let runs = workbench_es::list_runs_in_scope(&state.es, scope, &query.hash, query.limit, window, archived)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
    Ok(Json(json!({"runs": runs, "quota": quota})))
}

/// The most runs one archive request changes.
pub const ARCHIVE_MAX: usize = 100;

#[derive(Deserialize, utoipa::ToSchema)]
pub struct ArchiveRunsBody {
    /// The runs to change: one, or a selection of at most 100.
    ids: Vec<String>,
    /// True archives them, false restores them.
    archived: bool,
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/runs/archive",
    summary = "Archive or restore runs (apiary-dashboard#607): one or a selection of the caller's own, or any account's for a verified administrator. An archived run is out of the owner's run count and hidden from the run list by default; nothing of it is deleted. Each change is audited.",
    request_body = ArchiveRunsBody,
    params(
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards; workbench_api.rs's require_actor rejects a missing or blank value with a JSON 401."),
    ),
    responses(
        (status = 200, description = "{changed: [run ids], unchanged: [run ids already in that state], missing: [run ids not found in the caller's scope], quota: {active, max}}.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "No ids, more than 100, or an id that is not a run id.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "The Json<T> extractor refused the body (not `{ids, archived}`) before the handler ran.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed a write.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn archive_runs(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Json(body): Json<ArchiveRunsBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let ids = archive_ids(&body.ids).map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    // The same reach as a share-link write: a verified production
    // administrator changes any account's run, everyone else their own.
    let scope = share_write_scope(verified, &actor);
    let action = if body.archived { "workbench_run.archive" } else { "workbench_run.unarchive" };
    let now = chrono::Utc::now().to_rfc3339();
    let (mut changed, mut unchanged, mut missing) = (Vec::new(), Vec::new(), Vec::new());
    for id in ids {
        let mut did = false;
        let outcome = workbench_es::update_run_in_scope(&state.es, &id, scope, |run| {
            did = workbench_domain::set_archived(run, body.archived, &actor, &now);
            Ok(did)
        })
        .await;
        let (result, owner) = match &outcome {
            Ok(run) if did => ("success", run.owner.clone()),
            Ok(run) => ("unchanged", run.owner.clone()),
            Err(UpdateRunError::NotFound) => ("not_found", String::new()),
            Err(_) => ("error", String::new()),
        };
        state.audit.log(crate::audit::AuditEvent {
            actor_subject: verified.map(|v| v.subject.clone()).unwrap_or_default(),
            actor_username: actor.clone(),
            action: action.into(),
            fields: [id.clone(), owner].into_iter().filter(|f| !f.is_empty()).collect(),
            result: result.into(),
            ..Default::default()
        });
        match outcome {
            Ok(_) if did => changed.push(id),
            Ok(_) => unchanged.push(id),
            Err(UpdateRunError::NotFound) => missing.push(id),
            Err(UpdateRunError::Mutate(message)) => return Err(error(StatusCode::BAD_REQUEST, message)),
            Err(UpdateRunError::Storage(err)) => return Err(error(StatusCode::BAD_GATEWAY, err.to_string())),
        }
    }
    // The count below, and the list the caller reads next, must see these
    // changes: without a refresh they show the runs as they were for up to
    // the index's refresh interval.
    if !changed.is_empty() {
        if let Err(err) = state.es.refresh(workbench_es::RUNS_INDEX).await {
            tracing::warn!(error = %err, "workbench runs refresh after archive failed; the quota may lag");
        }
    }
    let quota = match workbench_es::count_runs_for_owner(&state.es, &actor).await {
        Ok(active) => json!({"active": active, "max": workbench_domain::MAX_RUNS_PER_OWNER}),
        Err(_) => Value::Null,
    };
    Ok(Json(json!({"changed": changed, "unchanged": unchanged, "missing": missing, "quota": quota})))
}

/// The ids of an archive request: at least one, at most `ARCHIVE_MAX`, each a
/// run id, duplicates dropped in order.
fn archive_ids(ids: &[String]) -> Result<Vec<String>, String> {
    if ids.is_empty() {
        return Err("no runs given".into());
    }
    if ids.len() > ARCHIVE_MAX {
        return Err(format!("at most {ARCHIVE_MAX} runs per request"));
    }
    let mut out: Vec<String> = Vec::new();
    for id in ids {
        let id = id.trim();
        if !workbench_domain::valid_run_id(id) {
            return Err(format!("not a run id: {}", id.chars().take(80).collect::<String>()));
        }
        if !out.iter().any(|seen| seen == id) {
            out.push(id.to_string());
        }
    }
    Ok(out)
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/runs/{id}/children/{analyzer_id}/{action}",
    summary = "Cancel or retry one child of a run.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "Analyzer entry on this run; the orchestrator looks the child up by it."),
        ("action" = inline(contract::ChildAction), Path, description = "Child lifecycle action."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards; workbench_api.rs's require_actor rejects a missing or blank value with a JSON 401."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No valid service token (or, on the Workbench, no actor identity).", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn child_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((run_id, analyzer_id, action)): Path<(String, String, String)>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    match workbench_orchestrator::child_action(&state, &run_id, &analyzer_id, &action, &actor).await
    {
        Ok(run) => Ok(Json(json!({"run": run}))),
        Err(UpdateRunError::NotFound) => {
            Err(error(StatusCode::NOT_FOUND, "workbench record not found"))
        }
        Err(UpdateRunError::Mutate(message)) => Err(error(StatusCode::BAD_REQUEST, message)),
        Err(UpdateRunError::Storage(err)) => Err(error(StatusCode::BAD_GATEWAY, err.to_string())),
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/recipes",
    summary = "Saved Workbench recipes owned by the calling operator.",
    params(
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards; workbench_api.rs's require_actor rejects a missing or blank value with a JSON 401."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No valid service token (or, on the Workbench, no actor identity).", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list_recipes(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let recipes = workbench_es::list_recipes(&state.es, &actor)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
    Ok(Json(json!({"recipes": recipes})))
}

#[derive(Deserialize)]
pub struct SaveRecipeBody {
    #[serde(default)]
    id: String,
    name: String,
    #[serde(default)]
    description: String,
    scope: String,
    analyzers: Vec<WorkbenchSelection>,
    #[serde(default)]
    base_revision: i64,
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/recipes",
    summary = "Save a Workbench recipe.",
    params(
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards; workbench_api.rs's require_actor rejects a missing or blank value with a JSON 401."),
    ),
    request_body(content = inline(serde_json::Value), description = "Deserialized by the handler into `SaveRecipeBody`. The shape is left open here on purpose -- see the module doc."),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No valid service token (or, on the Workbench, no actor identity).", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 409, description = "The record changed since the revision the caller presented.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "Well-formed but unprocessable. Two causes, both text/plain: the Json<T> extractor refused the body before the handler ran, or the route's own domain check rejected the reference it was asked to resolve (the reports store answers this for an unresolvable scope or an unexpected storage failure).", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn save_recipe(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SaveRecipeBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let input = WorkbenchRecipe {
        id: body.id,
        name: body.name,
        description: body.description,
        scope: body.scope,
        analyzers: body.analyzers,
        ..Default::default()
    };
    match workbench_es::save_recipe(&state.es, input, &actor, body.base_revision).await {
        Ok(recipe) => Ok(Json(json!({"recipe": recipe}))),
        Err(SaveRecipeError::Validation(message)) => Err(error(StatusCode::BAD_REQUEST, message)),
        Err(SaveRecipeError::Conflict) => {
            Err(error(StatusCode::CONFLICT, "recipe revision conflict"))
        }
        Err(SaveRecipeError::NotFound) => {
            Err(error(StatusCode::NOT_FOUND, "workbench record not found"))
        }
        Err(SaveRecipeError::Storage(err)) => Err(error(StatusCode::BAD_GATEWAY, err.to_string())),
    }
}

#[cfg(test)]
mod share_link_tests {
    use super::refused;
    use serde_json::json;

    #[test]
    fn a_refusal_carries_its_reason_and_the_shared_page_s_words() {
        let answer = refused("expired", json!({})).0;
        assert_eq!(answer, json!({"opened": false, "refused": "expired", "message": "This link has expired."}));
        let answer = refused("code", json!({"attempts_left": 3})).0;
        assert_eq!(answer["attempts_left"], 3);
        assert_eq!(refused("signature", json!({})).0["message"], "This link is not valid.");
    }
}

#[cfg(test)]
mod tests {
    use super::{archive_ids, require_actor, run_list_scope, share_write_scope, CreateRunBody, SaveRecipeBody, ARCHIVE_MAX};
    use crate::trust::{Role, VerifiedActor};
    use crate::workbench_es::RunScope;
    use axum::http::{HeaderMap, StatusCode};

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            let name: axum::http::HeaderName = name.parse().expect("valid header name");
            headers.insert(name, value.parse().expect("valid header value"));
        }
        headers
    }

    #[test]
    fn require_actor_rejects_missing_identity() {
        // No forwarded identity at all -- the BFF didn't attach one, or a
        // request reached this tier some other way. Must refuse outright,
        // never fall back to a default trusted state.
        let (status, _) = require_actor(&HeaderMap::new()).expect_err("must reject");
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn require_actor_rejects_blank_username() {
        // Whitespace-only counts as absent, same as no header at all.
        let (status, _) =
            require_actor(&headers(&[("x-actor-username", "   ")])).expect_err("must reject");
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn require_actor_reads_and_trims_the_username() {
        let actor = require_actor(&headers(&[("x-actor-username", "  alice  ")]))
            .expect("must accept a present username");
        assert_eq!(actor, "alice");
    }

    #[test]
    fn the_role_claim_never_widens_the_resolved_owner() {
        // An admin is still only ever themselves at this tier. The role
        // header is forwarded (the BFF gates mutations with it) but reading
        // it here would make "whose run" a wire-level decision again.
        let actor = require_actor(&headers(&[
            ("x-actor-username", "root"),
            ("x-actor-role", "admin"),
        ]))
        .expect("must accept");
        assert_eq!(actor, "root");
    }

    fn verified(role: Role) -> VerifiedActor {
        VerifiedActor {
            subject: "sub-x".into(),
            username: "x".into(),
            role,
        }
    }

    #[test]
    fn an_admin_lists_every_account() {
        // Per role, #426: a verified administrator sees all accounts' runs.
        let admin = verified(Role::Admin);
        assert_eq!(run_list_scope(Some(&admin), "root"), RunScope::AllAccounts);
    }

    #[test]
    fn a_viewer_lists_only_their_own_runs() {
        // The viewer decision (#3976) is not widened: a viewer is scoped to
        // its own runs, which for a read-only account is none.
        let viewer = verified(Role::Viewer);
        assert_eq!(
            run_list_scope(Some(&viewer), "analyst"),
            RunScope::Owner("analyst")
        );
    }

    #[test]
    fn no_verified_actor_lists_only_their_own_runs() {
        // off/log mode attaches no verified extension; the header is not
        // evidence, so the caller stays on its own runs.
        assert_eq!(
            run_list_scope(None, "operator"),
            RunScope::Owner("operator")
        );
    }

    #[test]
    fn an_admin_header_without_a_verified_actor_does_not_widen() {
        let actor = require_actor(&headers(&[
            ("x-actor-username", "root"),
            ("x-actor-role", "admin"),
        ]))
        .expect("must accept");
        assert_eq!(run_list_scope(None, &actor), RunScope::Owner("root"));
    }

    #[test]
    fn archive_requests_take_one_to_a_hundred_run_ids() {
        assert!(archive_ids(&[]).is_err());
        let id = format!("run_{}", "a".repeat(64));
        assert_eq!(archive_ids(&[id.clone(), id.clone()]).unwrap(), vec![id.clone()]);
        assert!(archive_ids(&["../etc".to_string()]).is_err());
        let many: Vec<String> = (0..=ARCHIVE_MAX).map(|i| format!("run_{:064x}", i)).collect();
        assert!(archive_ids(&many).is_err());
    }

    #[test]
    fn share_writes_reach_another_accounts_run_only_for_a_verified_production_admin() {
        // dash#557: a verified admin reaches any owner's run; a viewer, an
        // admin role that is only a header, or the dev pair's admin
        // (`dev:`-prefixed actor, #3866) reaches its own run and nothing else.
        let admin = verified(Role::Admin);
        assert_eq!(share_write_scope(Some(&admin), "root"), RunScope::AllAccounts);
        assert!(share_write_scope(Some(&admin), "root").includes("operator-b"));
        let viewer = verified(Role::Viewer);
        assert!(share_write_scope(Some(&viewer), "analyst").includes("analyst"));
        assert!(!share_write_scope(Some(&viewer), "analyst").includes("operator-b"));
        let actor = require_actor(&headers(&[("x-actor-username", "root"), ("x-actor-role", "admin")])).expect("must accept");
        assert!(!share_write_scope(None, &actor).includes("operator-b"));
        let dev = VerifiedActor { subject: "dev:sub-x".into(), username: "dev:alice".into(), role: Role::Admin };
        assert_eq!(share_write_scope(Some(&dev), "dev:alice"), RunScope::Owner("dev:alice"));
        assert!(!share_write_scope(Some(&dev), "dev:alice").includes("operator-b"));
    }

    #[test]
    fn a_revoked_by_field_round_trips_and_stays_off_older_records() {
        // dash#557: an administrator's revoke is recorded on the link; a
        // record written before the field existed still parses.
        let old: crate::workbench_domain::RunShare = serde_json::from_value(serde_json::json!({
            "id": "share_1", "created_by": "alice", "created_at": "t", "expires_at": "t", "revoked_at": ""
        }))
        .expect("an older record parses");
        assert_eq!(old.revoked_by, "");
        assert!(serde_json::to_value(&old).expect("serializes").get("revoked_by").is_none());
    }

    #[test]
    fn a_spoofed_owner_field_is_not_deserialized_at_all() {
        // The core of #3110: a create body naming another operator must not
        // be able to attribute the run to them -- not for an analyst, not
        // for an admin. It stays accepted on the wire (older BFF builds
        // still send it) and is dropped before any handler sees it, so
        // create_run has nothing but require_actor()'s username to use.
        let body: CreateRunBody = serde_json::from_value(serde_json::json!({
            "payload_sha256": "a".repeat(64),
            "owner": "operator-b",
            "analyzers": [],
        }))
        .expect("legacy bodies carrying `owner` must still parse");
        assert_eq!(body.payload_sha256, "a".repeat(64));

        let recipe: SaveRecipeBody = serde_json::from_value(serde_json::json!({
            "name": "r",
            "owner": "operator-b",
            "scope": "private",
            "analyzers": [],
        }))
        .expect("legacy recipe bodies carrying `owner` must still parse");
        assert_eq!(recipe.name, "r");
    }
}

/// Body for a preset: the name, each sandbox route's options, and privacy.
#[derive(Deserialize)]
pub struct PresetBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    route_options: BTreeMap<String, RunOptions>,
    /// The analyzers the preset picks (#4102 addendum 6); absent on older clients.
    #[serde(default)]
    analyzers: Vec<String>,
    #[serde(default)]
    privacy: RunPrivacy,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/presets",
    summary = "The caller's run-option presets and autosave preference (#4102).",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list_presets(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let presets = run_presets::list(&state.es, &actor)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
    let prefs = run_presets::prefs(&state.es, &actor).await;
    Ok(Json(json!({"presets": presets, "prefs": prefs})))
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/presets",
    summary = "Save a run-option preset for the caller (#4102).",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the options or name are not acceptable.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create_preset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PresetBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    match run_presets::create(&state.es, &actor, &body.name, body.route_options, body.analyzers, body.privacy).await {
        Ok(preset) => Ok(Json(json!({"preset": preset}))),
        Err(message) => Err(error(StatusCode::BAD_REQUEST, message)),
    }
}

#[utoipa::path(
    put,
    path = "/api/v1/workbench/presets/{id}",
    summary = "Update one of the caller's presets (#4102). Autosave calls this.",
    params(("id" = inline(String), Path, description = "Preset id.")),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the options or name are not acceptable, or the preset is not the caller's.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn update_preset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<PresetBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    match run_presets::update(&state.es, &actor, &id, &body.name, body.route_options, body.analyzers, body.privacy).await {
        Ok(preset) => Ok(Json(json!({"preset": preset}))),
        Err(message) => Err(error(StatusCode::BAD_REQUEST, message)),
    }
}

#[utoipa::path(
    delete,
    path = "/api/v1/workbench/presets/{id}",
    summary = "Delete one of the caller's presets (#4102).",
    params(("id" = inline(String), Path, description = "Preset id.")),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the preset is not the caller's or does not exist.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn delete_preset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    run_presets::delete(&state.es, &actor, &id)
        .await
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    Ok(Json(json!({"deleted": id})))
}

fn profile_admin(verified: Option<&crate::trust::VerifiedActor>) -> bool {
    verified.is_some_and(|v| v.role == crate::trust::Role::Admin)
}

fn profile_writer(verified: Option<&crate::trust::VerifiedActor>) -> Result<(), (StatusCode, Json<Value>)> {
    if verified.is_some_and(|v| v.role == crate::trust::Role::Viewer) {
        return Err(error(StatusCode::FORBIDDEN, "viewers cannot change automation profiles"));
    }
    Ok(())
}

fn status_of(code: u16) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY)
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/automation-profiles",
    summary = "Automation profiles (#4338): the built-in ones and the team's, with each payload type's default.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list_automation_profiles(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<crate::trust::VerifiedActor>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    let profiles = crate::automation_profiles::list(&state.es)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
    let defaults: serde_json::Map<String, Value> = crate::automation_profiles::PROFILE_TYPES
        .iter()
        .filter_map(|ty| crate::automation_profiles::default_for(&profiles, ty).map(|p| (ty.to_string(), json!(p.id))))
        .collect();
    let admin = profile_admin(verified);
    let rows: Vec<Value> = profiles
        .iter()
        .map(|p| {
            let mut row = json!(p);
            row["editable"] = json!(crate::automation_profiles::may_edit(p, &actor, admin).is_ok() && !verified.is_some_and(|v| v.role == crate::trust::Role::Viewer));
            row
        })
        .collect();
    Ok(Json(json!({
        "profiles": rows,
        "defaults": defaults,
        "types": crate::automation_profiles::PROFILE_TYPES,
        "analyzers_after": crate::automation_profiles::AFTER_ANALYZERS,
        // #4370: profiles may reboot; the routes that run it, and why the others skip it.
        "reboot_reason": "",
        "reboot_routes": crate::automation_profiles::REBOOT_ROUTES,
        "reboot_unsupported": crate::automation_profiles::REBOOT_UNSUPPORTED,
    })))
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/automation-profiles",
    summary = "Create an automation profile for the team (#4338).",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the profile is not acceptable.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "A viewer.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create_automation_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<crate::trust::VerifiedActor>>,
    Json(body): Json<crate::automation_profiles::ProfileInput>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    profile_writer(verified.as_ref().map(|Extension(v)| v))?;
    match crate::automation_profiles::create(&state.es, &actor, body).await {
        Ok(profile) => Ok(Json(json!({"profile": profile}))),
        Err(message) => Err(error(StatusCode::BAD_REQUEST, message)),
    }
}

#[utoipa::path(
    put,
    path = "/api/v1/workbench/automation-profiles/{id}",
    summary = "Update an automation profile (#4338): its creator or an admin; built-ins never.",
    params(("id" = inline(String), Path, description = "Profile id.")),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the profile is not acceptable.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not the creator or an admin, a built-in, or a viewer.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such profile.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn update_automation_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<crate::trust::VerifiedActor>>,
    Path(id): Path<String>,
    Json(body): Json<crate::automation_profiles::ProfileInput>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    profile_writer(verified)?;
    match crate::automation_profiles::update(&state.es, &actor, profile_admin(verified), &id, body).await {
        Ok(profile) => Ok(Json(json!({"profile": profile}))),
        Err((code, message)) => Err(error(status_of(code), message)),
    }
}

#[utoipa::path(
    delete,
    path = "/api/v1/workbench/automation-profiles/{id}",
    summary = "Delete an automation profile (#4338): its creator or an admin; built-ins never.",
    params(("id" = inline(String), Path, description = "Profile id.")),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not the creator or an admin, a built-in, or a viewer.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such profile.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn delete_automation_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<crate::trust::VerifiedActor>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    profile_writer(verified)?;
    crate::automation_profiles::delete(&state.es, &actor, profile_admin(verified), &id)
        .await
        .map_err(|(code, message)| error(status_of(code), message))?;
    Ok(Json(json!({"deleted": id})))
}

#[derive(Deserialize)]
pub struct PresetPrefsBody {
    #[serde(default)]
    autosave: bool,
    #[serde(default)]
    selected_preset: String,
}

#[utoipa::path(
    put,
    path = "/api/v1/workbench/preset-prefs",
    summary = "The caller's autosave flag and selected preset (#4102).",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the selected preset is not the caller's.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn set_preset_prefs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PresetPrefsBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    match run_presets::set_prefs(&state.es, &actor, body.autosave, &body.selected_preset).await {
        Ok(prefs) => Ok(Json(json!({"prefs": prefs}))),
        Err(message) => Err(error(StatusCode::BAD_REQUEST, message)),
    }
}

/// Body for a new share link: how many days until it expires, and an optional
/// label for whom it is (#4102).
#[derive(Deserialize)]
pub struct CreateShareBody {
    expires_in_days: u32,
    #[serde(default)]
    label: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/runs/{id}/shares",
    summary = "Create a read-only share link on one of the caller's runs, or on any account's run for a verified administrator (#4102, dash#557). The link records its creator; the answer carries the link's access code once and only its hash is kept.",
    params(("id" = inline(String), Path, description = "Run id.")),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the expiry is out of bounds, or the run already has the maximum of live links.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope: another account's run reads as absent unless the caller is a verified administrator.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create_run_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
    Json(body): Json<CreateShareBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    // dash#557: a verified administrator may share any account's run. The
    // admin is the signed assertion's role, never a header or body field.
    let scope = share_write_scope(verified.as_ref().map(|Extension(v)| v), &actor);
    issue_share(&state, &id, &actor, scope, body.expires_in_days, &body.label).await.map(Json)
}

/// One new share link on a run in `scope`, with its access record; the answer
/// carries the code once (#4102, #4228). `actor` is recorded as the link's
/// creator, which for an administrator may differ from the run's owner
/// (dash#557).
async fn issue_share(
    state: &AppState,
    id: &str,
    actor: &str,
    scope: RunScope<'_>,
    expires_in_days: u32,
    label: &str,
) -> Result<Value, (StatusCode, Json<Value>)> {
    // apiary-dashboard#578: the link's token is signed here, so a link is
    // only made where it can be signed.
    let secret = crate::run_share_token::secret()
        .ok_or_else(|| error(StatusCode::SERVICE_UNAVAILABLE, "share links are not configured on this backend"))?;
    let now = chrono::Utc::now();
    let share = crate::run_shares::new_share(actor, expires_in_days, label, now)
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    // The token expires with the record, never later.
    let exp = chrono::DateTime::parse_from_rfc3339(&share.expires_at)
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, format!("share expiry: {err}")))?
        .timestamp();
    let token = crate::run_share_token::sign(id, &share.id, exp, &secret);
    let stored = share.clone();
    match workbench_es::update_run_in_scope(&state.es, id, scope, |run| {
        // The cap is per run, whoever made the links (the owner or an
        // administrator), so the message says so.
        let live = run.shares.iter().filter(|s| crate::run_shares::share_is_live(s, now)).count();
        if live >= crate::run_shares::MAX_LIVE_SHARES {
            return Err(format!("this run already has {live} live share links (by its owner and administrators together); revoke one first"));
        }
        run.shares.push(stored.clone());
        Ok(true)
    })
    .await
    {
        Ok(run) if run.owner != actor => {
            tracing::info!(run = %id, share = %share.id, creator = %actor, "share link created on another account's run by an administrator");
        }
        Ok(_) => {}
        Err(UpdateRunError::NotFound) => return Err(error(StatusCode::NOT_FOUND, "run not found, or not yours to share")),
        Err(UpdateRunError::Mutate(message)) => return Err(error(StatusCode::BAD_REQUEST, message)),
        Err(UpdateRunError::Storage(err)) => return Err(error(StatusCode::BAD_GATEWAY, err.to_string())),
    }
    // The access record holds the code's hash, the lockout and the log. If it
    // cannot be written the link still opens for signed-in users, and the
    // creator is told no code was issued.
    let code = crate::run_share_access::new_code();
    let access = crate::run_share_access::new_access(id, &share.id, &code);
    let doc = serde_json::to_value(&access).map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    match state.es.index_doc_create(crate::run_share_access::ACCESS_INDEX, &share.id, doc).await {
        Ok(()) => Ok(json!({"share": share, "code": code, "token": token})),
        Err(err) => {
            tracing::warn!(share = %share.id, "share access record not written: {err:?}");
            Ok(json!({"share": share, "code": Value::Null, "token": token}))
        }
    }
}

#[utoipa::path(
    delete,
    path = "/api/v1/workbench/runs/{id}/shares/{share_id}",
    summary = "Revoke one share link on the caller's run, or on any account's run for a verified administrator (#4102, dash#557). The next view refuses it.",
    params(
        ("id" = inline(String), Path, description = "Run id."),
        ("share_id" = inline(String), Path, description = "Share id."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: no such share on this run.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn revoke_run_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, share_id)): Path<(String, String)>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    // dash#557: whoever may create a link on a run may also revoke links on it.
    let scope = share_write_scope(verified.as_ref().map(|Extension(v)| v), &actor);
    let now = chrono::Utc::now().to_rfc3339();
    match workbench_es::update_run_in_scope(&state.es, &id, scope, |run| {
        let owner = run.owner.clone();
        let share = run
            .shares
            .iter_mut()
            .find(|share| share.id == share_id)
            .ok_or_else(|| "share not found on this run".to_string())?;
        if !share.revoked_at.is_empty() {
            return Ok(false);
        }
        share.revoked_at = now.clone();
        if owner != actor {
            share.revoked_by = actor.clone();
        }
        Ok(true)
    })
    .await
    {
        Ok(run) => {
            if run.owner != actor {
                tracing::info!(run = %id, share = %share_id, revoker = %actor, "share link revoked on another account's run by an administrator");
            }
            Ok(Json(json!({"revoked": share_id})))
        }
        Err(UpdateRunError::NotFound) => Err(error(StatusCode::NOT_FOUND, "run not found, or not yours to change")),
        Err(UpdateRunError::Mutate(message)) => Err(error(StatusCode::BAD_REQUEST, message)),
        Err(UpdateRunError::Storage(err)) => Err(error(StatusCode::BAD_GATEWAY, err.to_string())),
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/shares/{share_id}",
    summary = "The redacted report behind a live share link (#4102). The BFF calls it; it answers 404 for a revoked, expired or unknown share.",
    params(
        ("id" = inline(String), Path, description = "Run id."),
        ("share_id" = inline(String), Path, description = "Share id."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No live share with that id on that run.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn view_run_share(
    State(state): State<AppState>,
    Path((id, share_id)): Path<(String, String)>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let not_found = || error(StatusCode::NOT_FOUND, "shared report not found");
    if !workbench_domain::valid_run_id(&id) {
        return Err(not_found());
    }
    let doc = state
        .es
        .get_doc(workbench_es::RUNS_INDEX, &id)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .ok_or_else(not_found)?;
    let run: WorkbenchRun = serde_json::from_value(doc).map_err(|_| not_found())?;
    let share = crate::run_shares::find_share(&run, &share_id).ok_or_else(not_found)?;
    if !crate::run_shares::share_is_live(share, chrono::Utc::now()) {
        return Err(not_found());
    }
    Ok(Json(crate::run_shares::redacted_view(&run, share)))
}

/// Body of an attempt to open a share link: the signed-in user, or the access
/// code a code holder typed, and the client the BFF saw (its network, never the
/// full address) for the link's log.
#[derive(Deserialize)]
pub struct OpenShareBody {
    #[serde(default)]
    viewer: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    client: String,
    #[serde(default)]
    user_agent: String,
}

const OPEN_RETRIES: usize = 5;

#[utoipa::path(
    post,
    path = "/api/v1/workbench/runs/{id}/shares/{share_id}/open",
    summary = "Open a share link (#4102): a signed-in viewer, or a code holder with the link's access code. Logs the attempt; wrong codes lock the link for code holders after five tries. Answers the redacted report.",
    params(
        ("id" = inline(String), Path, description = "Run id."),
        ("share_id" = inline(String), Path, description = "Share id."),
    ),
    responses(
        (status = 200, description = "Success: the redacted report.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "A wrong or missing access code; `attempts_left` says how many remain.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No live share with that id on that run.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 423, description = "The link is locked for code holders after repeated wrong codes.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn open_run_share(
    State(state): State<AppState>,
    verified: Option<Extension<VerifiedActor>>,
    service: Option<Extension<crate::service_identity::ServiceIdentity>>,
    Path((id, share_id)): Path<(String, String)>,
    Json(body): Json<OpenShareBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let viewer_name = share_viewer(verified.as_ref(), service.as_ref(), &body.viewer)?;
    open_share(&state, &viewer_name, &id, &share_id, &body).await
}

/// #4424: who is opening. A verified operator is the viewer, whatever the
/// body says. A service identity (the BFF for a code holder) never names
/// one: that would be the service acting as a user, so it is a 403. A
/// request on the bearer alone keeps the body's viewer, as before; under
/// IDENTITY_MODE=strict it never gets here.
fn share_viewer(
    verified: Option<&Extension<VerifiedActor>>,
    service: Option<&Extension<crate::service_identity::ServiceIdentity>>,
    viewer: &str,
) -> Result<String, (StatusCode, Json<Value>)> {
    let body_viewer = viewer.trim();
    match (verified, service) {
        (Some(Extension(actor)), _) => Ok(actor.username.clone()),
        (None, Some(Extension(identity))) if !body_viewer.is_empty() => {
            tracing::warn!(kid = %identity.kid, "[E-IDENTITY] refused: a service identity named a share-link viewer");
            Err(error(StatusCode::FORBIDDEN, "a service identity carries no viewer"))
        }
        _ => Ok(body_viewer.to_string()),
    }
}

/// Body of an attempt to open a share link by its token (apiary-dashboard#578):
/// the token as the link carries it, and the rest as [`OpenShareBody`].
#[derive(Deserialize, utoipa::ToSchema)]
pub struct OpenShareLinkBody {
    token: String,
    #[serde(default)]
    viewer: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    client: String,
    #[serde(default)]
    user_agent: String,
}

/// A refusal as the shared page shows it: the reason and its words.
fn refused(reason: &str, extra: Value) -> Json<Value> {
    let message = match reason {
        "expired" => "This link has expired.",
        "malformed" | "signature" => "This link is not valid.",
        "unavailable" => "This link has been revoked or is no longer available.",
        "locked" => "This link is locked after repeated wrong access codes. Ask the person who shared it for a new link.",
        "code" => "The code does not match this link. After five wrong codes the link is locked.",
        _ => "This link is not available.",
    };
    let mut answer = json!({"opened": false, "refused": reason, "message": message});
    if let (Some(answer), Some(extra)) = (answer.as_object_mut(), extra.as_object()) {
        answer.extend(extra.clone());
    }
    Json(answer)
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/shares/open",
    summary = "Open a share link by its token (#4102, apiary-dashboard#578): the token is checked here (signature, then expiry), then the link as the run-scoped open does. A signed-in viewer opens without a code; anyone else needs the link's access code, and a code-less attempt is refused without being counted. Refusals answer 200 with `opened: false`, the reason and its words.",
    request_body = OpenShareLinkBody,
    responses(
        (status = 200, description = "`{opened: true, view}` with the redacted report, or `{opened: false, refused, message}` where `refused` is malformed, signature, expired, unavailable, code (with `attempts_left` after a wrong code) or locked.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the JSON body is not well-formed.", body = String, content_type = "text/plain"),
        (status = 403, description = "A service identity named a viewer.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "The Json<T> extractor refused the body (no `token`) before the handler ran.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 503, description = "Share links are not configured on this backend.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn open_share_link(
    State(state): State<AppState>,
    verified: Option<Extension<VerifiedActor>>,
    service: Option<Extension<crate::service_identity::ServiceIdentity>>,
    Json(body): Json<OpenShareLinkBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let secret = crate::run_share_token::secret()
        .ok_or_else(|| error(StatusCode::SERVICE_UNAVAILABLE, "share links are not configured on this backend"))?;
    let claims = match crate::run_share_token::verify(body.token.trim(), &secret, chrono::Utc::now().timestamp()) {
        Ok(claims) => claims,
        Err(refusal) => {
            // The token itself is never logged.
            tracing::info!(event = "run-share.access", outcome = refusal.reason(), "share link refused");
            return Ok(refused(refusal.reason(), json!({})));
        }
    };
    let viewer_name = share_viewer(verified.as_ref(), service.as_ref(), &body.viewer)?;
    // No viewer: nothing without a code, and a code-less first look is
    // neither counted against the link nor logged on it.
    if viewer_name.trim().is_empty() && body.code.trim().is_empty() {
        return Ok(Json(json!({"opened": false, "refused": "code", "message": "Enter the access code that came with this link."})));
    }
    let open = OpenShareBody { viewer: String::new(), code: body.code, client: body.client, user_agent: body.user_agent };
    let outcome = open_share(&state, &viewer_name, &claims.run, &claims.share, &open).await;
    let via = if viewer_name.trim().is_empty() { "code" } else { "user" };
    let (outcome_name, answer) = match outcome {
        Ok(Json(view)) => ("ok", Json(json!({"opened": true, "view": view}))),
        Err((StatusCode::NOT_FOUND, _)) => ("unavailable", refused("unavailable", json!({}))),
        Err((StatusCode::LOCKED, _)) => ("locked", refused("locked", json!({}))),
        Err((StatusCode::FORBIDDEN, Json(err))) => ("code", refused("code", json!({"attempts_left": err["attempts_left"]}))),
        Err(other) => return Err(other),
    };
    tracing::info!(event = "run-share.access", via, outcome = outcome_name, run = %claims.run, share = %claims.share, "share link opened");
    Ok(answer)
}

/// One attempt to open a share link on a run: checks the record, the viewer
/// or the access code, and logs the attempt on the link.
async fn open_share(
    state: &AppState,
    viewer_name: &str,
    id: &str,
    share_id: &str,
    body: &OpenShareBody,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (id, share_id) = (id.to_string(), share_id.to_string());
    use crate::run_share_access::{self as access_mod, Opened, ShareAccess};
    use crate::es::WriteError;
    let not_found = || error(StatusCode::NOT_FOUND, "shared report not found");
    if !workbench_domain::valid_run_id(&id) {
        return Err(not_found());
    }
    let doc = state
        .es
        .get_doc(workbench_es::RUNS_INDEX, &id)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .ok_or_else(not_found)?;
    let run: WorkbenchRun = serde_json::from_value(doc).map_err(|_| not_found())?;
    let share = crate::run_shares::find_share(&run, &share_id).ok_or_else(not_found)?;
    let now = chrono::Utc::now();
    if !crate::run_shares::share_is_live(share, now) {
        return Err(not_found());
    }
    let viewer = Some(viewer_name).filter(|v| !v.trim().is_empty());
    let code = Some(body.code.as_str()).filter(|c| !c.trim().is_empty());
    let stamp = now.to_rfc3339();
    for _ in 0..OPEN_RETRIES {
        let meta = state
            .es
            .get_doc_meta(access_mod::ACCESS_INDEX, &share_id)
            .await
            .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
        let (mut access, cas) = match meta {
            Some((doc, seq, term)) => (serde_json::from_value::<ShareAccess>(doc).unwrap_or_default(), Some((seq, term))),
            None => (ShareAccess { run_id: id.clone(), share_id: share_id.clone(), ..ShareAccess::default() }, None),
        };
        let outcome = access_mod::open(&mut access, viewer, code, &body.client, &body.user_agent, &stamp);
        let doc = serde_json::to_value(&access).map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
        let written = match cas {
            Some((seq, term)) => state.es.index_doc_cas(access_mod::ACCESS_INDEX, &share_id, doc, seq, term).await,
            None => state.es.index_doc_create(access_mod::ACCESS_INDEX, &share_id, doc).await,
        };
        match written {
            Ok(()) => {}
            Err(WriteError::Conflict) => continue,
            Err(WriteError::Other(err)) => return Err(error(StatusCode::BAD_GATEWAY, err.to_string())),
        }
        return match outcome {
            Opened::Granted => Ok(Json(crate::run_shares::redacted_view(&run, share))),
            Opened::BadCode { locked: true, .. } | Opened::Locked => Err((
                StatusCode::LOCKED,
                Json(json!({"error": "this link is locked after repeated wrong access codes", "locked": true, "attempts_left": 0})),
            )),
            Opened::BadCode { attempts_left, .. } => Err((
                StatusCode::FORBIDDEN,
                Json(json!({"error": "wrong access code", "locked": false, "attempts_left": attempts_left})),
            )),
        };
    }
    Err(error(StatusCode::BAD_GATEWAY, "share access record kept changing; try again"))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/shares/{share_id}/access",
    summary = "A share link's access log and counts (#4102), for the run's owner or a verified administrator. Never the code or its hash.",
    params(
        ("id" = inline(String), Path, description = "Run id."),
        ("share_id" = inline(String), Path, description = "Share id."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, or no such share on it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn run_share_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, share_id)): Path<(String, String)>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let scope = run_list_scope(verified.as_ref().map(|Extension(v)| v), &actor);
    let not_found = || error(StatusCode::NOT_FOUND, "share not found");
    let run = workbench_es::view_run_in_scope(&state.es, &id, scope)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .ok_or_else(not_found)?;
    crate::run_shares::find_share(&run, &share_id).ok_or_else(not_found)?;
    let access = state
        .es
        .get_doc(crate::run_share_access::ACCESS_INDEX, &share_id)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .and_then(|doc| serde_json::from_value::<crate::run_share_access::ShareAccess>(doc).ok())
        .unwrap_or_default();
    let mut summary = crate::run_share_access::summary(&access);
    summary["share_id"] = json!(share_id);
    Ok(Json(summary))
}
