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

use crate::contract;
use std::collections::BTreeMap;
use crate::run_options::{RunOptions, RunPrivacy};
use crate::run_presets;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::workbench_domain::{self, WorkbenchRecipe, WorkbenchRun, WorkbenchSelection};
use crate::workbench_es::{self, SaveRecipeError, UpdateRunError};
use crate::workbench_orchestrator::{self, CreateRunError, CreateRunRequest};
use crate::AppState;

fn error(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error": message.into()})))
}

/// Admin role from the verified actor assertion (trust.rs rewrites the header
/// under `enforce`). Used only to widen what a read may show, never a write.
fn is_admin(headers: &HeaderMap) -> bool {
    headers
        .get("x-actor-role")
        .and_then(|value| value.to_str().ok())
        .map(|role| role.trim().eq_ignore_ascii_case("admin"))
        .unwrap_or(false)
}

/// The caller identity the BFF verified and forwarded — see the module doc
/// comment. This username is the only owner any handler below acts on; the
/// forwarded role claim is not read here, so no request can widen its own
/// reach past the operator it authenticated as.
fn require_actor(headers: &HeaderMap) -> Result<String, (StatusCode, Json<Value>)> {
    headers
        .get("x-actor-username")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "actor identity required"))
}

#[derive(Deserialize)]
pub struct AnalyzersQuery {
    hash: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/analyzers",
    summary = "Analyzers available for one payload.",
    params(
        ("hash" = inline(Option<String>), Query, description = "Payload id."),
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
    let hash = query.hash.trim().to_lowercase();
    if !crate::payload_paths::is_valid_hash(&hash) {
        return Err(error(StatusCode::BAD_REQUEST, "invalid payload hash"));
    }
    let payload = crate::payload_paths::resolve_payload(&hash)
        .map_err(|_| error(StatusCode::NOT_FOUND, "captured payload not found"))?;
    let head = crate::payload_paths::read_payload_head(&payload)
        .map_err(|_| error(StatusCode::NOT_FOUND, "captured payload is unreadable"))?;
    let classification = crate::payload_kind::classify_payload(&head);
    let registry = workbench_domain::registry(&classification);
    Ok(Json(
        json!({"classification": classification, "analyzers": registry}),
    ))
}

#[derive(Deserialize)]
pub struct CreateRunBody {
    payload_sha256: String,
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
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let request = CreateRunRequest {
        payload_sha256: body.payload_sha256,
        owner: actor,
        recipe_id: body.recipe_id,
        recipe_revision: body.recipe_revision,
        recipe_name: body.recipe_name,
        analyzers: body.analyzers,
        privacy: body.privacy,
    };
    match workbench_orchestrator::create_run(&state, request).await {
        Ok((run, reused)) => Ok(Json(json!({"run": run, "reused": reused}))),
        Err(CreateRunError::Validation(message)) => Err(error(StatusCode::BAD_REQUEST, message)),
        Err(CreateRunError::NotFound) => {
            Err(error(StatusCode::NOT_FOUND, "captured payload not found"))
        }
        Err(CreateRunError::Storage(err)) => Err(error(StatusCode::BAD_GATEWAY, err.to_string())),
    }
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
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let admin = is_admin(&headers);
    let Some(visible) = workbench_es::find_run_visible(&state.es, &id, &actor, admin).await else {
        return Err(error(StatusCode::NOT_FOUND, "workbench record not found"));
    };
    // Reading someone else's run (a team run, or any run as admin) returns the
    // stored record as-is: the reconcile below writes, and only the owner writes.
    if visible.owner != actor {
        return Ok(Json(json!({"run": visible})));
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
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs",
    summary = "Payload Workbench runs owned by the calling operator.",
    params(
        ("hash" = inline(Option<String>), Query, description = "Narrow to one payload id."),
        ("limit" = inline(Option<contract::PositiveCount>), Query, description = "How many runs to return, newest first."),
        ("since" = inline(Option<String>), Query, description = "Window of the runs' created_at: `all`, or a duration such as `24h` or `7d`. from/to replace it."),
        ("from" = inline(Option<String>), Query, description = "Window start, RFC 3339, inclusive. Replaces since."),
        ("to" = inline(Option<String>), Query, description = "Window end, RFC 3339, inclusive. Replaces since."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards; workbench_api.rs's require_actor rejects a missing or blank value with a JSON 401."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No valid service token (or, on the Workbench, no actor identity).", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list_runs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ListRunsQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let window = crate::store_window::window_clause("created_at", query.since.as_deref(), query.from.as_deref(), query.to.as_deref())
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    let admin = is_admin(&headers);
    let runs = workbench_es::list_runs_visible(&state.es, &actor, admin, &query.hash, query.limit, window)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
    Ok(Json(json!({"runs": runs})))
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
mod tests {
    use super::{require_actor, CreateRunBody, SaveRecipeBody};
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
    match run_presets::create(&state.es, &actor, &body.name, body.route_options, body.privacy).await {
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
    match run_presets::update(&state.es, &actor, &id, &body.name, body.route_options, body.privacy).await {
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

/// Body for a new share link: how many days until it expires (#4102).
#[derive(Deserialize)]
pub struct CreateShareBody {
    expires_in_days: u32,
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/runs/{id}/shares",
    summary = "Create a read-only share record for one of the caller's runs (#4102).",
    params(("id" = inline(String), Path, description = "Run id.")),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the expiry is out of bounds, or the run is not the caller's.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create_run_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<CreateShareBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let share = crate::run_shares::new_share(&actor, body.expires_in_days, chrono::Utc::now())
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    let stored = share.clone();
    match workbench_es::update_run(&state.es, &id, &actor, |run| {
        run.shares.push(stored.clone());
        Ok(true)
    })
    .await
    {
        Ok(_) => Ok(Json(json!({"share": share}))),
        Err(UpdateRunError::NotFound) => Err(error(StatusCode::NOT_FOUND, "workbench record not found")),
        Err(UpdateRunError::Mutate(message)) => Err(error(StatusCode::BAD_REQUEST, message)),
        Err(UpdateRunError::Storage(err)) => Err(error(StatusCode::BAD_GATEWAY, err.to_string())),
    }
}

#[utoipa::path(
    delete,
    path = "/api/v1/workbench/runs/{id}/shares/{share_id}",
    summary = "Revoke one share link on the caller's run (#4102). The next view refuses it.",
    params(
        ("id" = inline(String), Path, description = "Run id."),
        ("share_id" = inline(String), Path, description = "Share id."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: no such share on this run.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn revoke_run_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, share_id)): Path<(String, String)>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_actor(&headers)?;
    let now = chrono::Utc::now().to_rfc3339();
    match workbench_es::update_run(&state.es, &id, &actor, |run| {
        let share = run
            .shares
            .iter_mut()
            .find(|share| share.id == share_id)
            .ok_or_else(|| "share not found on this run".to_string())?;
        if !share.revoked_at.is_empty() {
            return Ok(false);
        }
        share.revoked_at = now.clone();
        Ok(true)
    })
    .await
    {
        Ok(_) => Ok(Json(json!({"revoked": share_id}))),
        Err(UpdateRunError::NotFound) => Err(error(StatusCode::NOT_FOUND, "workbench record not found")),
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
