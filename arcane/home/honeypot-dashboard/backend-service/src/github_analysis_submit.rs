//! GitHub-analysis submission, ported from github_analysis_submit.go. The
//! one place this diverges from sandbox/Ghidra submission: the consequence
//! is external and irreversible (publication to a public repository and its
//! third-party scanner pipeline), so an explicit confirm field is required
//! and every outcome — accepted or refused — is audited, mirroring
//! auditGitHubAnalysisSubmit exactly (identity is best-effort, supplied by
//! the BFF as plain body fields like every other actor-attributed write in
//! this crate — see preferences.rs/services_control.rs).

use axum::{extract::State, http::StatusCode, response::{IntoResponse, Response}, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit::AuditEvent;
use crate::caller_limits::{self, Kind};
use crate::host_fs::{host, Root};
use crate::payload_paths::resolve_payload;
use crate::sandbox_submit::create_request_marker;
use crate::AppState;

#[derive(Deserialize)]
pub struct SubmitBody {
    hash: String,
    #[serde(default)]
    confirm: String,
    #[serde(default)]
    actor_subject: String,
    #[serde(default)]
    actor_username: String,
}

fn audit(state: &AppState, body: &SubmitBody, hash: &str, result: &str) {
    state.audit.log(AuditEvent {
        actor_subject: body.actor_subject.clone(),
        actor_username: body.actor_username.clone(),
        action: "github_analysis.submit".into(),
        fields: vec![hash.to_string()],
        result: result.into(),
        ..Default::default()
    });
}

/// Whether the payload store has a record of `hash` although no sensor
/// directory holds the file (#4141). The publisher reads the sample from the
/// encrypted per-sample store first and only falls back to the sensor
/// directories, so a sample that left them is still publishable; the host
/// refuses the request itself when neither copy resolves. A record is an
/// inventory row or a mirrored-bytes document under that id. A lookup that
/// fails counts as no record, so the answer stays the 404 it was.
async fn on_record(state: &AppState, hash: &str) -> bool {
    let (inventory, bytes) = tokio::join!(
        state.es.get_doc(INVENTORY_INDEX, hash),
        state.es.get_doc(BYTES_INDEX, hash),
    );
    known_to_store(inventory.ok().flatten().is_some(), bytes.ok().flatten().is_some())
}

/// The decision `on_record` makes from its two lookups.
fn known_to_store(inventory_row: bool, bytes_doc: bool) -> bool {
    inventory_row || bytes_doc
}

const INVENTORY_INDEX: &str = "dashboard-payload-inventory-v1";
const BYTES_INDEX: &str = "dashboard-payload-bytes-v1";

#[utoipa::path(
    post,
    path = "/api/v1/github-analysis/submit",
    summary = "Queue a GitHub analysis.",
    request_body(content = inline(serde_json::Value), description = "Deserialized by the handler into `SubmitBody`. The shape is left open here on purpose -- see the module doc."),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 503, description = "A dependency this route needs is not configured or not reachable.", body = String, content_type = "text/plain"),
        (status = 429, description = "The account is at its submission limit; `Retry-After` says when the window opens.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "Well-formed but unprocessable. Two causes, both text/plain: the Json<T> extractor refused the body before the handler ran, or the route's own domain check rejected the reference it was asked to resolve (the reports store answers this for an unresolvable scope or an unexpected storage failure).", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn submit(
    State(state): State<AppState>,
    binding: crate::trust::ActorBinding,
    Json(mut body): Json<SubmitBody>,
) -> Response {
    match binding.bind_pair(&body.actor_subject, &body.actor_username) {
        Ok(pair) => (body.actor_subject, body.actor_username) = pair,
        // Unreachable behind the trust middleware, which refuses a mutation
        // without an assertion before this runs; kept so the field can
        // never be believed without one.
        Err(refusal) => return (StatusCode::UNAUTHORIZED, Json(json!({"error": refusal.0}))).into_response(),
    }
    let slot = match caller_limits::take(Kind::GithubSubmit, &body.actor_username) {
        Ok(slot) => slot,
        Err(limited) => return limited.into_response(),
    };
    let answer = queue(&state, body).await;
    if answer.0 != StatusCode::OK {
        caller_limits::give_back(slot);
    }
    answer.into_response()
}

async fn queue(state: &AppState, body: SubmitBody) -> (StatusCode, Json<Value>) {
    let hash = body.hash.to_lowercase();
    if !crate::payload_paths::is_valid_hash(&hash) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid payload hash"})));
    }
    if body.confirm != "publish" {
        audit(state, &body, &hash, "missing_consent");
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "confirmation required: this publishes the sample externally"})),
        );
    }
    if resolve_payload(&hash).is_err() && !on_record(state, &hash).await {
        audit(state, &body, &hash, "not_found");
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "captured payload not found"})),
        );
    }
    if !host().configured(Root::GithubAnalysisRequests) {
        audit(state, &body, &hash, "not_configured");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "GitHub analysis publishing is not configured on this host"})),
        );
    }
    match create_request_marker(Root::GithubAnalysisRequests, &hash) {
        Ok(()) => {
            audit(state, &body, &hash, "queued");
            (StatusCode::OK, Json(json!({"queued": true})))
        }
        Err(reason) => {
            audit(state, &body, &hash, "spool_unavailable");
            (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": reason})))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #4141: a sample that left the sensor directories but is still known to
    /// the payload store is accepted; one known nowhere is not.
    #[test]
    fn a_sample_known_to_the_store_is_publishable_without_a_sensor_file() {
        assert!(known_to_store(true, false), "inventory row");
        assert!(known_to_store(false, true), "mirrored bytes");
        assert!(!known_to_store(false, false), "no record at all");
    }
}
