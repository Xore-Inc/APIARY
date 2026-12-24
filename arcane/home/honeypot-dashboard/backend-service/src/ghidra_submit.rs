//! Ghidra submission, ported from ghidra_submit.go. Same shape as
//! sandbox_submit's submit handler and the same trust boundary — the
//! dashboard/BFF only ever confirms the capture exists and writes a marker
//! file; it never talks to the Ghidra REST service. Unlike sandbox
//! submission there is no dynamic/static classification: Ghidra
//! disassembles anything with code in it, including payloads the sandbox
//! refuses to detonate.

use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::caller_limits::{self, Kind, ShareError};
use crate::host_fs::{host, Root};
use crate::payload_paths::resolve_payload;
use crate::sandbox_submit::create_request_marker;

/// Pending Ghidra requests the queue accepts before it refuses more (#3977).
const GHIDRA_MAX_PENDING: usize = 50;

#[derive(Deserialize)]
pub struct SubmitBody {
    hash: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/ghidra/submit",
    summary = "Queue a Ghidra analysis.",
    request_body(content = inline(serde_json::Value), description = "Deserialized by the handler into `SubmitBody`. The shape is left open here on purpose -- see the module doc."),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 503, description = "A dependency this route needs is not configured or not reachable.", body = String, content_type = "text/plain"),
        (status = 429, description = "The account is at its submission limit or its share of the queue; `Retry-After` says when the window opens.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "Well-formed but unprocessable. Two causes, both text/plain: the Json<T> extractor refused the body before the handler ran, or the route's own domain check rejected the reference it was asked to resolve (the reports store answers this for an unresolvable scope or an unexpected storage failure).", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn submit(headers: HeaderMap, Json(body): Json<SubmitBody>) -> Response {
    let caller = caller_limits::caller(&headers);
    let slot = match caller_limits::take(Kind::GhidraSubmit, &caller) {
        Ok(slot) => slot,
        Err(limited) => return limited.into_response(),
    };
    let answer = queue(&caller, body);
    if answer.0 != StatusCode::OK {
        caller_limits::give_back(slot);
    }
    answer.into_response()
}

fn queue(caller: &str, body: SubmitBody) -> (StatusCode, Json<Value>) {
    let hash = body.hash.to_lowercase();
    if !crate::payload_paths::is_valid_hash(&hash) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid payload hash"})));
    }
    if resolve_payload(&hash).is_err() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "captured payload not found"})),
        );
    }
    if !host().configured(Root::GhidraRequests) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "Ghidra analysis is not configured on this host"})),
        );
    }
    // #3977: one authenticated caller must not fill the serial analysis queue.
    let pending = host()
        .list(Root::GhidraRequests, &crate::host_fs::ListFilter::files_with_suffix(".request"))
        .map(|entries| entries.len())
        .unwrap_or(0);
    if pending >= GHIDRA_MAX_PENDING {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "Ghidra analysis queue is full; retry later"})),
        );
    }
    match caller_limits::queue_ghidra(caller, &hash, || create_request_marker(Root::GhidraRequests, &hash)) {
        Ok(()) => (StatusCode::OK, Json(json!({"queued": true}))),
        Err(refused @ ShareError::Full) => (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": refused.to_string()}))),
        Err(reason) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": reason.to_string()}))),
    }
}
