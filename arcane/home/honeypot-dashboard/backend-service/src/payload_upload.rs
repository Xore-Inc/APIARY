//! Operator uploads (APIARY #4222, #4223): a new sample or email as an
//! analysis target, and the files of a run's tools collection.
//!
//! Security model:
//! * Only a verified administrator (trust.rs `VerifiedActor`, role admin)
//!   may upload; a viewer, an unverified caller and a missing actor are
//!   refused before the body is read. Each account has an upload rate limit.
//! * The body is streamed to disk (upload_store.rs) with a size limit, hashed
//!   on the way, and stored under its SHA-256. The client's file name is only
//!   ever shown (sanitized), never used as a path; its content type is
//!   ignored and the file is classified by content (payload_kind.rs).
//! * The stored sample sits in the upload directory, one of the payload
//!   source directories, labelled "uploaded": the inventory lists it with
//!   that origin, the encrypted sample store picks it up like a capture, and
//!   capture statistics leave it out. Nothing here executes, opens or
//!   renders it; it runs only in a sandbox guest when a run asks for that.
//! * An email (.eml/.msg) is parsed from the stored copy (mail_upload.rs):
//!   each attachment is stored as its own payload, links become URL targets.
//! * Every upload is recorded (who, when, name, size, hash, detected kind) in
//!   `dashboard-payload-uploads-v1`.

use axum::body::Body;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::trust::{Role, VerifiedActor};
use crate::upload_store::{self, UploadError};
use crate::AppState;

pub const UPLOADS_INDEX: &str = "dashboard-payload-uploads-v1";
pub const TOOLS_INDEX: &str = "dashboard-run-tools-v1";
/// Default and hard ceiling of one uploaded sample.
const SAMPLE_DEFAULT_MAX: u64 = 64 << 20;
const SAMPLE_HARD_MAX: u64 = 256 << 20;
/// One tools-collection file.
pub const TOOL_MAX_BYTES: u64 = 32 << 20;
/// Uploads one account may make in `RATE_WINDOW`.
const RATE_LIMIT: usize = 30;
const RATE_WINDOW: Duration = Duration::from_secs(600);

/// The sample size limit: `UPLOAD_MAX_BYTES`, at most the hard ceiling.
pub fn sample_max_bytes() -> u64 {
    std::env::var("UPLOAD_MAX_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(SAMPLE_DEFAULT_MAX)
        .clamp(1024, SAMPLE_HARD_MAX)
}

fn error(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error": message.into()})))
}

/// What a just-stored file is.
fn stored_classification(head: &[u8], size: u64, path: &std::path::Path) -> Result<crate::payload_kind::PayloadClassification, (StatusCode, Json<Value>)> {
    crate::payload_kind::classify_file(head, size, path).map_err(|reason| {
        tracing::error!(error = %reason, "stored upload not classified");
        error(StatusCode::INTERNAL_SERVER_ERROR, "the stored file could not be read")
    })
}

/// The verified administrator making the upload, or the refusal.
fn require_admin(headers: &HeaderMap, verified: Option<&VerifiedActor>) -> Result<String, (StatusCode, Json<Value>)> {
    let actor = crate::workbench_api::require_actor(headers)?;
    match verified {
        Some(v) if v.role == Role::Admin && v.username == actor => Ok(actor),
        Some(_) => Err(error(StatusCode::FORBIDDEN, "uploads are for administrators only")),
        None => Err(error(StatusCode::FORBIDDEN, "uploads need a verified administrator (actor assertion)")),
    }
}

fn rate_book() -> &'static Mutex<HashMap<String, VecDeque<Instant>>> {
    static BOOK: std::sync::OnceLock<Mutex<HashMap<String, VecDeque<Instant>>>> = std::sync::OnceLock::new();
    BOOK.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Counts one upload against the account; false when it is over the limit.
fn take_rate(actor: &str, now: Instant) -> bool {
    let mut book = rate_book().lock().unwrap_or_else(|p| p.into_inner());
    let entries = book.entry(actor.to_string()).or_default();
    while entries.front().is_some_and(|t| now.duration_since(*t) > RATE_WINDOW) {
        entries.pop_front();
    }
    if entries.len() >= RATE_LIMIT {
        return false;
    }
    entries.push_back(now);
    true
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers.get(axum::http::header::CONTENT_LENGTH)?.to_str().ok()?.trim().parse().ok()
}

fn upload_status(err: &UploadError) -> StatusCode {
    match err {
        UploadError::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
        UploadError::Empty | UploadError::Interrupted(_) => StatusCode::BAD_REQUEST,
        UploadError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        UploadError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

#[derive(Deserialize, Default)]
pub struct UploadQuery {
    #[serde(default)]
    filename: String,
}

async fn record(state: &AppState, index: &str, doc: Value) {
    let id = crate::workbench_domain::random_id("upload");
    if let Err(err) = state.es.index_doc_create(index, &id, doc).await {
        tracing::warn!(index, "upload audit record not written: {err:?}");
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/payloads/upload",
    summary = "Upload a new sample or email (.eml/.msg) as an analysis target (#4222). Administrators only; the body is the file, streamed to disk under its SHA-256. An email's attachments become their own payloads and its links URL targets.",
    params(
        ("filename" = inline(Option<String>), Query, description = "The client's file name, shown only (sanitized)."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Stored.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Empty or interrupted upload.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not a verified administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 413, description = "Larger than the upload limit.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 429, description = "Upload rate limit reached.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 503, description = "The upload directory is not configured.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn upload_sample(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Query(query): Query<UploadQuery>,
    body: Body,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_admin(&headers, verified.as_ref().map(|Extension(v)| v))?;
    let max = sample_max_bytes();
    if content_length(&headers).is_some_and(|n| n > max) {
        return Err(error(StatusCode::PAYLOAD_TOO_LARGE, format!("the upload is larger than {max} bytes")));
    }
    if !take_rate(&actor, Instant::now()) {
        return Err(error(StatusCode::TOO_MANY_REQUESTS, format!("at most {RATE_LIMIT} uploads per {} minutes", RATE_WINDOW.as_secs() / 60)));
    }
    let dir = upload_store::dir_from_env(upload_store::UPLOAD_DIR_ENV, upload_store::DEFAULT_UPLOAD_DIR);
    let name = upload_store::safe_name(&query.filename);
    let stored = upload_store::store_stream(body.into_data_stream(), &dir, max)
        .await
        .map_err(|e| error(upload_status(&e), e.to_string()))?;
    let now = chrono::Utc::now().to_rfc3339();
    let head = stored.head.clone();
    let classification = stored_classification(&head, stored.size, &stored.path)?;

    // An email is parsed from the stored copy, off the async runtime.
    let mail = if stored.size <= crate::mail_upload::MAX_EMAIL_BYTES && crate::mail_upload::detect(&head).is_some() {
        let path = stored.path.clone();
        let head = head.clone();
        tokio::task::spawn_blocking(move || crate::mail_upload::parse(&path, &head))
            .await
            .map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .unwrap_or_else(|reason| {
                tracing::warn!(sha256 = %stored.sha256, "uploaded email not parsed: {reason}");
                None
            })
    } else {
        None
    };

    let mut attachments = Vec::new();
    let mut email = Value::Null;
    if let Some(mail) = &mail {
        for attachment in &mail.attachments {
            match upload_store::store_bytes(&attachment.data, &dir, max).await {
                Ok(part) => {
                    let part_head = &attachment.data[..attachment.data.len().min(crate::payload_kind::HEAD_BYTES)];
                    let kind = crate::payload_kind::classify_capture(part_head, part.size, || Ok(&attachment.data))
                        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "the attachment could not be classified"))?;
                    record(&state, UPLOADS_INDEX, json!({
                        "sha256": part.sha256, "size": part.size, "name": attachment.name, "origin": "uploaded",
                        "parent_sha256": stored.sha256, "kind": kind.code, "uploaded_by": actor, "uploaded_at": now,
                    }))
                    .await;
                    attachments.push(json!({"sha256": part.sha256, "name": attachment.name, "size": part.size, "classification": kind}));
                }
                Err(err) => {
                    // A file system error's own words stay in the log.
                    let reason = match err {
                        UploadError::Io(error) => {
                            tracing::error!(%error, "email attachment not stored");
                            "storing the attachment failed".to_string()
                        }
                        other => other.to_string(),
                    };
                    attachments.push(json!({"name": attachment.name, "error": reason}));
                }
            }
        }
        let subject: String = mail.subject.chars().take(300).collect();
        email = json!({
            "format": mail.format, "subject": subject, "from": mail.from.chars().take(200).collect::<String>(),
            "attachments": attachments, "urls": mail.urls, "skipped": mail.skipped,
        });
    }
    record(&state, UPLOADS_INDEX, json!({
        "sha256": stored.sha256, "size": stored.size, "name": name, "origin": "uploaded", "kind": classification.code,
        "uploaded_by": actor, "uploaded_at": now, "new": stored.created,
        "email": mail.as_ref().map(|m| json!({"format": m.format, "attachments": m.attachments.len(), "urls": m.urls.len()})),
    }))
    .await;
    tracing::info!(actor = %actor, sha256 = %stored.sha256, size = stored.size, kind = %classification.code, new = stored.created, "payload uploaded");
    Ok(Json(json!({
        "payload": {"sha256": stored.sha256, "size": stored.size, "name": name, "classification": classification, "origin": "uploaded", "new": stored.created},
        "email": email,
    })))
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/tools",
    summary = "Upload one file for a run's tools collection (#4223): placed into the guest before the sample starts, kept apart from samples. Administrators only; streamed to disk under its SHA-256.",
    params(
        ("filename" = inline(Option<String>), Query, description = "The name the file gets in the guest (sanitized)."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Stored.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Empty upload or unusable name.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not a verified administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 413, description = "Larger than the tool limit.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 429, description = "Upload rate limit reached.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 503, description = "The tools directory is not configured.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn upload_tool(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Query(query): Query<UploadQuery>,
    body: Body,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_admin(&headers, verified.as_ref().map(|Extension(v)| v))?;
    let name = upload_store::safe_name(&query.filename);
    if name.is_empty() {
        return Err(error(StatusCode::BAD_REQUEST, "the tool needs a file name"));
    }
    if content_length(&headers).is_some_and(|n| n > TOOL_MAX_BYTES) {
        return Err(error(StatusCode::PAYLOAD_TOO_LARGE, format!("a tool is at most {TOOL_MAX_BYTES} bytes")));
    }
    if !take_rate(&actor, Instant::now()) {
        return Err(error(StatusCode::TOO_MANY_REQUESTS, format!("at most {RATE_LIMIT} uploads per {} minutes", RATE_WINDOW.as_secs() / 60)));
    }
    let dir = upload_store::dir_from_env(upload_store::TOOLS_DIR_ENV, upload_store::DEFAULT_TOOLS_DIR);
    let stored = upload_store::store_stream(body.into_data_stream(), &dir, TOOL_MAX_BYTES)
        .await
        .map_err(|e| error(upload_status(&e), e.to_string()))?;
    let kind = stored_classification(&stored.head, stored.size, &stored.path)?;
    let tool = crate::run_tools::ToolRef { sha256: stored.sha256.clone(), name: name.clone(), size: stored.size, kind: kind.code.clone() };
    record(&state, TOOLS_INDEX, json!({
        "sha256": stored.sha256, "size": stored.size, "name": name, "kind": kind.code, "label": kind.label,
        "uploaded_by": actor, "uploaded_at": chrono::Utc::now().to_rfc3339(),
    }))
    .await;
    tracing::info!(actor = %actor, sha256 = %stored.sha256, size = stored.size, kind = %kind.code, "run tool uploaded");
    Ok(Json(json!({"tool": tool, "classification": kind})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(actor: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-actor-username", actor.parse().unwrap());
        h
    }

    fn actor(role: Role, name: &str) -> VerifiedActor {
        VerifiedActor { subject: format!("sub-{name}"), username: name.into(), role }
    }

    #[test]
    fn only_a_verified_admin_may_upload() {
        assert!(require_admin(&headers("alice"), Some(&actor(Role::Admin, "alice"))).is_ok());
        assert_eq!(require_admin(&headers("alice"), Some(&actor(Role::Viewer, "alice"))).unwrap_err().0, StatusCode::FORBIDDEN);
        assert_eq!(require_admin(&headers("alice"), None).unwrap_err().0, StatusCode::FORBIDDEN);
        assert_eq!(require_admin(&headers("mallory"), Some(&actor(Role::Admin, "alice"))).unwrap_err().0, StatusCode::FORBIDDEN, "header must match the verified actor");
        assert_eq!(require_admin(&HeaderMap::new(), Some(&actor(Role::Admin, "alice"))).unwrap_err().0, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn the_rate_limit_counts_per_account() {
        let now = Instant::now();
        let who = format!("rate-test-{}", rand::random::<u32>());
        for _ in 0..RATE_LIMIT {
            assert!(take_rate(&who, now));
        }
        assert!(!take_rate(&who, now));
        assert!(take_rate(&format!("{who}-other"), now));
        assert!(take_rate(&who, now + RATE_WINDOW + Duration::from_secs(1)));
    }

    #[test]
    fn the_sample_limit_has_a_hard_ceiling() {
        assert!(sample_max_bytes() <= SAMPLE_HARD_MAX);
        assert_eq!(upload_status(&UploadError::TooLarge(1)), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(upload_status(&UploadError::Unavailable), StatusCode::SERVICE_UNAVAILABLE);
    }
}
