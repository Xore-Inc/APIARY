//! Canarytoken management (#1487), ported from canarytokens_client.go /
//! canarytokens_api.go: create against the self-hosted Canarytokens
//! platform's REST API (WireGuard-tunnel-only; CANARYTOKENS_API_URL +
//! CANARYTOKENS_API_ROOT), persist the record to
//! dashboard-canarytokens-v1, and proxy artifact downloads. The trigger
//! webhook stays the adapter (fired events flow through the existing
//! pipeline unchanged).

use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};
use base64::Engine;
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::AppState;

/// frontend/app.py's ROOT_API_ENDPOINT at the pinned CANARYTOKENS_REF —
/// deliberately non-guessable (upstream anti-scraping), not "/api".
const DEFAULT_API_ROOT: &str = "/d3aece8093b71007b5ccfedad91ebb11";
const MAX_UPLOAD_BYTES: usize = 8 << 20;

/// RFC 2606/6761 domains reserved for documentation. Everything this
/// repo ships as a stand-in apex (compose defaults, .env.example values)
/// sits under exactly one of these suffixes, and no real deployment
/// domain ever does (.example is a whole TLD, the rest full second-level
/// names). Endings rather than equality on purpose: a generated token's
/// hostname is always its own random label subdomained under whatever
/// domain the stack was handed.
const RESERVED_PLACEHOLDER_SUFFIXES: &[&str] =
    &[".example", ".example.com", ".example.net", ".example.org", ".invalid"];

/// #2331 belt-and-braces, create-time half of the fix: the platform bakes
/// generate()'s returned hostname into each artifact at creation, and the
/// stack serves `${CANARY_PUBLIC_HOSTNAME:-honeypot.example}` -- so an
/// operator who copied the shipped .env without overriding it plants
/// triggers that can only resolve through this repo's placeholder domain,
/// silently dead air that reads as "nobody took the bait". Refusing here
/// names the exact knob instead of issuing unresolvable bait; a
/// derive-at-deploy default for the stack env itself is tracked
/// separately in install-homeserver.sh.
fn placeholder_hostname(hostname: &str) -> bool {
    let host = hostname.to_ascii_lowercase();
    RESERVED_PLACEHOLDER_SUFFIXES
        .iter()
        .any(|suffix| host.ends_with(suffix))
}

pub struct TokenType {
    id: &'static str,
    label: &'static str,
    description: &'static str,
    download_fmt: &'static str,
    content_type: &'static str,
    filename_suffix: &'static str,
    requires_upload: bool,
    supports_snippet: bool,
}

pub const TYPES: &[TokenType] = &[
    TokenType { id: "adobe_pdf", label: "PDF document", description: "A decoy PDF that fires when opened.", download_fmt: "pdf", content_type: "application/pdf", filename_suffix: ".pdf", requires_upload: false, supports_snippet: false },
    TokenType { id: "ms_word", label: "Word document", description: "A decoy .docx that fires when opened.", download_fmt: "msword", content_type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", filename_suffix: ".docx", requires_upload: false, supports_snippet: true },
    TokenType { id: "ms_excel", label: "Excel workbook", description: "A decoy .xlsx that fires when opened.", download_fmt: "msexcel", content_type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", filename_suffix: ".xlsx", requires_upload: false, supports_snippet: true },
    TokenType { id: "web_image", label: "Custom web image", description: "A web bug behind your own image; fires on load.", download_fmt: "", content_type: "", filename_suffix: "", requires_upload: true, supports_snippet: false },
    TokenType { id: "windows_dir", label: "Windows Folder token", description: "A desktop.ini + icon bundle that fires when the folder is opened in Explorer.", download_fmt: "zip", content_type: "application/zip", filename_suffix: ".zip", requires_upload: false, supports_snippet: false },
    TokenType { id: "qr_code", label: "QR code", description: "A PNG QR code that fires when scanned and opened.", download_fmt: "qr_code", content_type: "image/png", filename_suffix: ".png", requires_upload: false, supports_snippet: false },
    // APIARY#4522: the URL and hostname themselves are the bait (no file to download).
    TokenType { id: "web", label: "Web bug (URL)", description: "A URL that fires when anything fetches it: a browser, a link in a document or a mail, a script.", download_fmt: "", content_type: "", filename_suffix: "", requires_upload: false, supports_snippet: false },
    TokenType { id: "dns", label: "DNS hostname", description: "A hostname that fires when it is resolved, even when nothing connects to it.", download_fmt: "", content_type: "", filename_suffix: "", requires_upload: false, supports_snippet: false },
];

fn base_url() -> Option<String> {
    let api = std::env::var("CANARYTOKENS_API_URL").ok()?;
    if api.is_empty() {
        return None;
    }
    let root = std::env::var("CANARYTOKENS_API_ROOT").unwrap_or_else(|_| DEFAULT_API_ROOT.into());
    Some(format!("{}{}", api.trim_end_matches('/'), root))
}

/// The adapter webhook the minted token calls when it fires, validated by
/// the same rule as `ALERT_WEBHOOK_URL` (#3992). A refused value is logged
/// by variable name only.
fn adapter_webhook_url(raw: &str) -> Option<String> {
    match crate::webhook_url::validate("CANARYTOKENS_ADAPTER_WEBHOOK_URL", raw) {
        Ok(url) => Some(url),
        Err(error) => {
            tracing::error!(%error, "canarytoken adapter webhook refused");
            None
        }
    }
}

fn type_info(token_type: &str) -> Option<&'static TokenType> {
    TYPES.iter().find(|entry| entry.id == token_type)
}

#[utoipa::path(
    get,
    path = "/api/v1/canarytokens/types",
    summary = "The canarytoken types this build can mint.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn types() -> Json<Value> {
    Json(json!(TYPES
        .iter()
        .map(|entry| json!({
            "token_type": entry.id,
            "label": entry.label,
            "description": entry.description,
            "requires_upload": entry.requires_upload,
            "supports_snippet": entry.supports_snippet,
        }))
        .collect::<Vec<_>>()))
}

#[derive(Deserialize)]
pub struct CreateBody {
    pub token_type: String,
    pub memo: String,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub include_text_snippet: bool,
    #[serde(default)]
    pub text_snippet: String,
    /// web_image upload, base64 (the BFF forwards the browser file).
    #[serde(default)]
    pub file_base64: String,
    #[serde(default)]
    pub file_name: String,
    #[serde(default)]
    pub file_content_type: String,
    /// APIARY#4522: a benchmark token. Its memo gets [`SELF_TEST_MEMO_PREFIX`],
    /// which the adapter turns into a self-test fire routed to its own index
    /// family, never `honeypot-v2-*` (no alert, no statistic).
    #[serde(default)]
    pub self_test: bool,
}

/// APIARY#4522: the memo marker of a self-test (benchmark) token. The adapter
/// (`canarytokens-adapter/main.go`, `selfTestMemoPrefix`) recognises it on a
/// fire, and Filebeat routes such fires to `canary-selftest-v1-*`. The memo is
/// fixed at mint time, so whoever trips a token cannot set it; a normal mint
/// may not use the marker.
pub const SELF_TEST_MEMO_PREFIX: &str = "[apiary self-test] ";
/// The index family self-test fires land in (Filebeat's indices rule).
pub const SELF_TEST_INDEX_PATTERN: &str = "canary-selftest-v1-*";

/// The memo sent upstream and stored, or why the request is refused.
fn minted_memo(memo: &str, self_test: bool) -> Result<String, &'static str> {
    let memo = memo.trim();
    if memo.is_empty() {
        return Err("memo is required");
    }
    let marked = memo.to_ascii_lowercase().starts_with(SELF_TEST_MEMO_PREFIX.trim_end());
    match (self_test, marked) {
        (false, true) => Err("the memo prefix is reserved for self-test tokens"),
        (true, true) => Ok(memo.to_string()),
        (true, false) => Ok(format!("{SELF_TEST_MEMO_PREFIX}{memo}")),
        (false, false) => Ok(memo.to_string()),
    }
}

/// The image types a web-image token may carry.
pub const IMAGE_TYPES: &[&str] = &["image/png", "image/jpeg", "image/gif"];

/// The web image's bytes, or why it cannot be uploaded, in words for the
/// operator. The type is the declared one and the bytes must start the way
/// that type does, so a label cannot pass off another file as an image.
fn upload_image(body: &CreateBody) -> Result<Vec<u8>, &'static str> {
    if body.file_base64.is_empty() {
        return Err("A web image token needs an image.");
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(&body.file_base64).map_err(|_| "The image is not valid base64.")?;
    if body.file_name.trim().is_empty() {
        return Err("The image needs a file name.");
    }
    if !IMAGE_TYPES.contains(&body.file_content_type.as_str()) {
        return Err("Use a PNG, JPEG or GIF image.");
    }
    if bytes.is_empty() {
        return Err("The image is empty.");
    }
    if bytes.len() > MAX_UPLOAD_BYTES {
        return Err("The image must be 8 MiB or smaller.");
    }
    let magic: &[u8] = match body.file_content_type.as_str() {
        "image/png" => b"\x89PNG\r\n\x1a\n",
        "image/jpeg" => b"\xff\xd8\xff",
        _ => b"GIF8",
    };
    if !bytes.starts_with(magic) {
        return Err("The file is not the image its type says it is.");
    }
    Ok(bytes)
}

#[derive(Serialize)]
pub struct CreatedToken {
    pub id: String,
    pub token_type: String,
    pub memo: String,
    pub token_url: String,
    pub hostname: String,
    pub created_by: String,
    pub created_at: String,
    pub self_test: bool,
}

/// Marks a stored credential as sealed. Documents from before #3979 carry the
/// plain value, which `open_secret` passes through until the migration runs.
const SEALED_PREFIX: &str = "v1:";
/// Binds a sealed value to its use, so a ciphertext cannot be moved into
/// another field and still open.
const SEAL_AAD: &[u8] = b"apiary-canary-auth-v1";
pub(crate) const CANARY_INDEX: &str = "dashboard-canarytokens-v1";

/// The at-rest key for canary management credentials, from `CANARY_SECRET_KEY`
/// (32 random bytes, base64). Unset or malformed is `None`, and then nothing
/// is stored or read.
fn secret_key() -> Option<LessSafeKey> {
    let raw = std::env::var("CANARY_SECRET_KEY").ok()?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(raw.trim()).ok()?;
    UnboundKey::new(&AES_256_GCM, &bytes).ok().map(LessSafeKey::new)
}

fn seal_with(key: &LessSafeKey, plain: &str) -> Option<String> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).ok()?;
    let mut buffer = plain.as_bytes().to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(SEAL_AAD), &mut buffer)
        .ok()?;
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(&buffer);
    Some(format!("{SEALED_PREFIX}{}", base64::engine::general_purpose::STANDARD.encode(sealed)))
}

fn open_with(key: &LessSafeKey, stored: &str) -> Option<String> {
    let Some(body) = stored.strip_prefix(SEALED_PREFIX) else {
        return Some(stored.to_string());
    };
    let raw = base64::engine::general_purpose::STANDARD.decode(body).ok()?;
    if raw.len() < NONCE_LEN {
        return None;
    }
    let (nonce_bytes, cipher) = raw.split_at(NONCE_LEN);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(nonce_bytes);
    let mut buffer = cipher.to_vec();
    let plain = key.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(SEAL_AAD), &mut buffer).ok()?;
    String::from_utf8(plain.to_vec()).ok()
}

/// Seals a management credential for storage. `None` when no key is set.
pub fn seal_secret(plain: &str) -> Option<String> {
    seal_with(&secret_key()?, plain)
}

/// Reads a stored management credential. A value without the sealed prefix is
/// a pre-migration plain value and is returned as it is.
pub fn open_secret(stored: &str) -> Option<String> {
    if !stored.starts_with(SEALED_PREFIX) {
        return Some(stored.to_string());
    }
    open_with(&secret_key()?, stored)
}

/// Seals every canary credential that is still stored plain (#3979). Runs once
/// at API start. Each document is updated by id (`_update`, no ingest
/// pipeline), and a document already sealed is skipped, so it is safe to run
/// again. Without a key it does nothing and says so.
pub fn spawn_secret_migration(state: crate::AppState) {
    tokio::spawn(async move {
        match migrate_plain_secrets(&state).await {
            Ok(0) => {}
            Ok(count) => tracing::info!(count, "canary credentials sealed at rest"),
            Err(error) => tracing::error!(%error, "canary credential migration failed"),
        }
    });
}

async fn migrate_plain_secrets(state: &crate::AppState) -> anyhow::Result<usize> {
    let Some(key) = secret_key() else {
        tracing::warn!("CANARY_SECRET_KEY is not set; canary credentials are left as stored");
        return Ok(0);
    };
    let result = state
        .es
        .search_index(&[CANARY_INDEX], json!({"size": 10000, "_source": ["auth_token"]}))
        .await?;
    let mut sealed_count = 0;
    for hit in result["hits"]["hits"].as_array().cloned().unwrap_or_default() {
        let stored = hit["_source"]["auth_token"].as_str().unwrap_or("");
        if stored.is_empty() || stored.starts_with(SEALED_PREFIX) {
            continue;
        }
        let Some(sealed) = seal_with(&key, stored) else {
            anyhow::bail!("sealing a canary credential failed");
        };
        let id = hit["_id"].as_str().unwrap_or_default();
        state.es.update_doc(CANARY_INDEX, id, json!({"auth_token": sealed})).await?;
        sealed_count += 1;
    }
    Ok(sealed_count)
}

#[utoipa::path(
    post,
    path = "/api/v1/canarytokens",
    summary = "Mint a canarytoken.",
    request_body(content = inline(serde_json::Value), description = "Deserialized by the handler into `CreateBody`. The shape is left open here on purpose -- see the module doc."),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 500, description = "The handler failed in a way it does not model as a 4xx.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 503, description = "A dependency this route needs is not configured or not reachable.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "Well-formed but unprocessable. Two causes, both text/plain: the Json<T> extractor refused the body before the handler ran, or the route's own domain check rejected the reference it was asked to resolve (the reports store answers this for an unresolvable scope or an unexpected storage failure).", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create(
    State(state): State<AppState>,
    binding: crate::trust::ActorBinding,
    Json(mut body): Json<CreateBody>,
) -> Result<Json<CreatedToken>, (StatusCode, String)> {
    body.created_by = binding.bind("created_by", crate::trust::ActorField::Username, &body.created_by)?;
    let account = (binding.bind("actor_subject", crate::trust::ActorField::Subject, "")?, body.created_by.clone());
    let minted = mint(&state, body).await;
    let target = minted.as_ref().map(|created| created.id.clone()).unwrap_or_default();
    record(&state, "canarytokens.create", account, target, minted.is_ok());
    minted.map(Json)
}

/// One audit line for a change to the tokens: who, what, which, and how it went.
fn record(state: &AppState, action: &str, account: (String, String), target: String, ok: bool) {
    let (actor_subject, actor_username) = account;
    state.audit.log(crate::audit::AuditEvent {
        actor_subject,
        actor_username,
        action: action.to_string(),
        fields: vec![target].into_iter().filter(|target| !target.is_empty()).collect(),
        result: if ok { "success" } else { "error" }.into(),
        ..Default::default()
    });
}

async fn mint(state: &AppState, body: CreateBody) -> Result<CreatedToken, (StatusCode, String)> {
    let base = base_url().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "canarytoken creation is not configured on this host".to_string(),
    ))?;
    // #3979: refuse before the upstream mint, so a token is never created
    // whose management credential could not be stored.
    if secret_key().is_none() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "canary credential storage is not configured on this host".to_string(),
        ));
    }
    let webhook = std::env::var("CANARYTOKENS_ADAPTER_WEBHOOK_URL")
        .ok()
        .and_then(|raw| adapter_webhook_url(&raw))
        .ok_or((
            StatusCode::SERVICE_UNAVAILABLE,
            "canarytoken adapter webhook is not configured on this host".to_string(),
        ))?;
    let info = type_info(&body.token_type)
        .ok_or((StatusCode::BAD_REQUEST, "unsupported token_type".to_string()))?;
    let memo = minted_memo(&body.memo, body.self_test).map_err(|problem| (StatusCode::BAD_REQUEST, problem.to_string()))?;

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?;

    let request = client.post(format!("{base}/generate"));
    let response = if info.requires_upload {
        // upload-required type (web_image): multipart form, of an image this
        // checks (apiary-dashboard#578: the dashboard no longer does).
        let bytes = upload_image(&body).map_err(|problem| (StatusCode::BAD_REQUEST, problem.to_string()))?;
        let part = reqwest::multipart::Part::bytes(bytes)
            .file_name(body.file_name.clone())
            .mime_str(&body.file_content_type)
            .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
        let form = reqwest::multipart::Form::new()
            .text("token_type", body.token_type.clone())
            .text("memo", memo.clone())
            .text("webhook_url", webhook.clone())
            .part(body.token_type.clone(), part);
        request.multipart(form).send().await
    } else {
        let mut payload = json!({
            "token_type": body.token_type,
            "memo": memo,
            "webhook_url": webhook,
        });
        if info.supports_snippet && body.include_text_snippet {
            payload["include_text_snippet"] = json!(true);
            payload["text_snippet"] = json!(body.text_snippet.trim());
        }
        request.json(&payload).send().await
    }
    .map_err(|error| (StatusCode::BAD_GATEWAY, format!("canarytokens: {error}")))?;

    let status = response.status();
    let result: Value = response
        .json()
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, format!("canarytokens: malformed generate response: {error}")))?;
    let token = result["token"].as_str().unwrap_or("");
    let auth = result["auth_token"].as_str().unwrap_or("");
    if !status.is_success() || token.is_empty() || auth.is_empty() {
        let message = result["error_message"]
            .as_str()
            .filter(|text| !text.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("canarytokens: generate failed with status {status}"));
        return Err((StatusCode::BAD_GATEWAY, message));
    }

    // #2331: fail before persisting or returning -- a token generated
    // against the placeholder domain would be planted as-is by the next
    // step and could never fire for anyone outside this network.
    let baked_hostname = result["hostname"].as_str().unwrap_or("");
    if placeholder_hostname(baked_hostname) {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!(
                "canarytokens: refusing to plant a token whose trigger hostname '{baked_hostname}' is \
                 still this repo's placeholder domain -- set CANARY_PUBLIC_HOSTNAME in the \
                 honeypot-canarytokens stack .env to the deployed bare apex (see \
                 docs/CGNAT-DEPLOYMENT.md's DNS section) and redeploy that stack before creating tokens"
            ),
        ));
    }

    let created_at = chrono::Utc::now().to_rfc3339();
    let sealed_auth = seal_secret(auth).ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "canary credential storage is not configured on this host".to_string(),
    ))?;
    let record = json!({
        "id": token,
        "token_type": body.token_type,
        "memo": memo,
        "token_url": result["token_url"].as_str().unwrap_or(""),
        "hostname": result["hostname"].as_str().unwrap_or(""),
        "filename_hint": body.file_name,
        "auth_token": sealed_auth,
        "created_by": body.created_by,
        "created_at": created_at,
        "self_test": body.self_test,
    });
    state
        .es
        .index_doc_listed(CANARY_INDEX, token, record)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;

    Ok(CreatedToken {
        id: token.to_string(),
        token_type: body.token_type,
        memo,
        token_url: result["token_url"].as_str().unwrap_or("").to_string(),
        hostname: result["hostname"].as_str().unwrap_or("").to_string(),
        created_by: body.created_by,
        created_at,
        self_test: body.self_test,
    })
}

#[utoipa::path(
    post,
    path = "/api/v1/canarytokens/{id}/retire",
    summary = "Retire a self-test canarytoken at its upstream authority (APIARY#4522); the record and its fires are kept.",
    params(
        ("id" = inline(String), Path, description = "Canarytoken id."),
    ),
    responses(
        (status = 200, description = "Retired (or already retired): the record as stored, credential redacted.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 409, description = "Not a self-test token: retiring real tokens is APIARY#4475.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 503, description = "A dependency this route needs is not configured or not reachable.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// APIARY#4522: a benchmark run retires its tokens when it ends. Only
/// self-test tokens: retiring a real token needs #4475's lifecycle (pending,
/// reconciliation, blocked downloads). Upstream `POST /delete` with the
/// sealed management credential, then `retired_at`/`retired_by` on the
/// record; a repeat answers the stored record.
pub async fn retire(
    State(state): State<AppState>,
    binding: crate::trust::ActorBinding,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let retired_by = binding.bind("retired_by", crate::trust::ActorField::Username, "")?;
    let account = (binding.bind("actor_subject", crate::trust::ActorField::Subject, "")?, retired_by.clone());
    let retired = withdraw(&state, &id, retired_by).await;
    record(&state, "canarytokens.retire", account, id, retired.is_ok());
    retired.map(Json)
}

async fn withdraw(state: &AppState, id: &str, retired_by: String) -> Result<Value, (StatusCode, String)> {
    let record = state
        .es
        .get_doc(CANARY_INDEX, id)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "no such token".to_string()))?;
    if record["self_test"].as_bool() != Some(true) {
        return Err((StatusCode::CONFLICT, "only self-test tokens are retired here; retiring real tokens is #4475".into()));
    }
    if record["retired_at"].as_str().is_some_and(|at| !at.is_empty()) {
        return Ok(redact_record(record));
    }
    let base = base_url().ok_or((StatusCode::SERVICE_UNAVAILABLE, "not configured".to_string()))?;
    let auth = open_secret(record["auth_token"].as_str().unwrap_or("")).ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "canary credential could not be read on this host".to_string(),
    ))?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?;
    let upstream = client
        .post(format!("{base}/delete"))
        .json(&json!({"token": id, "auth": auth}))
        .send()
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, format!("canarytokens: {error}")))?;
    if !upstream.status().is_success() {
        return Err((StatusCode::BAD_GATEWAY, format!("canarytokens: delete failed with status {}", upstream.status())));
    }
    let retired = json!({"retired_at": chrono::Utc::now().to_rfc3339(), "retired_by": retired_by});
    state
        .es
        .update_doc(CANARY_INDEX, id, retired.clone())
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    let mut record = record;
    if let (Some(object), Some(update)) = (record.as_object_mut(), retired.as_object()) {
        object.extend(update.clone());
    }
    Ok(redact_record(record))
}

#[derive(Deserialize)]
pub struct SelfTestQuery {
    /// Only this token's fires.
    #[serde(default)]
    pub token: String,
    /// Newest first; at most 500.
    #[serde(default)]
    pub size: Option<u64>,
}

#[utoipa::path(
    get,
    path = "/api/v1/canarytokens/self-tests",
    summary = "Self-test (benchmark) canarytoken fires, newest first (APIARY#4522); they never enter honeypot-v2-*.",
    params(
        ("token" = inline(Option<String>), Query, description = "Only this token's fires."),
        ("size" = inline(Option<u64>), Query, description = "Rows, newest first; default 100, at most 500."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn self_tests(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<SelfTestQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let result = state
        .es
        .search_index(&[SELF_TEST_INDEX_PATTERN], self_test_body(&query))
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    let rows: Vec<Value> = result["hits"]["hits"].as_array().into_iter().flatten().map(self_test_row).collect();
    Ok(Json(json!({"total": result["hits"]["total"]["value"].as_u64().unwrap_or(rows.len() as u64), "rows": rows})))
}

fn self_test_body(query: &SelfTestQuery) -> Value {
    let size = query.size.unwrap_or(100).clamp(1, 500);
    let mut filter = vec![json!({"exists": {"field": "honeypot.self_test"}})];
    let token = query.token.trim();
    if !token.is_empty() {
        filter.push(json!({"term": {"honeypot.token": token}}));
    }
    json!({
        "size": size,
        "track_total_hits": true,
        "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        "query": {"bool": {"filter": filter}},
    })
}

/// One self-test fire, in the adapter's words (the line Filebeat nested
/// under `honeypot.*`): `time` is when the token fired (upstream's alert
/// time), `shipped_at` when Filebeat read the line (`@timestamp`; the family
/// has no ingest pipeline to overwrite it), so the two give the delay.
fn self_test_row(hit: &Value) -> Value {
    let source = &hit["_source"];
    let h = &source["honeypot"];
    json!({
        "id": hit["_id"],
        "index": hit["_index"],
        "time": h["timestamp"].as_str().unwrap_or(""),
        "shipped_at": source["@timestamp"].as_str().unwrap_or(""),
        "token": h["token"],
        "token_type": h["token_type"],
        "channel": h["channel"],
        "src_ip": h["src_ip"],
        "memo": h["memo"],
        "src_data": h["src_data"],
        "additional_data": h["additional_data"],
    })
}

/// One history record's browser-facing shape: auth_token stripped,
/// everything else passed through untouched. Extracted from list()'s map
/// so the strip has its own test -- the ES document keeps the credential
/// (create() persists it for download()'s ?auth= use), only responses
/// drop it.
fn redact_record(mut record: Value) -> Value {
    if let Some(object) = record.as_object_mut() {
        object.remove("auth_token");
    }
    record
}

#[utoipa::path(
    get,
    path = "/api/v1/canarytokens",
    summary = "Minted canarytokens, with their management token redacted.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// GET /api/v1/canarytokens — every created token's history record, newest
/// first, for the Settings pane's history table and credentials'
/// link-token id validation. auth_token is the platform's own management
/// credential for that token (equivalent to a password) and must never
/// reach a browser — see create()'s CreatedToken response for the same
/// redaction, this list applies it too rather than encoding the ES
/// document straight through.
///
/// Restored (2026-08-19) after a prior pass deleted this as "dead code" on
/// the theory that the dashboard (then frontend-next) only reads the list through the generic
/// /api/v1/store/canarytokens proxy — true for canarytokens.tsx, but
/// credentials.tsx (added in the same PR that deleted this) calls this
/// exact route by name to populate its link-token dropdown, and the
/// generic proxy returns a different shape ({total, rows}, not {tokens})
/// and does not redact auth_token. Deleting this silently broke that
/// dropdown (serviceJSON swallows the resulting 404 as null) with no
/// visible error anywhere.
pub async fn list(State(state): State<AppState>) -> Result<Json<Value>, (StatusCode, String)> {
    let result = state
        .es
        .search_index(&["dashboard-canarytokens-v1"], json!({"size": 1000}))
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    let mut records: Vec<Value> = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|hit| redact_record(hit["_source"].clone()))
        .collect();
    records.sort_by(|a, b| {
        let a = a["created_at"].as_str().unwrap_or_default();
        let b = b["created_at"].as_str().unwrap_or_default();
        b.cmp(a)
    });
    Ok(Json(json!({"tokens": records})))
}

// --- The canarytokens page (apiary-dashboard#578) ---

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_string()
}

/// A mintable type as the page offers it.
pub fn page_type(entry: &Value) -> Value {
    json!({
        "type": entry["token_type"],
        "label": entry["label"],
        "description": entry["description"],
        "requiresUpload": entry["requires_upload"],
        "supportsSnippet": entry["supports_snippet"],
    })
}

/// A canarytoken as the page lists it; its artifact's file name only when
/// the record names one.
pub fn page_token(record: &Value) -> Value {
    let mut out = json!({
        "id": text(record, "id"),
        "type": text(record, "token_type"),
        "memo": text(record, "memo"),
        "url": text(record, "token_url"),
        "hostname": text(record, "hostname"),
        "createdAt": text(record, "created_at"),
        "createdBy": text(record, "created_by"),
    });
    let hint = text(record, "filename_hint");
    if !hint.is_empty() {
        out["artifact"] = json!(hint);
    }
    // APIARY#4522: a benchmark token says so, and when it was retired.
    if record["self_test"].as_bool() == Some(true) {
        out["selfTest"] = json!(true);
    }
    let retired = text(record, "retired_at");
    if !retired.is_empty() {
        out["retiredAt"] = json!(retired);
    }
    out
}

/// A token firing, from its canarytokens event row. The token id and the
/// user agent come from the adapter's record (`honeypot.token`,
/// `honeypot.src_data.useragent`) when it names them (APIARY#4522: the
/// token page counts a token's firings by its id).
pub fn page_trigger(row: &Value) -> Value {
    let honeypot = &row["record"]["honeypot"];
    let first = |keys: &[&str]| keys.iter().map(|key| text(honeypot, key)).find(|value| !value.is_empty());
    let mut out = json!({
        "id": text(row, "id"),
        "tokenId": text(honeypot, "token"),
        "memo": first(&["memo"]).unwrap_or_else(|| text(row, "detail")),
        "type": first(&["token_type", "channel"]).unwrap_or_default(),
        "triggeredAt": text(row, "time"),
        "srcIp": text(row, "src_ip"),
        "userAgent": text(&honeypot["src_data"], "useragent"),
        "location": text(row, "country"),
    });
    let manage = text(honeypot, "manage_url");
    if !manage.is_empty() {
        out["manageUrl"] = json!(manage);
    }
    out
}

#[utoipa::path(
    get,
    path = "/api/v1/canarytokens/page",
    summary = "The canarytokens page in one answer: the mintable types, the newest tokens and the last year's firings.",
    description = "apiary-dashboard#578: the page made three reads and reshaped them itself. The tokens are the store's default page (25, newest first); the firings the newest 50 canarytokens events of the last 365 days, with the newest 50 benchmark (self-test) firings beside them, marked `selfTest` (APIARY#4522). Every firing names its token (`tokenId`). A viewer reads the types alone: `tokens` and `triggers` are empty, and `tokensRestricted` and `triggersRestricted` are true.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed a query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn page(State(state): State<AppState>) -> Result<Json<Value>, (StatusCode, String)> {
    let store: crate::stores::StoreQuery =
        serde_json::from_value(json!({"offset": 0, "size": 25})).expect("a store query");
    let fired: crate::events::EventsQuery =
        serde_json::from_value(json!({"sensor": "canarytokens", "size": 50, "since": "365d"})).expect("an events query");
    let benchmark = SelfTestQuery { token: String::new(), size: Some(50) };
    let types = types().await.0.as_array().into_iter().flatten().map(page_type).collect::<Vec<_>>();
    // The minted tokens and what fired them are an administrator's read: a
    // viewer gets the types and that the rest is for administrators, and the
    // stores are not even asked.
    if crate::credential_view::accounts_only() {
        return Ok(Json(json!({"types": types, "tokens": [], "triggers": [], "tokensRestricted": true, "triggersRestricted": true})));
    }
    let (Json(tokens), Json(fired), benchmark) = tokio::try_join!(
        crate::stores::generic(State(state.clone()), Path("canarytokens".to_string()), axum::extract::Query(store)),
        crate::events::list(State(state.clone()), axum::extract::Query(fired)),
        async {
            state
                .es
                .search_index(&[SELF_TEST_INDEX_PATTERN], self_test_body(&benchmark))
                .await
                .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))
        },
    )?;
    let fired = serde_json::to_value(fired).map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?;
    let rows = |value: &Value, key: &str, map: fn(&Value) -> Value| -> Vec<Value> {
        value[key].as_array().into_iter().flatten().map(map).collect()
    };
    let mut triggers = rows(&fired, "rows", page_trigger);
    triggers.extend(benchmark["hits"]["hits"].as_array().into_iter().flatten().map(page_self_test));
    triggers.sort_by_key(|a| std::cmp::Reverse(text(a, "triggeredAt")));
    Ok(Json(json!({
        "types": types,
        "tokens": rows(&tokens, "rows", page_token),
        "triggers": triggers,
    })))
}

/// APIARY#4522: a benchmark (self-test) firing as the page lists it, beside
/// the real ones: its memo carries the self-test mark and `selfTest` says so,
/// so the token page counts it on its token. It never enters `honeypot-v2-*`,
/// so no alert or statistic sees it.
pub fn page_self_test(hit: &Value) -> Value {
    let h = &hit["_source"]["honeypot"];
    let kind = [text(h, "token_type"), text(h, "channel")].into_iter().find(|v| !v.is_empty()).unwrap_or_default();
    json!({
        "id": text(hit, "_id"),
        "tokenId": text(h, "token"),
        "memo": text(h, "memo"),
        "type": kind,
        "triggeredAt": text(h, "timestamp"),
        "srcIp": text(h, "src_ip"),
        "userAgent": text(&h["src_data"], "useragent"),
        "location": "",
        "selfTest": true,
    })
}

#[cfg(test)]
mod page_tests {
    use super::*;

    #[test]
    fn a_firing_names_its_token_and_a_benchmark_firing_says_it_is_one() {
        let row = json!({"id": "e2", "time": "2026-12-14T05:20:37Z", "record": {"honeypot": {"token": "tok-e2", "memo": "m", "token_type": "ms_word", "src_data": {"useragent": "ms-office"}}}});
        assert_eq!(page_trigger(&row)["tokenId"], "tok-e2");
        assert_eq!(page_trigger(&row)["userAgent"], "ms-office");
        let hit = json!({"_id": "f1", "_source": {"honeypot": {"token": "tok-e2", "memo": "[apiary self-test] x", "token_type": "ms_word", "channel": "HTTP", "timestamp": "2026-12-14T05:20:37Z", "src_ip": "192.0.2.7"}}});
        let page = page_self_test(&hit);
        assert_eq!(page["tokenId"], "tok-e2");
        assert_eq!(page["selfTest"], true);
        assert_eq!(page["type"], "ms_word");
        assert_eq!(page["triggeredAt"], "2026-12-14T05:20:37Z");
    }

    #[test]
    fn a_firing_falls_back_to_the_row_detail_and_the_channel() {
        let row = json!({"id": "e1", "time": "t", "src_ip": "192.0.2.1", "country": "DE", "detail": "dns lookup",
            "record": {"honeypot": {"channel": "DNS", "memo": ""}}});
        let page = page_trigger(&row);
        assert_eq!(page["memo"], "dns lookup");
        assert_eq!(page["type"], "DNS");
        assert_eq!(page["tokenId"], "");
        assert!(page.get("manageUrl").is_none());
        let mut managed = row.clone();
        managed["record"]["honeypot"]["manage_url"] = json!("https://canary.example.test/manage");
        managed["record"]["honeypot"]["token_type"] = json!("aws_keys");
        assert_eq!(page_trigger(&managed)["type"], "aws_keys");
        assert_eq!(page_trigger(&managed)["manageUrl"], "https://canary.example.test/manage");
    }

    #[test]
    fn a_url_or_hostname_token_has_no_artifact_to_download() {
        for id in ["web", "dns"] {
            let info = type_info(id).expect("offered");
            assert!(info.download_fmt.is_empty() && !info.requires_upload);
        }
    }

    #[test]
    fn every_mintable_type_is_offered() {
        let Json(types) = tokio_test_block(types());
        let offered: Vec<Value> = types.as_array().unwrap().iter().map(page_type).collect();
        assert_eq!(offered.len(), TYPES.len());
        assert!(offered.iter().all(|t| t["type"].is_string() && t["requiresUpload"].is_boolean()));
    }

    fn tokio_test_block<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().build().expect("a runtime").block_on(future)
    }

    #[test]
    fn a_token_names_its_artifact_only_when_it_has_one() {
        let record = json!({"id": "t1", "token_type": "aws_keys", "token_url": "u", "created_by": "admin"});
        assert!(page_token(&record).get("artifact").is_none());
        let mut named = record.clone();
        named["filename_hint"] = json!("payroll.docx");
        assert_eq!(page_token(&named)["artifact"], "payroll.docx");
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/canarytokens/{id}/download",
    summary = "The canarytoken's landing URL, as a redirect.",
    params(
        ("id" = inline(String), Path, description = "Canarytoken id."),
    ),
    responses(
        (status = 302, description = "Redirect to the token's landing URL."),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 500, description = "The handler failed in a way it does not model as a 4xx.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 503, description = "A dependency this route needs is not configured or not reachable.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// GET /api/v1/canarytokens/{id}/download — proxy the token's artifact.
/// web_image never goes through /download (fetching the trigger URL
/// server-side would itself fire the token).
pub async fn download(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let base = base_url().ok_or((StatusCode::SERVICE_UNAVAILABLE, "not configured".to_string()))?;
    let record = state
        .es
        .search_index(
            &["dashboard-canarytokens-v1"],
            json!({"size": 1, "query": {"term": {"id": id}}}),
        )
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    let source = record["hits"]["hits"]
        .as_array()
        .and_then(|hits| hits.first())
        .map(|hit| hit["_source"].clone())
        .ok_or((StatusCode::NOT_FOUND, "no such token".to_string()))?;
    let token_type = source["token_type"].as_str().unwrap_or("");
    let info = type_info(token_type).ok_or((StatusCode::BAD_REQUEST, "unknown token type".to_string()))?;
    if info.download_fmt.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "this token type has no downloadable artifact".into()));
    }
    let auth = open_secret(source["auth_token"].as_str().unwrap_or("")).ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "canary credential could not be read on this host".to_string(),
    ))?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?;
    let upstream = client
        .get(format!("{base}/download"))
        .query(&[("token", id.as_str()), ("auth", auth.as_str()), ("fmt", info.download_fmt)])
        .send()
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, format!("canarytokens: {error}")))?;
    if !upstream.status().is_success() {
        return Err((StatusCode::BAD_GATEWAY, format!("canarytokens: download failed with status {}", upstream.status())));
    }
    let bytes = upstream
        .bytes()
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    let filename = format!("canarytoken-{}{}", &id[..id.len().min(12)], info.filename_suffix);
    Ok((
        [
            (header::CONTENT_TYPE, info.content_type.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\"")),
        ],
        bytes.to_vec(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(bytes: &[u8], name: &str, kind: &str) -> CreateBody {
        CreateBody {
            token_type: "web_image".into(),
            memo: "m".into(),
            created_by: String::new(),
            include_text_snippet: false,
            text_snippet: String::new(),
            file_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
            file_name: name.into(),
            file_content_type: kind.into(),
            self_test: false,
        }
    }

    #[test]
    fn a_web_image_is_checked_here_in_the_dashboard_s_words() {
        let png = b"\x89PNG\r\n\x1a\nrest";
        assert_eq!(upload_image(&image(png, "a.png", "image/png")).map(|b| b.len()), Ok(png.len()));
        assert!(upload_image(&image(b"\xff\xd8\xff\xe0", "a.jpg", "image/jpeg")).is_ok());
        assert!(upload_image(&image(b"GIF89a", "a.gif", "image/gif")).is_ok());
        let mut bad = image(png, "a.png", "image/png");
        bad.file_base64 = "not base64!".into();
        assert_eq!(upload_image(&bad), Err("The image is not valid base64."));
        assert_eq!(upload_image(&image(png, " ", "image/png")), Err("The image needs a file name."));
        assert_eq!(upload_image(&image(png, "a.svg", "image/svg+xml")), Err("Use a PNG, JPEG or GIF image."));
        assert_eq!(upload_image(&image(png, "a.jpg", "image/jpeg")), Err("The file is not the image its type says it is."));
        assert_eq!(upload_image(&image(&vec![0x89; MAX_UPLOAD_BYTES + 1], "a.png", "image/png")), Err("The image must be 8 MiB or smaller."));
        let mut none = image(b"", "a.png", "image/png");
        none.file_base64.clear();
        assert_eq!(upload_image(&none), Err("A web image token needs an image."));
    }

    #[test]
    fn adapter_webhook_accepts_private_http_and_public_https_endpoints() {
        assert_eq!(
            adapter_webhook_url("http://canarytokens-adapter:8090/"),
            Some("http://canarytokens-adapter:8090/".into())
        );
        assert_eq!(
            adapter_webhook_url("https://adapter.example.test/hooks/canary"),
            Some("https://adapter.example.test/hooks/canary".into())
        );
    }

    #[test]
    fn adapter_webhook_rejects_missing_or_unsafe_endpoints() {
        for value in [
            "",
            "not-a-url",
            "file:///tmp/hook",
            "http://user:pass@adapter.example.test/",
            "https://adapter.internal/#fragment",
            "http://canarytokens-adapter.internal:8090/",
        ] {
            assert!(adapter_webhook_url(value).is_none(), "accepted {value}");
        }
    }

    #[test]
    fn a_self_test_memo_is_marked_and_the_marker_is_reserved() {
        assert_eq!(minted_memo("  bench pdf ", true).as_deref(), Ok("[apiary self-test] bench pdf"));
        assert_eq!(minted_memo("[apiary self-test] bench", true).as_deref(), Ok("[apiary self-test] bench"));
        assert_eq!(minted_memo("payroll", false).as_deref(), Ok("payroll"));
        assert_eq!(minted_memo("[APIARY self-test] fake", false), Err("the memo prefix is reserved for self-test tokens"));
        assert_eq!(minted_memo("  ", true), Err("memo is required"));
    }

    #[test]
    fn self_test_fires_are_read_from_their_own_family_only() {
        assert!(!SELF_TEST_INDEX_PATTERN.starts_with("honeypot-"));
        let body = self_test_body(&SelfTestQuery { token: " abc ".into(), size: Some(9999) });
        assert_eq!(body["size"], 500);
        assert_eq!(body["query"]["bool"]["filter"][1]["term"]["honeypot.token"], "abc");
        let row = self_test_row(&json!({"_id": "e1", "_index": "canary-selftest-v1-2026.12",
            "_source": {"@timestamp": "t2",
                "honeypot": {"timestamp": "t1", "token": "abc", "token_type": "adobe_pdf", "channel": "DNS",
                    "src_ip": "192.0.2.7", "memo": "[apiary self-test] x", "self_test": "canary-benchmark"}}}));
        assert_eq!(row["time"], "t1");
        assert_eq!(row["shipped_at"], "t2");
        assert_eq!(row["channel"], "DNS");
        assert_eq!(row["token_type"], "adobe_pdf");
    }

    #[test]
    fn the_compose_placeholder_itself_is_named() {
        assert!(placeholder_hostname("honeypot.example"));
    }

    #[test]
    fn a_token_hostname_subdomained_under_the_placeholder_is_caught() {
        // What generate() actually returns on an unprovisioned deploy:
        // canarydrop.generate_random_hostname()'s random label over the
        // stack's CANARY_PUBLIC_HOSTNAME. Exact-match against the bare
        // placeholder would miss every real token this way.
        assert!(placeholder_hostname("quiet-river-4211.honeypot.example"));
    }

    #[test]
    fn case_is_normalized_before_matching() {
        assert!(placeholder_hostname("Honeypot.Example"));
        assert!(placeholder_hostname("QUIET-RIVER-4211.Honeypot.Example"));
    }

    #[test]
    fn the_other_reserved_documentation_domains_are_caught_too() {
        // The stand-ins shipped across this repo's other stacks
        // (dashboard OIDC_ISSUER_URL's example.invalid etc.) -- if those
        // ever get pasted here as an "apex", same dead-air outcome.
        assert!(placeholder_hostname("x.example.com"));
        assert!(placeholder_hostname("y.example.net"));
        assert!(placeholder_hostname("z.example.org"));
        assert!(placeholder_hostname("w.invalid"));
    }

    #[test]
    fn real_deployed_apexes_pass_through() {
        assert!(!placeholder_hostname("quiet-river-4211.decoys.example-shack.net"));
        assert!(!placeholder_hostname("tokeneer.io"));
        assert!(!placeholder_hostname("label.honeynet.mydomain.dev"));
    }

    #[test]
    fn near_miss_forms_that_are_not_the_reserved_namespaces_pass() {
        // Deliberate anchors: only reserved-suffix ENDINGS count --
        // "example.evil.com" merely contains the word, and RFC 2606 says
        // nothing about subdomains two levels under ".example"
        // ("a.b.example" ends with ".example" and IS caught; these are
        // not that).
        assert!(!placeholder_hostname("example.evil.com"));
        assert!(!placeholder_hostname("a.b.co.uk"));
    }

    #[test]
    fn an_empty_or_missing_hostname_is_not_ours_to_judge() {
        // create() leaves the platform's response shape alone otherwise;
        // an absent hostname field means nothing to bake, so nothing to
        // refuse.
        assert!(!placeholder_hostname(""));
    }

    // The rest of this module pins #2457's invariant: auth_token (the
    // platform's management credential for a token, password-equivalent)
    // is persisted to dashboard-canarytokens-v1 but never serializes into
    // any browser-facing shape. See list()'s doc-comment for the incident
    // that makes this load-bearing: a generic /api/v1/store proxy route
    // once served this index with auth_token's shape exposed. These
    // assertions exist so widening a projection, adding a passthrough
    // proxy over the ES index, or forgetting the strip in a third
    // response shape fails here first.

    const FAKE_AUTH_TOKEN: &str = "tok-secret-abcdef1234567890";

    /// The ES document exactly as create()'s persisted `record` json!()
    /// block writes it -- nine fields, credential included.
    fn es_record(id: &str, created_at: &str) -> Value {
        json!({
            "id": id,
            "token_type": "ms_word",
            "memo": format!("decoy {id}"),
            "token_url": format!("https://decoys.example-shack.net/{id}"),
            "hostname": "quiet-river-4211.decoys.example-shack.net",
            "filename_hint": "quarterly-report.docx",
            "auth_token": FAKE_AUTH_TOKEN,
            "created_by": "ops",
            "created_at": created_at,
        })
    }

    fn assert_no_credential(text: &str) {
        assert!(!text.contains("auth_token"), "field name leaked: {text}");
        assert!(
            !text.contains(FAKE_AUTH_TOKEN),
            "credential value leaked past its own key (sibling-field embedding): {text}"
        );
    }

    #[test]
    fn created_token_serialization_never_carries_the_auth_token() {
        // create() builds CreatedToken field-by-field rather than
        // serializing the ES record, so the struct's field list IS the
        // redaction. A new field added there has to be added to this
        // initializer too, forcing whoever touches it through these
        // assertions. Both the key name and the value are checked: a
        // token_url-style sibling embedding the credential must not pass
        // on a technicality.
        let record = es_record("0fdec0yF", "2026-08-27T00:00:00+00:00");
        let created = CreatedToken {
            id: record["id"].as_str().unwrap().to_string(),
            token_type: record["token_type"].as_str().unwrap().to_string(),
            memo: record["memo"].as_str().unwrap().to_string(),
            token_url: record["token_url"].as_str().unwrap().to_string(),
            hostname: record["hostname"].as_str().unwrap().to_string(),
            created_by: record["created_by"].as_str().unwrap().to_string(),
            created_at: record["created_at"].as_str().unwrap().to_string(),
            self_test: false,
        };
        let wire = serde_json::to_string(&created).unwrap();
        assert_no_credential(&wire);
        assert!(serde_json::to_value(&created).unwrap().get("auth_token").is_none());
    }

    #[test]
    fn every_history_record_comes_back_without_the_auth_token() {
        // list()'s strip via redact_record(), over two documents shaped
        // like real hits.hits[] entries -- "every returned object", not
        // just the newest.
        let hits = json!({
            "hits": {"hits": [
                {"_index": "dashboard-canarytokens-v1", "_id": "old", "_source": es_record("old", "2026-08-26T10:00:00+00:00")},
                {"_index": "dashboard-canarytokens-v1", "_id": "new", "_source": es_record("new", "2026-08-27T09:30:00+00:00")},
            ]}
        });
        let tokens: Vec<Value> = hits["hits"]["hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|hit| redact_record(hit["_source"].clone()))
            .collect();
        assert_eq!(tokens.len(), 2);
        for token in &tokens {
            assert!(token.get("auth_token").is_none());
            assert_no_credential(&token.to_string());
            // Stripping, not truncating: everything else in the document
            // survives intact, down to filename_hint (which history keeps
            // even though CreatedToken's response omits it).
            for kept in [
                "id",
                "token_type",
                "memo",
                "token_url",
                "hostname",
                "filename_hint",
                "created_by",
                "created_at",
            ] {
                assert!(
                    token.get(kept).is_some(),
                    "redaction dropped {kept} along with the credential"
                );
            }
        }
        assert_eq!(tokens[0]["id"], "old");
        assert_eq!(tokens[1]["id"], "new");
    }

    /// #3979: the management credential is sealed at rest, opens back to the
    /// same value, and cannot be opened with another key or moved between
    /// documents.
    #[test]
    fn stored_management_credential_is_sealed_and_opens_back() {
        let key = |byte: u8| {
            let raw = base64::engine::general_purpose::STANDARD.encode([byte; 32]);
            let bytes = base64::engine::general_purpose::STANDARD.decode(raw).unwrap();
            LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &bytes).unwrap())
        };
        let sealed = seal_with(&key(7), "FAKE-MGMT-CREDENTIAL-0001").unwrap();
        assert!(sealed.starts_with(SEALED_PREFIX));
        assert!(!sealed.contains("FAKE-MGMT"), "the plain value is still visible: {sealed}");
        assert_eq!(open_with(&key(7), &sealed).as_deref(), Some("FAKE-MGMT-CREDENTIAL-0001"));
        assert!(open_with(&key(8), &sealed).is_none(), "another key opened the credential");
        let mut tampered = sealed.clone();
        tampered.pop();
        tampered.push('A');
        assert!(open_with(&key(7), &tampered).is_none(), "a modified ciphertext opened");
        // Two seals of the same value differ, so equal values are not visible.
        assert_ne!(seal_with(&key(7), "same").unwrap(), seal_with(&key(7), "same").unwrap());
    }

    #[test]
    fn a_plain_value_from_before_the_migration_still_opens() {
        assert_eq!(open_with(&LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[1u8; 32]).unwrap()), "legacy-plain").as_deref(), Some("legacy-plain"));
    }
}
