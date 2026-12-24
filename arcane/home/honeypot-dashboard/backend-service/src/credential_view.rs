//! Viewers get usernames, never passwords (#3976).
//!
//! Xore's decision of 2026-11-27: a viewer gets analytics only. Credentials
//! and bait, credential pairs, raw EML, artifacts, config history, dead
//! letters and problem reports are admin-only. The whole admin-only routes
//! are refused in `trust::admin_read_refusal`; this module covers the rest,
//! the reads a viewer keeps (events, sessions, identities, IOCs, campaigns,
//! search, exports, the live feed) that carry a captured password or a
//! username/password pair somewhere inside them.
//!
//! Two layers, both applied only to a verified non-administrator under
//! `ACTOR_ASSERTION_MODE=enforce` (and to a share-link open, which has no
//! operator behind it):
//!
//! 1. **At the source.** The request runs inside [`scope`], and
//!    `secrets_boundary::scrub_event`/`scrub_source` -- the one choke point
//!    every event read already goes through -- then strip the secret half of
//!    every sensor's document, not just the two decoys #3213 covers. That is
//!    what keeps derived text right: event summaries ("ssh login: root / "),
//!    session tallies, the CSV export's password column.
//! 2. **On the way out.** [`redact_response`] walks every JSON response (and
//!    every Server-Sent Event of the live feed) and removes what is left:
//!    password-named fields at any depth, credential/password indicator
//!    entries, the password half of `user / pass` pairs in credential lists,
//!    and cowrie's `login attempt [user/pass]` message. A read added later
//!    that forgets layer 1 still cannot hand a viewer a password field.
//!
//! Canarytokens are an administrator's read. A viewer's copy of a firing says
//! that a decoy was hit, when and from where, and nothing of the token
//! ([`strip_canary_ids`]).
//!
//! What stays: usernames (`username`, `canonical_user`, username indicators,
//! the account half of a pair). What is not covered: a password typed as a
//! shell command inside a session transcript or recording, which is the
//! attacker's command line, not a captured credential.

use std::future::Future;

use axum::{
    body::{Body, Bytes},
    extract::Request,
    middleware::Next,
    http::{header, HeaderValue},
    response::{IntoResponse, Response},
};
use futures::StreamExt;
use serde_json::{Map, Value};

use crate::{canary_values, trust::percent_decode, AppState};
use crate::secrets_boundary::REDACT_MARKER;

tokio::task_local! {
    static ACCOUNTS_ONLY: bool;
}

/// Whether the current request may see usernames only (a viewer).
/// Outside a request scope (worker loops, background tasks) this is false:
/// they compute and store data, they do not show it to anyone.
pub fn accounts_only() -> bool {
    ACCOUNTS_ONLY.try_with(|on| *on).unwrap_or(false)
}

/// Runs `future` (a request's handler) with [`accounts_only`] set to `on`.
pub async fn scope<F: Future>(on: bool, future: F) -> F::Output {
    ACCOUNTS_ONLY.scope(on, future).await
}

/// The most response bytes redacted in one piece. A JSON response above it is
/// refused to a viewer rather than passed through unredacted.
const MAX_REDACT_BYTES: usize = 64 << 20;

/// What a viewer reads instead of a server error's own text.
const UPSTREAM_ERROR: &str = "the backend could not answer this read; the details are in its log";

/// Keys whose value is a credential pair list: their `user / pass` strings
/// keep the account and lose the secret.
pub(crate) const PAIR_LIST_KEYS: &[&str] = &["credentials", "creds", "cred_pairs", "credential_pairs"];

/// Indicator kinds that are a secret, the same two `entity_details` marks
/// `secret: true`.
pub(crate) const SECRET_KINDS: &[&str] = &["credential", "password"];

/// Whether a field name holds a password: `password`, `passwd`, `pass`,
/// `pwd`, and any name ending in `password(s)`, `_pass` or `_pwd`
/// (`canonical_pass`, beelzebub's `Password`, ECS `user.password`). Not
/// `bypass` or `compass`: a bare `pass` suffix needs the underscore.
pub fn is_secret_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    matches!(key.as_str(), "pass" | "passwd" | "pwd")
        || key.ends_with("password")
        || key.ends_with("passwords")
        || key.ends_with("_pass")
        || key.ends_with("_pwd")
        || key.ends_with("_passwd")
}

/// The fields of a canarytoken firing that name the token itself.
pub(crate) const CANARY_ID_KEYS: &[&str] = &["token", "manage_url", "manageUrl", "tokenId", "token_url"];

/// A token id shorter than this is not looked for in other text: upstream's
/// are 25 characters, and a short word would blank unrelated text.
pub(crate) const CANARY_ID_MIN_LEN: usize = 16;

/// Whether an object is a canarytoken firing: the adapter's record
/// (`honeypot.*`), which names its sensor and always carries `token_type`.
fn is_canary_fire(map: &Map<String, Value>) -> bool {
    map.get("sensor").and_then(Value::as_str) == Some("canarytokens")
        || (map.contains_key("token_type") && (map.contains_key("manage_url") || map.contains_key("public_domain")))
}

/// What a viewer reads of a firing's record: that something was hit, when, and
/// from where. Not the token, its type, its note, its names or its links.
pub(crate) const FIRING_KEYS: &[&str] = &["sensor", "src_ip", "src_port", "timestamp"];

/// A firing's one-line text as a viewer reads it (it names the note).
pub(crate) const FIRING_TEXT: &str = "token fired";

/// Cuts a firing down to [`FIRING_KEYS`], and takes the token's id out of what
/// stays. A row about a firing (no record of its own) keeps its columns.
fn strip_canary_ids(map: &mut Map<String, Value>) {
    let ids = canary_ids(map);
    if map.contains_key("token") || map.contains_key("token_type") {
        map.retain(|key, _| FIRING_KEYS.contains(&key.as_str()));
    } else {
        map.retain(|key, _| !CANARY_ID_KEYS.contains(&key.as_str()));
        for key in ["detail", "headline"] {
            if let Some(Value::String(text)) = map.get_mut(key) {
                if !text.is_empty() {
                    *text = FIRING_TEXT.to_string();
                }
            }
        }
    }
    blank_ids(map, &ids);
}

fn canary_ids(fire: &Map<String, Value>) -> Vec<String> {
    ["token", "tokenId"]
        .iter()
        .filter_map(|key| fire.get(*key).and_then(Value::as_str))
        .filter(|id| id.len() >= CANARY_ID_MIN_LEN)
        .map(str::to_ascii_lowercase)
        .collect()
}

fn blank_ids(map: &mut Map<String, Value>, ids: &[String]) {
    for id in ids {
        for value in map.values_mut() {
            blank_text(value, id);
        }
    }
}

/// Replaces `id` (lower case) in every string and key below `value`, whatever
/// case it is written in there (a resolver may ask in mixed case).
fn blank_text(value: &mut Value, id: &str) {
    match value {
        Value::String(text) => {
            if let Some(clean) = without_id(text, id) {
                *text = clean;
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| blank_text(item, id)),
        Value::Object(map) => {
            let named: Vec<String> = map.keys().filter(|key| without_id(key, id).is_some()).cloned().collect();
            for key in named {
                if let (Some(value), Some(clean)) = (map.remove(&key), without_id(&key, id)) {
                    map.insert(clean, value);
                }
            }
            map.values_mut().for_each(|value| blank_text(value, id));
        }
        _ => {}
    }
}

fn without_id(text: &str, id: &str) -> Option<String> {
    // ASCII lower-casing keeps every byte offset.
    let lower = text.to_ascii_lowercase();
    let mut out = String::new();
    let mut from = 0;
    while let Some(at) = lower[from..].find(id) {
        out.push_str(&text[from..from + at]);
        out.push_str(REDACT_MARKER);
        from += at + id.len();
    }
    (from > 0).then(|| out + &text[from..])
}

/// Whether an object is a stored event as a whole (`_source`), wherever in an
/// answer it stands.
fn is_stored_event(map: &Map<String, Value>) -> bool {
    let has = |key: &str| map.get(key).is_some_and(Value::is_object);
    has("honeypot") || (map.contains_key("@timestamp") && has("event"))
}

/// A stored event as a viewer reads it. The decoys' requests lose their
/// credentials (`secrets_boundary::scrub_record`), and a password field says
/// that it is hidden: a raw record with a field missing would read as if the
/// sensor had recorded none.
///
/// This runs on the way out, on every answer, so a route that returns stored
/// documents has nothing to remember.
fn redact_stored_event(map: &mut Map<String, Value>) {
    crate::secrets_boundary::scrub_record(map);
    map.values_mut().for_each(mark_passwords);
}

fn mark_passwords(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if is_secret_key(key) {
                    if !child.is_null() {
                        *child = Value::String(REDACT_MARKER.to_string());
                    }
                } else {
                    mark_passwords(child);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(mark_passwords),
        _ => {}
    }
}

/// Strips every password from a JSON value, in place (layer 2 above).
pub fn strip_secrets(value: &mut Value) {
    match value {
        Value::Object(map) => strip_object(map),
        Value::Array(items) => {
            items.retain(|item| !is_secret_indicator(item));
            for item in items.iter_mut() {
                strip_secrets(item);
            }
        }
        Value::String(text) => {
            if let Some(clean) = redact_login_message(text) {
                *text = clean;
            }
        }
        _ => {}
    }
}

fn strip_object(map: &mut Map<String, Value>) {
    if is_stored_event(map) {
        redact_stored_event(map);
    }
    // A whole document: the ingest pipeline copies the requested address and
    // host name next to the record, and they contain the id too.
    if let Some(fire) = map.get("honeypot").and_then(Value::as_object).filter(|record| is_canary_fire(record)) {
        let ids = canary_ids(fire);
        blank_ids(map, &ids);
    }
    if is_canary_fire(map) {
        strip_canary_ids(map);
    }
    map.retain(|key, value| {
        if is_secret_key(key) {
            // A password field goes; a blank string would still read as "this
            // event had an empty password", which is a claim about the data.
            // The marker is none.
            return value.as_str() == Some(REDACT_MARKER);
        }
        // `kinds: {credential: [...], password: [...]}` (the IOC catalog).
        if SECRET_KINDS.contains(&key.to_ascii_lowercase().as_str()) && (value.is_array() || value.is_object()) {
            return false;
        }
        true
    });
    for (key, value) in map.iter_mut() {
        if PAIR_LIST_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
            redact_pair_list(value);
        }
        strip_secrets(value);
    }
}

/// An indicator object for a secret kind (`{kind: "credential", value:
/// "root:toor"}`, a related-group `{kind: "password", items: [...]}`).
fn is_secret_indicator(item: &Value) -> bool {
    let Some(map) = item.as_object() else {
        return false;
    };
    ["kind", "type"].iter().any(|field| {
        map.get(*field)
            .and_then(Value::as_str)
            .is_some_and(|kind| SECRET_KINDS.contains(&kind.to_ascii_lowercase().as_str()))
    })
}

/// `["root / toor", "root / 1234", "admin"]` -> `["root / [redacted]", "admin"]`:
/// the account half stays, duplicates left by the cut are dropped. A count
/// (`creds: 12` on a campaign) is left alone.
fn redact_pair_list(value: &mut Value) {
    match value {
        Value::String(text) => {
            if let Some(clean) = redact_pair(text) {
                *text = clean;
            }
        }
        Value::Array(items) => {
            let mut seen = std::collections::HashSet::new();
            items.retain_mut(|item| {
                if let Value::String(text) = item {
                    if let Some(clean) = redact_pair(text) {
                        *text = clean;
                    }
                    return seen.insert(text.clone());
                }
                true
            });
        }
        _ => {}
    }
}

fn redact_pair(text: &str) -> Option<String> {
    let (user, pass) = text.split_once(" / ")?;
    (pass != REDACT_MARKER).then(|| format!("{user} / {REDACT_MARKER}"))
}

/// cowrie's own `message`: `login attempt [root/toor] failed` keeps the
/// account. cowrie writes `[%s/%s]`, so everything after the first `/` up to
/// the closing `] ` is the password (an account with a `/` in it over-redacts,
/// never leaks).
pub fn redact_login_message(text: &str) -> Option<String> {
    const OPEN: &str = "login attempt [";
    let start = text.find(OPEN)? + OPEN.len();
    let rest = &text[start..];
    let close = rest.rfind("] ")?;
    let inner = &rest[..close];
    let (user, pass) = inner.split_once('/')?;
    if pass == REDACT_MARKER {
        return None;
    }
    Some(format!("{}{user}/{REDACT_MARKER}{}", &text[..start], &rest[close..]))
}

/// Runs a request whose answer is read without credentials and without
/// canarytokens: the handler knows ([`accounts_only`]), its searches match
/// whole words and values only (`viewer_search`) and its answer is redacted.
pub async fn viewer_answer(state: &AppState, request: Request, next: Next) -> Response {
    let hidden = match canary_values::current(state).await {
        Ok(hidden) => hidden,
        Err(error) => {
            tracing::warn!(%error, "credential view: the canarytoken records could not be read");
            return (axum::http::StatusCode::BAD_GATEWAY, UPSTREAM_ERROR).into_response();
        }
    };
    let asked = canary_values::Asked::new(&percent_decode(&request.uri().to_string().replace('+', " ")));
    let account = request.extensions().get::<crate::trust::VerifiedActor>().map_or("", |actor| actor.subject.as_str()).into();
    let own = canary_values::Request { hidden, asked: asked.into(), account, reason: Default::default() };
    let reason = own.reason.clone();
    let answer = canary_values::scope(own, async { redact_response(scope(true, next.run(request)).await).await }).await;
    match reason.get() {
        Some(reason) if answer.status().is_server_error() => (axum::http::StatusCode::SERVICE_UNAVAILABLE, *reason).into_response(),
        _ => answer,
    }
}

/// Layer 2 for a whole response: JSON bodies are parsed, stripped and
/// re-serialized; a Server-Sent Events stream is redacted event by event as
/// it is sent. Anything else (CSV, PDF, binary) is built from layer-1 data;
/// text and plain bytes among it lose the canarytoken names all the same.
pub async fn redact_response(response: Response) -> Response {
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let canary = canary_values::request();
    if content_type.starts_with("text/event-stream") {
        let (parts, body) = response.into_parts();
        let stream = body.into_data_stream().then(move |chunk| {
            let canary = canary.clone();
            async move {
                let bytes = chunk.map_err(anyhow::Error::from)?;
                canary_values::aside(canary.clone().as_ref(), bytes.len(), move || redact_sse_chunk(&bytes, canary.as_ref())).await
            }
        });
        return Response::from_parts(parts, Body::from_stream(stream));
    }
    if response.status().is_server_error() && !content_type.starts_with("application/json") {
        // A 502's text can quote what Elasticsearch answered (#4192), and an
        // answer is documents. A viewer gets the status without the quote.
        let (mut parts, _) = response.into_parts();
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
        return Response::from_parts(parts, Body::from(UPSTREAM_ERROR));
    }
    let json = content_type.starts_with("application/json");
    if !json && (canary.is_none() || sent_as_it_is(&content_type)) {
        return response;
    }
    if !json && !is_read_as_text(&content_type) {
        tracing::warn!(%content_type, "credential view: a content type that cannot be redacted; refused to a viewer");
        return (axum::http::StatusCode::BAD_GATEWAY, "this content type is not available to this role").into_response();
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_REDACT_BYTES).await else {
        tracing::warn!("credential view: response too large to redact; refused to a viewer");
        return (axum::http::StatusCode::BAD_GATEWAY, "response too large to redact for this role").into_response();
    };
    let read = canary_values::aside(canary.clone().as_ref(), bytes.len(), move || redact_bytes(bytes, json, canary.as_ref())).await;
    let Ok(body) = read else {
        tracing::error!("credential view: an answer could not be redacted; refused to a viewer");
        return (axum::http::StatusCode::BAD_GATEWAY, UPSTREAM_ERROR).into_response();
    };
    parts.headers.remove(header::CONTENT_LENGTH);
    if let Ok(length) = HeaderValue::from_str(&body.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, length);
    }
    Response::from_parts(parts, Body::from(body))
}

fn redact_bytes(bytes: Bytes, json: bool, canary: Option<&canary_values::Request>) -> Bytes {
    let parsed = if json { serde_json::from_slice::<Value>(&bytes).ok() } else { None };
    let Some(mut value) = parsed else {
        // A download, or labelled JSON but not JSON (an error text): nothing
        // structured to strip, and a plain string cannot carry a password field.
        let Some(own) = canary else { return bytes };
        let mut bytes = bytes.to_vec();
        own.hidden.blank_bytes(&mut bytes, &own.asked);
        return bytes.into();
    };
    strip_secrets(&mut value);
    if let Some(own) = canary {
        own.hidden.blank_value(&mut value, &own.asked);
    }
    serde_json::to_vec(&value).unwrap_or_default().into()
}

/// Pictures, video and packed files are sent on as they are.
fn sent_as_it_is(content_type: &str) -> bool {
    const PACKED: &[&str] = &[
        "image/png", "image/jpeg", "image/gif", "image/webp", "video/", "application/pdf", "application/zip", "application/gzip", "application/x-7z-compressed",
        "application/x-rar-compressed", "application/x-ole-storage", "application/vnd.openxmlformats-", "application/vnd.oasis.opendocument.",
    ];
    PACKED.iter().any(|kind| content_type.starts_with(kind))
}

/// Types whose bytes name a thing where they hold its name, so that blanking
/// the bytes hides it. An answer without a type is taken for one of them.
fn is_read_as_text(content_type: &str) -> bool {
    const READ: &[&str] = &["application/octet-stream", "application/x-sh", "application/x-executable", "application/x-msdownload", "application/vnd.tcpdump.pcap"];
    let essence = content_type.split(';').next().unwrap_or("").trim();
    essence.is_empty() || essence.starts_with("text/") || essence.ends_with("json") || essence.ends_with("xml") || READ.contains(&essence)
}

/// One SSE frame: each `data:` line that holds JSON is stripped; other lines
/// (event names, ids, keep-alive comments) pass through.
fn redact_sse_chunk(bytes: &Bytes, canary: Option<&canary_values::Request>) -> Bytes {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return bytes.clone();
    };
    if !text.contains("data:") {
        return bytes.clone();
    }
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let (content, newline) = match line.strip_suffix('\n') {
            Some(content) => (content, "\n"),
            None => (line, ""),
        };
        if let Some(data) = content.strip_prefix("data:") {
            let data = data.strip_prefix(' ').unwrap_or(data);
            if let Ok(mut value) = serde_json::from_str::<Value>(data) {
                strip_secrets(&mut value);
                if let Some(own) = canary {
                    own.hidden.blank_value(&mut value, &own.asked);
                }
                out.push_str("data: ");
                out.push_str(&value.to_string());
                out.push_str(newline);
                continue;
            }
        }
        out.push_str(content);
        out.push_str(newline);
    }
    Bytes::from(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET: &str = "Sentinel-Pa55";

    fn cowrie_event() -> Value {
        json!({
            "@timestamp": "2026-12-01T10:00:00Z",
            "event": {"sensor": "cowrie"},
            "user": {"name": "admin", "password": SECRET},
            "honeypot": {
                "eventid": "cowrie.login.failed", "session": "a1b2c3", "username": "admin",
                "password": SECRET, "canonical_user": "admin", "canonical_pass": SECRET,
                "message": format!("login attempt [admin/{SECRET}] failed"),
                "event": {"Password": SECRET, "User": "admin"}
            }
        })
    }

    #[test]
    fn a_raw_event_keeps_its_account_and_loses_every_password() {
        let mut doc = cowrie_event();
        strip_secrets(&mut doc);
        let text = doc.to_string();
        assert!(!text.contains(SECRET), "{text}");
        assert_eq!(doc["honeypot"]["username"], "admin");
        assert_eq!(doc["honeypot"]["canonical_user"], "admin");
        assert_eq!(doc["user"]["name"], "admin");
        assert_eq!(doc["honeypot"]["session"], "a1b2c3", "a session id is not a secret");
        assert_eq!(doc["honeypot"]["message"], "login attempt [admin/[redacted]] failed");
    }

    #[test]
    fn a_canarytoken_firing_stays_an_event_and_loses_what_it_was() {
        const ID: &str = "exampletoken0123456789abc";
        let mut doc = json!({
            "event": {"sensor": "canarytokens"},
            "honeypot": {
                "sensor": "canarytokens", "token": ID, "token_type": "ms_word", "channel": "HTTP",
                "memo": "payroll share", "src_ip": "192.0.2.7", "timestamp": "2026-12-14T05:20:37Z",
                "manage_url": format!("http://canary.example/manage?token={ID}&auth=0a1b2c"),
                "public_domain": "canary.example",
                "src_data": {"useragent": "ms-office", "host": format!("{}.canary.example", ID.to_uppercase())},
                "additional_data": {"request_args": {ID: ["1"]}, "location": format!("http://canary.example/{ID}/x.gif")}
            }
        });
        strip_secrets(&mut doc);
        let text = doc.to_string();
        assert!(!text.to_ascii_lowercase().contains(ID), "{text}");
        for hidden in ["0a1b2c", "payroll", "ms_word", "canary.example", "ms-office"] {
            assert!(!text.contains(hidden), "{hidden}: {text}");
        }
        assert_eq!(doc["honeypot"], json!({"sensor": "canarytokens", "src_ip": "192.0.2.7", "timestamp": "2026-12-14T05:20:37Z"}));
    }

    #[test]
    fn a_token_field_of_another_sensor_is_not_a_canarytoken() {
        let mut doc = json!({"honeypot": {"sensor": "api-honeypot", "token": "exampletoken0123456789abc", "path": "/v1"}});
        let before = doc.clone();
        strip_secrets(&mut doc);
        assert_eq!(doc, before);
    }

    #[test]
    fn credential_pair_lists_keep_the_account_half() {
        let mut doc = json!({
            "credentials": ["root / toor", "root / 1234", "admin / admin", "guest"],
            "signals": {"creds": ["ubnt / ubnt"]},
            "creds": 12
        });
        strip_secrets(&mut doc);
        assert_eq!(doc["credentials"], json!(["root / [redacted]", "admin / [redacted]", "guest"]));
        assert_eq!(doc["signals"]["creds"], json!(["ubnt / [redacted]"]));
        assert_eq!(doc["creds"], 12, "a count is not a pair");
    }

    #[test]
    fn secret_indicators_are_dropped_and_username_indicators_kept() {
        let mut doc = json!({
            "kinds": {
                "credential": [{"kind": "credential", "value": "root:toor"}],
                "password": [{"kind": "password", "value": "toor"}],
                "username": [{"kind": "username", "value": "root"}]
            },
            "groups": [
                {"kind": "credential", "label": "Credentials", "items": [{"id": "ioc:credential:root:toor"}]},
                {"kind": "source", "label": "Sources", "items": [{"id": "ip:192.0.2.1"}]}
            ],
            "results": [{"type": "password", "value": "toor"}, {"type": "ip", "value": "192.0.2.1"}]
        });
        strip_secrets(&mut doc);
        let text = doc.to_string();
        assert!(!text.contains("toor"), "{text}");
        assert_eq!(doc["kinds"]["username"][0]["value"], "root");
        assert_eq!(doc["groups"].as_array().unwrap().len(), 1);
        assert_eq!(doc["results"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn names_that_merely_contain_pass_are_kept() {
        let mut doc = json!({"bypass": 1, "compass": "n", "passive_dns": ["x"], "passed": true, "pass_rate": 0.5});
        let before = doc.clone();
        strip_secrets(&mut doc);
        assert_eq!(doc, before);
        assert!(is_secret_key("canonical_pass") && is_secret_key("Password") && is_secret_key("bait_passwords") && is_secret_key("pwd"));
    }

    #[test]
    fn the_login_message_redaction_leaves_other_text_alone() {
        assert_eq!(redact_login_message("login attempt [root/a/b] succeeded").as_deref(), Some("login attempt [root/[redacted]] succeeded"));
        assert_eq!(redact_login_message("CMD: ls -la"), None);
        assert_eq!(redact_login_message("login attempt [root/[redacted]] failed"), None);
    }

    #[test]
    fn live_feed_frames_are_redacted_line_by_line() {
        let frame = format!("event: events\ndata: {}\n\n: keep-alive\n", json!([cowrie_event()]));
        let out = redact_sse_chunk(&Bytes::from(frame), None);
        let text = std::str::from_utf8(&out).unwrap();
        assert!(!text.contains(SECRET), "{text}");
        assert!(text.starts_with("event: events\ndata: [") && text.ends_with("\n\n: keep-alive\n"), "{text}");
    }

    #[tokio::test]
    async fn a_json_response_is_redacted_and_its_length_rewritten() {
        let response = axum::Json(json!({"rows": [cowrie_event()]})).into_response();
        let response = redact_response(response).await;
        let length: usize = response.headers()[header::CONTENT_LENGTH].to_str().unwrap().parse().unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body.len(), length);
        assert!(!String::from_utf8_lossy(&body).contains(SECRET));
    }

    #[tokio::test]
    async fn a_server_error_text_does_not_quote_elasticsearch_to_a_viewer() {
        let response = (axum::http::StatusCode::BAD_GATEWAY, format!("no id in response: {{\"password\":\"{SECRET}\"}}")).into_response();
        let response = redact_response(response).await;
        assert_eq!(response.status(), axum::http::StatusCode::BAD_GATEWAY);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&body[..], UPSTREAM_ERROR.as_bytes());
    }

    #[tokio::test]
    async fn a_csv_or_text_response_is_left_to_layer_one() {
        let response = ([(header::CONTENT_TYPE, "text/csv")], "a,b\n1,2\n").into_response();
        let body = axum::body::to_bytes(redact_response(response).await.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&body[..], b"a,b\n1,2\n");
    }

    /// Any type that can be read as text is blanked, whatever it is called, and
    /// one that is not known is not sent to a viewer.
    #[tokio::test]
    async fn a_viewer_is_sent_no_text_under_another_type() {
        const ID: &str = "exampletoken0123456789abc";
        let hidden = crate::canary_values::Hidden::new([ID.to_string()].into(), Default::default());
        let own = crate::canary_values::Request { hidden: std::sync::Arc::new(hidden), asked: Default::default(), account: "".into(), reason: Default::default() };
        for (kind, sent) in [
            ("application/x-asciicast+json", true), ("application/x-ndjson", true), ("image/svg+xml", true), ("application/x-sh", true), ("", true),
            ("application/x-something-new", false),
        ] {
            let response = ([(header::CONTENT_TYPE, kind)], format!("see /x/{ID}\n")).into_response();
            let answer = crate::canary_values::scope(own.clone(), redact_response(response)).await;
            assert_eq!(answer.status().is_success(), sent, "{kind}");
            let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await.unwrap();
            assert!(!String::from_utf8_lossy(&body).contains(ID), "{kind}: {body:?}");
        }
        let picture = ([(header::CONTENT_TYPE, "image/png")], ID).into_response();
        let answer = crate::canary_values::scope(own, redact_response(picture)).await;
        assert_eq!(axum::body::to_bytes(answer.into_body(), usize::MAX).await.unwrap(), ID.as_bytes(), "a picture is sent as it is");
    }

    #[test]
    fn a_firing_s_id_goes_from_the_whole_document() {
        let id = "abcdefghij0123456789klmno";
        let mut doc = json!({
            "event": {"sensor": "canarytokens"},
            "url": {"path": format!("/images/{id}/index.html"), "domain": format!("{}.canary.test", id.to_uppercase())},
            "source": {"ip": "192.0.2.7"},
            "honeypot": {"sensor": "canarytokens", "token": id, "token_type": "web", "manage_url": format!("https://canary.test/manage?token={id}"),
                "memo": "file server", "request": format!("GET /images/{id}/index.html")},
        });
        strip_secrets(&mut doc);
        assert!(!doc.to_string().to_lowercase().contains(id), "{doc}");
        assert_eq!(doc["url"]["path"], "/images/[redacted]/index.html");
        assert_eq!((doc["honeypot"].get("memo"), doc["source"]["ip"].as_str()), (None, Some("192.0.2.7")));
        // Another sensor's document keeps every text.
        let mut other = json!({"honeypot": {"sensor": "cowrie", "token": id}, "url": {"path": format!("/{id}")}});
        let before = other.clone();
        strip_secrets(&mut other);
        assert_eq!(other, before);
    }

    #[tokio::test]
    async fn the_scope_is_visible_inside_and_not_outside() {
        assert!(!accounts_only());
        assert!(scope(true, async { accounts_only() }).await);
        assert!(!scope(false, async { accounts_only() }).await);
        assert!(!accounts_only());
    }
}
