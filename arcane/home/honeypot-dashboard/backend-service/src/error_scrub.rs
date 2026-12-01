//! Server-error bodies carry a correlation id, never internal detail (#4192).
//!
//! Many handlers turned a store failure into `(BAD_GATEWAY, error.to_string())`,
//! and the text of an Elasticsearch client error is the request URL, the index
//! list and the shard detail. #3984 closed that for the preferences and generic
//! store routes by hand; a hand-written fix per call site is the pattern that
//! kept leaking, so this is the backstop for every route: [`scrub_response`]
//! runs inside the observability wrapper ([`crate::obs::observe`]) for the API
//! router and the worker router alike.
//!
//! - `500`, `502` and `504` bodies are replaced unconditionally. Their text is
//!   an unvetted `error.to_string()` by construction.
//! - A `503` is mostly an intentional operator message ("not configured",
//!   "retry shortly") the dashboard shows as it is, so it is replaced only when
//!   it looks like it carries internal detail ([`leaks_internal_detail`]).
//!   The public probes (`/livez`, `/healthz`, `/readyz`, `/metrics`) are exempt:
//!   their body is a structured contract for the deploy verifier.
//!
//! The original text goes to the server log under the correlation id, which is
//! the request id [`crate::obs::observe`] already echoes in `x-request-id`, so
//! a caller quoting the id lets an operator find the detail.
use std::sync::OnceLock;

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use regex::Regex;
use serde_json::json;

/// Largest error body read for logging. Larger bodies are withheld whole and
/// logged as truncated.
const MAX_BODY_READ: usize = 256 * 1024;
/// Longest piece of the original text written to the log.
const MAX_LOGGED_DETAIL: usize = 4096;

const PUBLIC_PROBES: [&str; 4] = ["/livez", "/healthz", "/readyz", "/metrics"];

/// Whether `status` is one whose body is withheld without looking at it.
fn always_scrubbed(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR | StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT
    )
}

fn leak_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(
            r"(?ix)
            ://                                           # any URL
            | \b\d{1,3}(?:\.\d{1,3}){3}\b                  # IPv4 literal
            | \b[a-z0-9][a-z0-9_]*(?:-[a-z0-9_*]+)*-v\d+\b # versioned index family
            | \b(?:honeypot|suricata|zeek|huginn)-[a-z0-9*_-]+  # index family prefix
            | /_(?:search|doc|bulk|count|cat|cluster|mapping|update_by_query|delete_by_query)\b
            | \b[a-z0-9-]+\.(?:internal|local|lan|svc|cluster\.local)\b
            | \bhp-[a-z0-9-]+                              # compose container names
            | error\ sending\ request | connection\ refused | dns\ error | tcp\ connect | tls\ handshake
            | stack\ backtrace | panicked\ at | \.rs:\d+ | \bat\ [A-Za-z_][\w]*::
            | /(?:var|opt|etc|home|run|srv|usr|proc|mnt)/
            ",
        )
        .expect("leak pattern compiles")
    })
}

/// Whether an error text looks like it carries an internal URL, host, address,
/// index name, file path or stack trace.
pub fn leaks_internal_detail(text: &str) -> bool {
    leak_pattern().is_match(text)
}

fn is_probe(path: &str) -> bool {
    PUBLIC_PROBES.contains(&path)
}

fn truncated(text: &str) -> String {
    if text.len() <= MAX_LOGGED_DETAIL {
        return text.to_string();
    }
    let mut end = MAX_LOGGED_DETAIL;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}... [{} bytes total]", &text[..end], text.len())
}

fn is_json(response: &Response) -> bool {
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_ascii_lowercase().contains("json"))
        .unwrap_or(false)
}

/// What a caller sees instead of the original body: the status reason and the
/// correlation id, as JSON where the original was JSON and as text otherwise.
fn replacement(status: StatusCode, json_body: bool, correlation_id: &str) -> Response {
    let reason = status.canonical_reason().unwrap_or("server error").to_ascii_lowercase();
    let mut response = if json_body {
        let mut response = Response::new(Body::from(json!({"error": reason, "correlation_id": correlation_id}).to_string()));
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response
    } else {
        let mut response = Response::new(Body::from(format!("{reason}; correlation id: {correlation_id}")));
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
        response
    };
    *response.status_mut() = status;
    response
}

/// Replaces a server-error body with a correlation id and logs the original.
/// Anything that is not a server error, and an empty body, passes untouched.
pub async fn scrub_response(response: Response, path: &str, correlation_id: &str) -> Response {
    let status = response.status();
    if !status.is_server_error() {
        return response;
    }
    let json_body = is_json(&response);
    let (parts, body) = response.into_parts();
    let (bytes, oversized) = match to_bytes(body, MAX_BODY_READ).await {
        Ok(bytes) => (bytes, false),
        Err(_) => (axum::body::Bytes::new(), true),
    };
    if bytes.is_empty() && !oversized {
        return Response::from_parts(parts, Body::empty());
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let withhold = oversized
        || always_scrubbed(status)
        || (!is_probe(path) && leaks_internal_detail(&text));
    if !withhold {
        return Response::from_parts(parts, Body::from(bytes));
    }
    tracing::error!(
        correlation_id = %correlation_id,
        status = status.as_u16(),
        path = %path,
        detail = %if oversized { "[body over the read limit, withheld]".to_string() } else { truncated(&text) },
        "server error body withheld from the caller"
    );
    let mut out = replacement(status, json_body, correlation_id);
    // Keep the headers a handler set on purpose (retry-after, request id,
    // extensions are dropped) except the ones describing the old body.
    for (name, value) in parts.headers.iter() {
        if name != header::CONTENT_TYPE && name != header::CONTENT_LENGTH && name != header::CONTENT_ENCODING {
            out.headers_mut().append(name.clone(), value.clone());
        }
    }
    *out.extensions_mut() = parts.extensions;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;

    async fn body_text(response: Response) -> String {
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    const ES_ERROR: &str = "error sending request for url (http://elasticsearch:9200/honeypot-v2-*,suricata-v2-*/_search?ignore_unavailable=true)";

    #[tokio::test]
    async fn a_502_text_body_is_replaced_by_the_correlation_id() {
        let response = (StatusCode::BAD_GATEWAY, ES_ERROR.to_string()).into_response();
        let out = scrub_response(response, "/api/v1/sessions/abc", "req-123").await;
        assert_eq!(out.status(), StatusCode::BAD_GATEWAY);
        let text = body_text(out).await;
        assert_eq!(text, "bad gateway; correlation id: req-123");
        assert!(!text.contains("elasticsearch") && !text.contains("honeypot") && !text.contains("http"));
    }

    #[tokio::test]
    async fn a_502_json_body_stays_json_and_loses_its_detail() {
        let response = (
            StatusCode::BAD_GATEWAY,
            axum::Json(json!({"available": false, "reason": ES_ERROR})),
        )
            .into_response();
        let out = scrub_response(response, "/api/v1/reporter-stats", "req-9").await;
        assert_eq!(out.headers()[header::CONTENT_TYPE], "application/json");
        let value: serde_json::Value = serde_json::from_str(&body_text(out).await).unwrap();
        assert_eq!(value, json!({"error": "bad gateway", "correlation_id": "req-9"}));
    }

    #[tokio::test]
    async fn every_unvetted_server_error_status_is_scrubbed() {
        for status in [StatusCode::INTERNAL_SERVER_ERROR, StatusCode::BAD_GATEWAY, StatusCode::GATEWAY_TIMEOUT] {
            let out = scrub_response((status, "stack backtrace: /opt/stacks/x.rs:12").into_response(), "/api/v1/x", "id-1").await;
            assert_eq!(out.status(), status);
            assert!(body_text(out).await.ends_with("correlation id: id-1"));
        }
    }

    #[tokio::test]
    async fn an_intentional_503_message_passes_but_a_leaky_one_does_not() {
        let kept = scrub_response(
            (StatusCode::SERVICE_UNAVAILABLE, "credential rotation is not configured on this host").into_response(),
            "/api/v1/credentials/rotate",
            "id-2",
        )
        .await;
        assert_eq!(body_text(kept).await, "credential rotation is not configured on this host");
        let scrubbed = scrub_response(
            (StatusCode::SERVICE_UNAVAILABLE, format!("probe failed: {ES_ERROR}")).into_response(),
            "/api/v1/x",
            "id-3",
        )
        .await;
        assert_eq!(body_text(scrubbed).await, "service unavailable; correlation id: id-3");
    }

    #[tokio::test]
    async fn the_public_probes_keep_their_structured_503_body() {
        let body = r#"{"ready":false,"cluster":"red","write_blocked":["honeypot-v2-2026.12.01"]}"#;
        let out = scrub_response((StatusCode::SERVICE_UNAVAILABLE, body).into_response(), "/readyz", "id-4").await;
        assert_eq!(body_text(out).await, body);
    }

    #[tokio::test]
    async fn successes_and_client_errors_pass_untouched() {
        for status in [StatusCode::OK, StatusCode::BAD_REQUEST, StatusCode::NOT_FOUND, StatusCode::GONE] {
            let out = scrub_response((status, "cursor expired").into_response(), "/api/v1/x", "id-5").await;
            assert_eq!(out.status(), status);
            assert_eq!(body_text(out).await, "cursor expired");
        }
    }

    #[tokio::test]
    async fn an_empty_server_error_body_stays_empty() {
        let out = scrub_response(StatusCode::BAD_GATEWAY.into_response(), "/api/v1/x", "id-6").await;
        assert_eq!(out.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(body_text(out).await, "");
    }

    #[tokio::test]
    async fn headers_set_on_purpose_survive_and_the_old_length_does_not() {
        let mut response = (StatusCode::BAD_GATEWAY, ES_ERROR.to_string()).into_response();
        response.headers_mut().insert("retry-after", HeaderValue::from_static("5"));
        response.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from_static("999"));
        let out = scrub_response(response, "/api/v1/x", "id-7").await;
        assert_eq!(out.headers()["retry-after"], "5");
        assert!(out.headers().get(header::CONTENT_LENGTH).is_none());
    }

    #[test]
    fn the_leak_detector_names_the_shapes_that_leaked() {
        for leaky in [
            ES_ERROR,
            "index [honeypot-v2-2026.12.01] blocked",
            "connect to 10.8.0.2:9243 failed",
            "elasticsearch.internal refused",
            "at apiary_backend::es::search",
            "/opt/stacks/apiary/x failed",
            "hp-elasticsearch down",
        ] {
            assert!(leaks_internal_detail(leaky), "{leaky}");
        }
        for fine in [
            "not configured",
            "another artifact download is being assembled; retry shortly",
            "the cowrie sandbox is not configured on this host",
            "credential rotation is not configured on this host",
        ] {
            assert!(!leaks_internal_detail(fine), "{fine}");
        }
    }
}
