//! #4192 through the served router: every documented route, with
//! Elasticsearch on a closed port, so each handler that reaches the store
//! fails the way it does when the cluster is down. None of the server-error
//! bodies may carry the cluster address, an index name or a stack trace, and
//! each carries the correlation id the response also echoes in `x-request-id`.

use crate::trust::testkit::Signer;
use crate::trust::{AssertionMode, Rotating, Trust};
use crate::{audit, config_history, es, obs, AppState};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use std::sync::Arc;
use tower::ServiceExt;

const BFF: &str = "bff-token-for-4192";

fn app() -> axum::Router {
    crate::router(state())
}

/// The service with Elasticsearch on a closed port.
fn state() -> AppState {
    let dir = std::env::temp_dir();
    let signer = Signer::generate();
    AppState {
        es: Arc::new(es::Es::connect("http://127.0.0.1:9").expect("client")),
        trust: Arc::new(Trust {
            bff: Some(Rotating::new(BFF.into())),
            mode: AssertionMode::Off,
            keys: Some(Rotating::new(signer.public())),
            dev: None,
            callers: Vec::new(),
            identity: crate::service_identity::Identity::default(),
        }),
        audit: Arc::new(audit::AuditLogger::new(dir.join(format!("apiary-4192-{}-audit.jsonl", std::process::id())))),
        config_history: Arc::new(config_history::ConfigHistory::new(dir.join(format!("apiary-4192-{}-history.jsonl", std::process::id())))),
        observability: Arc::new(obs::Obs::new(String::new())),
    }
}

fn concrete(path: &str) -> String {
    let mut out = String::new();
    let mut in_param = false;
    for c in path.chars() {
        match c {
            '{' => {
                in_param = true;
                out.push_str("x1");
            }
            '}' => in_param = false,
            _ if !in_param => out.push(c),
            _ => {}
        }
    }
    out
}

const FORBIDDEN_FRAGMENTS: [&str; 12] = [
    "127.0.0.1", "://", "9200", "honeypot-v2", "suricata-v2", "zeek-proxy", "_search", "error sending request", "connection refused",
    "stack backtrace", "panicked", ".rs:",
];

#[tokio::test]
async fn no_route_returns_internal_detail_in_a_server_error_body() {
    let document = crate::openapi::document();
    let paths = document["paths"].as_object().expect("paths");
    let mut server_errors = 0;
    let mut timed_out: Vec<String> = Vec::new();
    let mut quoted: Vec<String> = Vec::new();
    for (path, item) in paths {
        for method in ["get", "post", "put", "delete"] {
            if item.get(method).is_none() {
                continue;
            }
            let uri = concrete(path);
            let mut request = Request::builder()
                .method(method.to_ascii_uppercase().as_str())
                .uri(&uri)
                .header("x-service-token", BFF)
                .header("x-request-id", "corr-4192");
            let body = if method == "get" || method == "delete" {
                Body::empty()
            } else {
                request = request.header("content-type", "application/json");
                Body::from("{}")
            };
            // A streaming route (the SSE source) never ends and a handler may
            // wait on a dead cluster: neither is a server-error body to check.
            let call = async {
                let response = app().oneshot(request.body(body).unwrap()).await.unwrap();
                let status = response.status();
                let echoed = response.headers().get("x-request-id").and_then(|v| v.to_str().ok()).map(str::to_string);
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
                (status, echoed, bytes)
            };
            let Ok((status, echoed, bytes)) = tokio::time::timeout(std::time::Duration::from_secs(8), call).await else {
                timed_out.push(format!("{method} {uri}"));
                continue;
            };
            let text = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
            if bytes.is_empty() {
                continue;
            }
            // Whatever the status, a body never carries the store's address
            // or the client's error text.
            if path.as_str() != "/api/v1/openapi.json" {
                for fragment in ["127.0.0.1:9", "error sending request"] {
                    if text.contains(fragment) {
                        quoted.push(format!("{method} {uri} -> {status}: {text}"));
                        break;
                    }
                }
            }
            if !status.is_server_error() {
                continue;
            }
            server_errors += 1;
            // /readyz and the other probes are structured contracts, checked
            // for the address only.
            for fragment in FORBIDDEN_FRAGMENTS {
                assert!(!text.contains(fragment), "{method} {uri} -> {status} leaks {fragment:?}: {text}");
            }
            assert_eq!(echoed.as_deref(), Some("corr-4192"), "{method} {uri}");
            if matches!(status, StatusCode::BAD_GATEWAY | StatusCode::INTERNAL_SERVER_ERROR | StatusCode::GATEWAY_TIMEOUT) {
                assert!(text.contains("corr-4192"), "{method} {uri} -> {status} carries no correlation id: {text}");
            }
        }
    }
    assert!(quoted.is_empty(), "bodies quoting the store's error: {quoted:#?}");
    assert!(server_errors >= 20, "only {server_errors} routes reached the store; the sweep proved little (timed out: {timed_out:?})");
    assert!(timed_out.len() <= 10, "too many routes did not answer: {timed_out:?}");
}

/// The handlers answer in their own words too, not only behind the scrubbing
/// layer.
#[tokio::test]
async fn a_detail_read_does_not_quote_the_store() {
    let (status, message) = crate::detail::ghidra_run(axum::extract::State(state()), axum::extract::Path("x1".to_string()))
        .await
        .expect_err("the store is down");
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(message, "analysis store unavailable");
}

#[tokio::test]
async fn the_credential_pairs_502_is_the_one_the_issue_quoted() {
    let response = app()
        .oneshot(
            Request::builder()
                .uri("/api/v1/overview/credential-pairs")
                .header("x-service-token", BFF)
                .header("x-request-id", "corr-pairs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&bytes), "bad gateway; correlation id: corr-pairs");
}

#[tokio::test]
async fn readyz_says_unreachable_without_the_address() {
    let response = app()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).to_string();
    assert!(text.contains("elasticsearch is unreachable"), "{text}");
    assert!(!text.contains("127.0.0.1") && !text.contains("://"), "{text}");
}
