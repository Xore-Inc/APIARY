//! The per-account limits through the served router, and the account's share
//! of the run store against a stand-in Elasticsearch.

use crate::caller_limits::{self, Kind, PER_WINDOW};
use crate::trust::testkit::Signer;
use crate::trust::{AssertionMode, Rotating, Trust};
use crate::{audit, config_history, es, obs, AppState};
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

const BFF: &str = "bff-token-for-limits";

pub(crate) fn state(es_url: &str) -> AppState {
    let dir = std::env::temp_dir();
    let signer = Signer::generate();
    AppState {
        es: Arc::new(es::Es::connect(es_url).expect("client")),
        trust: Arc::new(Trust {
            bff: Some(Rotating::new(BFF.into())),
            mode: AssertionMode::Off,
            keys: Some(Rotating::new(signer.public())),
            dev: None,
            callers: Vec::new(),
            identity: crate::service_identity::Identity::default(),
        }),
        audit: Arc::new(audit::AuditLogger::new(dir.join(format!("apiary-limits-{}-audit.jsonl", std::process::id())))),
        config_history: Arc::new(config_history::ConfigHistory::new(dir.join(format!("apiary-limits-{}-history.jsonl", std::process::id())))),
        observability: Arc::new(obs::Obs::new(String::new())),
    }
}

async fn post(es_url: &str, path: &str, actor: &str, body: Value) -> (StatusCode, Option<String>, String) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("x-service-token", BFF)
        .header("x-actor-username", actor)
        .header("x-actor-role", "admin")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = crate::router(state(es_url)).oneshot(request).await.unwrap();
    let status = response.status();
    let retry_after = response.headers().get(header::RETRY_AFTER).and_then(|v| v.to_str().ok()).map(str::to_string);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, retry_after, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn an_account_at_its_limit_is_told_when_it_works_again() {
    let hash = "c".repeat(64);
    for (kind, path, body) in [
        (Kind::Run, "/api/v1/workbench/runs", json!({"payload_sha256": hash, "analyzers": []})),
        (Kind::GhidraSubmit, "/api/v1/ghidra/submit", json!({"hash": hash})),
        (Kind::SandboxSubmit, "/api/v1/sandbox/submit", json!({"hash": hash})),
        (Kind::GithubSubmit, "/api/v1/github-analysis/submit", json!({"hash": hash, "confirm": "publish", "actor_username": "limited-user", "actor_subject": "s"})),
    ] {
        let actor = "limited-user";
        for _ in 0..PER_WINDOW {
            caller_limits::take(kind, actor).expect("within the limit");
        }
        let (status, retry_after, text) = post("http://127.0.0.1:9", path, actor, body.clone()).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{path}: {text}");
        let seconds: u64 = retry_after.expect("retry-after").parse().unwrap();
        assert!((1..=600).contains(&seconds), "{path}: {seconds}");
        assert!(text.contains("try again in"), "{path}: {text}");
        // Another account is not held up by this one.
        let mut body = body;
        if body["actor_username"].is_string() {
            body["actor_username"] = json!("someone-else");
        }
        let (status, _, text) = post("http://127.0.0.1:9", path, "someone-else", body).await;
        assert_ne!(status, StatusCode::TOO_MANY_REQUESTS, "{path}: {text}");
    }
}

/// An Elasticsearch that holds `retained` runs for one owner, all archived,
/// and `total` runs altogether.
pub(crate) async fn store(retained: u64, total: usize) -> String {
    let answer = move |body: String| async move {
        let body: Value = serde_json::from_str(&body).unwrap_or_default();
        let hits = if body["size"] == 10000 { vec![json!({}); total] } else { Vec::new() };
        let filtered = body.to_string().contains("must_not");
        // The count without archived runs sees none of this owner's.
        let value = if body["query"]["bool"]["filter"][0]["term"]["owner"].is_string() && !filtered { retained } else { 0 };
        axum::Json(json!({"hits": {"total": {"value": value}, "hits": hits}, "_shards": {"failed": 0}}))
    };
    let app = axum::Router::new()
        .route("/{index}/_search", axum::routing::post(answer))
        .fallback(|| async { (StatusCode::NOT_FOUND, axum::Json(json!({"found": false}))) });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}
