//! Pause the first conditional cleanup write while real preference handlers
//! change the document. Sequence numbers deliberately differ from revisions.
use super::sweep_inactive;
use crate::{audit, config_history, es, obs, preferences, trust, AppState};
use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{Method, StatusCode},
    Json, Router,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

#[derive(Default)]
struct Store {
    doc: Mutex<Value>,
    writes: std::sync::atomic::AtomicUsize,
    paused: Notify,
    resume: Notify,
    refuse: bool,
}

async fn answer(
    State(store): State<Arc<Store>>,
    method: Method,
    Query(params): Query<std::collections::HashMap<String, String>>,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    if method == Method::GET {
        let doc = store.doc.lock().unwrap();
        if doc.is_null() {
            return (StatusCode::NOT_FOUND, Json(json!({"found":false})));
        }
        return (
            StatusCode::OK,
            Json(
                json!({"_source":*doc,"_seq_no":doc["revision"].as_u64().unwrap()+100,"_primary_term":7}),
            ),
        );
    }
    let attempt = store
        .writes
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if attempt == 0 && !store.refuse {
        store.paused.notify_one();
        store.resume.notified().await;
    }
    let mut doc = store.doc.lock().unwrap();
    let seq = doc["revision"].as_u64().unwrap() + 100;
    if store.refuse || params["if_seq_no"] != seq.to_string() || params["if_primary_term"] != "7" {
        return (StatusCode::CONFLICT, Json(json!({})));
    }
    *doc = serde_json::from_slice(&body).unwrap();
    (StatusCode::OK, Json(json!({})))
}

async fn fixture(refuse: bool) -> (AppState, Arc<Store>, std::path::PathBuf) {
    let old = "2000-01-01T00:00:00Z";
    let store = Arc::new(Store {
        refuse,
        doc: Mutex::new(json!({"revision":5,"payload":{"users":[
            {"subject":"alice","last_seen_at":old,"preferences":{"theme":"dark"}},
            {"subject":"gone","last_seen_at":old,"last_username":"stale"},
            {"subject":"missing"},
            {"subject":"invalid","last_seen_at":"?"},
            {"subject":"boundary","last_seen_at":"2020-01-01T00:00:00Z"},
            {"subject":"reader","last_seen_at":old,"preferences_updated_at":old}
        ]}})),
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/dashboard-users-v1/_doc/users", axum::routing::any(answer))
        .with_state(store.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let log = std::env::temp_dir().join(format!(
        "retention-{}-{}.jsonl",
        std::process::id(),
        addr.port()
    ));
    let state = AppState {
        es: Arc::new(es::Es::connect(&format!("http://{addr}")).unwrap()),
        trust: Arc::new(trust::Trust::bff_only(None)),
        audit: Arc::new(audit::AuditLogger::new(&log)),
        config_history: Arc::new(config_history::ConfigHistory::new(
            log.with_extension("history"),
        )),
        observability: Arc::new(obs::Obs::new(String::new())),
    };
    (state, store, log)
}

#[tokio::test]
async fn retries_recheck_eligibility_and_audit_only_committed_removals() {
    for second_sweep in [false, true] {
        let (state, store, log) = fixture(false).await;
        let cutoff = "2020-01-01T00:00:00Z".parse().unwrap();
        let other = state.clone();
        let first = tokio::spawn(async move { sweep_inactive(&other, cutoff).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), store.paused.notified())
            .await
            .unwrap();
        let body =
            serde_json::from_value(json!({"subject":"alice","patch":{"theme":"light"}})).unwrap();
        let _ = preferences::put(State(state.clone()), trust::ActorBinding::off(), Json(body))
            .await
            .unwrap();
        for subject in ["new", "reader", "reader"] {
            let query = serde_json::from_value(json!({"subject":subject})).unwrap();
            let _ = preferences::get(
                State(state.clone()),
                trust::ActorBinding::off(),
                Query(query),
            )
            .await
            .unwrap();
        }
        if second_sweep {
            sweep_inactive(&state, cutoff).await;
        }
        store.resume.notify_one();
        first.await.unwrap();
        sweep_inactive(&state, cutoff).await;
        assert_eq!(store.writes.load(std::sync::atomic::Ordering::SeqCst), 5);
        let doc = store.doc.lock().unwrap();
        assert_eq!(doc["revision"], 9);
        let users = doc["payload"]["users"].as_array().unwrap();
        assert_eq!(
            users
                .iter()
                .map(|u| u["subject"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["alice", "missing", "invalid", "boundary", "reader", "new"]
        );
        assert_eq!(users[0]["preferences"]["theme"], "light");
        assert_eq!(users[0]["preferences_revision"], 1);
        assert_eq!(users[0]["last_seen_at"], users[0]["preferences_updated_at"]);
        assert_eq!(users[4]["preferences_updated_at"], "2000-01-01T00:00:00Z");
        let text = std::fs::read_to_string(&log).unwrap();
        let events: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .filter(|v: &Value| v["action"] == "users.retention")
            .collect();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["fields"], json!(["gone", "stale"]));
        std::fs::remove_file(log).unwrap();
    }
}

#[tokio::test]
async fn conflict_exhaustion_emits_no_removals() {
    let (state, store, log) = fixture(true).await;
    sweep_inactive(&state, chrono::Utc::now()).await;
    assert_eq!(store.writes.load(std::sync::atomic::Ordering::SeqCst), 5);
    assert_eq!(store.doc.lock().unwrap()["revision"], 5);
    assert!(!log.exists());
}

#[tokio::test]
async fn missing_singleton_is_never_bootstrapped_by_cleanup() {
    let (state, store, log) = fixture(false).await;
    *store.doc.lock().unwrap() = Value::Null;
    sweep_inactive(&state, chrono::Utc::now()).await;
    assert_eq!(store.writes.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(!log.exists());
}

#[tokio::test]
async fn reset_counts_as_an_edit_but_formatting_does_not_refresh_activity() {
    let (state, store, log) = fixture(false).await;
    let _ = preferences::caller_preferences(&state, Some("alice")).await;
    assert_eq!(store.writes.load(std::sync::atomic::Ordering::SeqCst), 0);
    store.resume.notify_one();
    let body = serde_json::from_value(json!({"subject":"alice"})).unwrap();
    let _ = preferences::reset(State(state), trust::ActorBinding::off(), Json(body))
        .await
        .unwrap();
    let doc = store.doc.lock().unwrap();
    let user = &doc["payload"]["users"][0];
    assert!(user["preferences_updated_at"].is_string());
    assert_eq!(user["last_seen_at"], user["preferences_updated_at"]);
    assert_eq!(user["preferences_revision"], 1);
    std::fs::remove_file(log).unwrap();
}
