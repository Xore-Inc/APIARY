//! Realtime document reads, create-only artifacts and conditional writes
//! against an in-memory Elasticsearch stand-in.
use super::run_occurrence;
use crate::{audit, config_history, es, obs, reports_store::*, trust, AppState};
use axum::{
    body::Bytes,
    extract::State,
    http::{Method, StatusCode, Uri},
    Json, Router,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Store {
    definitions: Value,
    artifacts: std::collections::HashMap<String, Value>,
    fail_checkpoint: bool,
    edit_sibling: bool,
}

async fn answer(
    State(store): State<Arc<Mutex<Store>>>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let mut store = store.lock().unwrap();
    let query = uri.query().unwrap_or_default();
    let ok = (StatusCode::OK, Json(json!({})));
    let conflict = (StatusCode::CONFLICT, Json(json!({})));
    if uri.path().ends_with("/_search") {
        return (StatusCode::OK, Json(json!({"hits":{"hits":[]}})));
    }
    if uri.path().starts_with(&format!("/{DEFINITIONS_INDEX}/")) {
        let version = store.definitions["revision"].as_u64().unwrap();
        if method == Method::GET {
            return (
                StatusCode::OK,
                Json(json!({"_source":store.definitions,"_seq_no":version,"_primary_term":1})),
            );
        }
        if store.fail_checkpoint {
            return (StatusCode::SERVICE_UNAVAILABLE, Json(Value::Null));
        }
        if std::mem::take(&mut store.edit_sibling) {
            store.definitions["payload"]["definitions"][1]["name"] = json!("edited");
            store.definitions["revision"] = json!(version + 1);
            return conflict;
        }
        if query != format!("if_seq_no={version}&if_primary_term=1") {
            return conflict;
        }
        store.definitions = serde_json::from_slice(&body).unwrap();
        return ok;
    }
    let id = uri.path().rsplit('/').next().unwrap();
    if method == Method::GET {
        return match store.artifacts.get(id) {
            Some(doc) => (StatusCode::OK, Json(json!({"_source":doc}))),
            None => (StatusCode::NOT_FOUND, Json(Value::Null)),
        };
    }
    if store.artifacts.contains_key(id) && query.contains("op_type=create") {
        return conflict;
    }
    store
        .artifacts
        .insert(id.into(), serde_json::from_slice(&body).unwrap());
    ok
}

async fn fixture() -> (AppState, Arc<Mutex<Store>>, ReportDefinition) {
    let def: ReportDefinition = serde_json::from_value(json!({
        "id":"rep_0123456789abcdef0123456789abcdef",
        "name":"summary","template":"custom","theme":"dark","elements":["cover"],
        "schedule":{"enabled":true,"frequency":"daily","hour":3,"next_run_at":"2020-01-01T03:00:00Z"}
    })).unwrap();
    let store = Arc::new(Mutex::new(Store {
        definitions: json!({"revision":1,"payload":{"definitions":[def,{"id":"sibling"}]}}),
        ..Default::default()
    }));
    let app = Router::new().fallback(answer).with_state(store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let tmp = std::env::temp_dir();
    let state = AppState {
        es: Arc::new(es::Es::connect(&url).unwrap()),
        trust: Arc::new(trust::Trust::bff_only(None)),
        audit: Arc::new(audit::AuditLogger::new(tmp.join("apiary-4687-audit.jsonl"))),
        config_history: Arc::new(config_history::ConfigHistory::new(
            tmp.join("apiary-4687-history.jsonl"),
        )),
        observability: Arc::new(obs::Obs::new(String::new())),
    };
    (state, store, def)
}

async fn save(state: &AppState, occurrence: Option<&str>, byte: u8) -> GeneratedReportMeta {
    // Even an API caller supplying origin=schedule cannot pick a scheduled ID.
    let meta = GeneratedReportMeta {
        origin: "schedule".into(),
        ..Default::default()
    };
    add_generated(state, meta, vec![byte], occurrence)
        .await
        .unwrap()
}

#[tokio::test]
async fn two_workers_retain_the_first_pdf_and_apply_one_transition() {
    let (state, store, def) = fixture().await;
    let key = occurrence_id(&def).unwrap();
    let first = save(&state, Some(&key), 1).await;
    let again = save(&state, Some(&key), 2).await;
    assert_eq!(first.created_at, again.created_at);
    assert_eq!(store.lock().unwrap().artifacts[&key]["pdf_base64"], "AQ==");
    let worker = || run_occurrence(&state, &def.id, &key, async { panic!("unexpected render") });
    tokio::try_join!(worker(), worker()).unwrap();
    assert_eq!(store.lock().unwrap().definitions["revision"], 2);
    assert!(due_definitions(&state).await.unwrap().is_empty());
    assert_ne!(
        save(&state, None, 3).await.id,
        save(&state, None, 4).await.id
    );
    assert_eq!(store.lock().unwrap().artifacts.len(), 3);
}

#[tokio::test]
async fn failed_checkpoint_reconciles_without_render_and_retries_sibling_conflict() {
    let (state, store, def) = fixture().await;
    let key = occurrence_id(&def).unwrap();
    store.lock().unwrap().fail_checkpoint = true;
    let render = async { Some(Ok(save(&state, Some(&key), 1).await)) };
    assert!(run_occurrence(&state, &def.id, &key, render).await.is_err());
    let due = due_definitions(&state).await.unwrap().pop().unwrap();
    assert_eq!(occurrence_id(&due).unwrap(), key);
    store.lock().unwrap().fail_checkpoint = false;
    store.lock().unwrap().edit_sibling = true;
    run_occurrence(&state, &def.id, &key, async { panic!("rendered twice") })
        .await
        .unwrap();
    let all = list_definitions(&state).await.unwrap();
    assert_eq!(all[1].name, "edited");
    let db = store.lock().unwrap();
    assert_eq!(db.artifacts.len(), 1);
    assert_eq!(db.definitions["revision"], 3);
    assert_eq!(
        all[0].schedule.as_ref().unwrap().last_run_at,
        db.artifacts[&key]["created_at"]
    );
    assert!(state
        .observability
        .metrics
        .render()
        .contains("apiary_backend_report_retries_total 2"));
}

#[tokio::test]
async fn schedule_edit_during_render_survives_the_old_checkpoint() {
    let (state, store, mut def) = fixture().await;
    let key = occurrence_id(&def).unwrap();
    def.schedule.as_mut().unwrap().next_run_at = "2020-01-01T04:00:00+01:00".into();
    assert_eq!(occurrence_id(&def).unwrap(), key);
    def.updated = "new revision".into();
    assert_ne!(occurrence_id(&def).unwrap(), key);
    let id = def.id.clone();
    let render = async {
        def.schedule.as_mut().unwrap().hour = 12;
        put_definition(&state, def).await.unwrap();
        Some(Ok(save(&state, Some(&key), 1).await))
    };
    run_occurrence(&state, &id, &key, render).await.unwrap();
    let schedule = get_definition(&state, &id)
        .await
        .unwrap()
        .unwrap()
        .schedule
        .unwrap();
    assert_eq!(schedule.hour, 12);
    assert!(schedule.last_run_at.is_empty());
    assert_eq!(store.lock().unwrap().definitions["revision"], 2);
}

#[tokio::test]
async fn duplicate_failed_attempts_only_quarantine_once() {
    let (state, store, def) = fixture().await;
    let key = occurrence_id(&def).unwrap();
    store.lock().unwrap().definitions["payload"]["definitions"][0]["schedule"]["failures"] =
        json!(SCHEDULE_QUARANTINE_FAILURES - 1);
    // An isolated panic and a failed render are both failures of the same occurrence.
    run_occurrence(&state, &def.id, &key, async { None })
        .await
        .unwrap();
    run_occurrence(&state, &def.id, &key, async {
        Some(Err("render failed".into()))
    })
    .await
    .unwrap();
    let schedule = get_definition(&state, &def.id)
        .await
        .unwrap()
        .unwrap()
        .schedule
        .unwrap();
    assert!(!schedule.enabled);
    assert_eq!(schedule.failures, SCHEDULE_QUARANTINE_FAILURES);
    assert!(schedule.last_run_at.is_empty());
    assert_eq!(store.lock().unwrap().definitions["revision"], 2);
}
