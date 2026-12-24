//! Every read route, as a viewer, over stored documents that hold secrets in
//! every place one can stand.
//!
//! The routes come from the published contract, so a new one is walked without
//! being listed here. Elasticsearch is a stub that answers whatever it is asked
//! with the planted documents: as search hits, as single documents and inside
//! every aggregation. Nothing that is withheld from a viewer (`hush`) may leave
//! the backend, on any route; that the documents themselves do is checked too
//! (`marigold`), because a walk over empty answers would prove nothing.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use futures::StreamExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::trust::testkit::Signer;
use crate::trust::{AssertionMode, Rotating, Trust};
use crate::{audit, config_history, es, obs, AppState};

const BFF: &str = "bff-token-for-tests-0123456789abcdef";
const TOKEN_ID: &str = "hushtoken0123456789abcdef";

fn planted() -> Vec<Value> {
    let event = |id: &str, sensor: &str, honeypot: Value| {
        let mut source = json!({
            "@timestamp": "2026-12-01T10:00:00.000Z", "event": {"sensor": sensor, "kind": "event", "id": id}, "source": {"ip": "192.0.2.7"},
            "note": "marigold", "honeypot": honeypot,
        });
        source["honeypot"]["sensor"] = json!(sensor);
        source["honeypot"]["src_ip"] = json!("192.0.2.7");
        source["honeypot"]["session"] = json!(format!("s-{id}"));
        json!({"_index": "honeypot-v2-2026.12.01", "_id": id, "_source": source, "sort": [1, id]})
    };
    let mut login = event("login", "cowrie", json!({
        "eventid": "cowrie.login.failed", "username": "marigold", "password": "hush-a", "canonical_user": "marigold", "canonical_pass": "hush-a",
        "message": "login attempt [marigold/hush-a] failed",
    }));
    login["_source"]["user"] = json!({"name": "marigold", "password": "hush-a"});
    let request = json!({
        "eventid": "http.request", "method": "POST", "path": "/marigold", "username": "marigold", "password": "hush-b",
        "headers": {"Authorization": "Basic hush-c", "Cookie": "sid=hush-d", "Accept": "marigold"},
        "body": "user=marigold&password=hush-e&next=%2F", "query": "token=hush-f", "form": {"session_id": "hush-g", "comment": "marigold"},
        "canonical_shasum": "a".repeat(64), "shasum": "a".repeat(64),
    });
    let mut declared = request.clone();
    declared["credential_status"] = json!("extracted");
    let mut transport = event("transport", "zeek", json!({}));
    transport["_source"]["zeek"] = json!({"user": "marigold", "password": "hush-h"});
    vec![
        login,
        event("request", "http-honeypot", request),
        event("declared", "another-decoy", declared),
        transport,
        event("sip", "dionaea", json!({"credentials": {"username": "marigold", "password": "hush-i"}, "data": {"from": {"uri": {"user": "marigold", "password": "hush-j"}}}})),
        event("firing", "canarytokens", json!({
            "token": TOKEN_ID, "token_type": "web", "memo": "marigold", "manage_url": format!("https://canary.test/manage?token={TOKEN_ID}&auth=hush-k"),
            "additional_data": {"location": format!("https://canary.test/{TOKEN_ID}/x.gif")},
        })),
        json!({"_index": "attackers-v1", "_id": "identity", "sort": [1, "identity"], "_source": {
            "id": "identity", "ip": "192.0.2.7", "ips": ["192.0.2.7"], "credentials": ["marigold / hush-l"], "note": "marigold",
            "indicators": [{"kind": "password", "value": "hush-m"}, {"kind": "ip", "value": "192.0.2.7"}],
        }}),
    ]
}

/// What every requested aggregation answers: one bucket, the planted hits, and
/// the same again for the aggregations inside it.
fn aggregations(asked: &Value, hits: &Value) -> Value {
    let mut out = serde_json::Map::new();
    for (name, spec) in asked.as_object().into_iter().flatten() {
        let inner = spec.get("aggs").or_else(|| spec.get("aggregations")).map(|asked| aggregations(asked, hits)).unwrap_or_else(|| json!({}));
        let mut bucket = json!({"key": "marigold", "key_as_string": "2026-12-01T10:00:00.000Z", "doc_count": 1});
        let mut answer = json!({"doc_count": 1, "value": 1, "value_as_string": "2026-12-01T10:00:00.000Z", "hits": hits});
        for (key, value) in inner.as_object().into_iter().flatten() {
            bucket[key] = value.clone();
            answer[key] = value.clone();
        }
        answer["buckets"] = json!([bucket]);
        out.insert(name.clone(), answer);
    }
    Value::Object(out)
}

async fn stub() -> String {
    let app = Router::new().fallback(|uri: axum::http::Uri, body: String| async move {
        let planted = planted();
        let hits = json!({"total": {"value": planted.len(), "relation": "eq"}, "max_score": 1, "hits": planted});
        let search = |asked: &Value| {
            json!({"took": 1, "timed_out": false, "_shards": {"total": 1, "successful": 1, "failed": 0}, "pit_id": "pit", "status": 200,
                "hits": hits, "aggregations": aggregations(asked.get("aggs").unwrap_or(&asked["aggregations"]), &hits)})
        };
        let path = uri.path();
        let answer = if path.ends_with("/_msearch") {
            let bodies = body.lines().skip(1).step_by(2).map(|line| search(&serde_json::from_str(line).unwrap_or(Value::Null)));
            json!({"took": 1, "responses": bodies.collect::<Vec<_>>()})
        } else if path.contains("/_doc/") || path.contains("/_source/") {
            // The document whose id is asked for, or else the decoy's request.
            let id = path.rsplit('/').next().unwrap_or("");
            let mut doc = planted.iter().find(|doc| doc["_id"] == id).unwrap_or(&planted[1]).clone();
            doc["found"] = json!(true);
            (doc["_seq_no"], doc["_primary_term"]) = (json!(1), json!(1));
            doc
        } else if path.ends_with("/_mget") {
            json!({"docs": planted.iter().cloned().map(|mut doc| { doc["found"] = json!(true); doc }).collect::<Vec<_>>()})
        } else if path.ends_with("/_count") {
            json!({"count": planted.len()})
        } else if path.ends_with("/_field_caps") {
            json!({"fields": {"honeypot": {"flattened": {"type": "flattened", "searchable": true}}}})
        } else {
            let mut answer = search(&serde_json::from_str(&body).unwrap_or(Value::Null));
            answer["id"] = json!("pit");
            answer
        };
        axum::Json(answer)
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
    let url = format!("http://{}", listener.local_addr().expect("stub addr"));
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    url
}

/// Values for a path's parameters. A route takes the ones that fit it and
/// refuses the rest.
fn values(parameter: &str) -> Vec<String> {
    let mut values: Vec<String> = ["192.0.2.7", "login", "request", "declared", "firing", "identity", "events", "ip"].map(String::from).to_vec();
    values.push("a".repeat(64));
    if parameter == "name" {
        values = ["ml-anomalies", "llm-analysis", "agent-campaigns", "yara", "sandbox-runs", "ghidra-runs", "static-analysis", "revdeck", "cape",
            "github-analysis", "workbench-runs", "generated-reports", "report-definitions", "intelligence", "canarytokens", "dead-letters", "problem-reports"]
            .map(String::from)
            .to_vec();
    }
    values
}

/// Every concrete address of one GET operation.
fn addresses(path: &str, operation: &Value) -> BTreeSet<String> {
    let query: Vec<String> = operation["parameters"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|parameter| parameter["in"] == "query" && parameter["required"] == true)
        .map(|parameter| {
            let name = parameter["name"].as_str().unwrap();
            let value = match name {
                "kind" => "ip",
                "value" | "ip" => "192.0.2.7",
                _ => "marigold",
            };
            format!("{name}={value}")
        })
        .collect();
    let query = if query.is_empty() { String::new() } else { format!("?{}", query.join("&")) };
    let mut out = BTreeSet::from([path.to_string()]);
    while let Some(open) = out.iter().find(|address| address.contains('{')).cloned() {
        out.remove(&open);
        let (from, to) = (open.find('{').unwrap(), open.find('}').unwrap());
        for value in values(&open[from + 1..to]) {
            out.insert(format!("{}{value}{}", &open[..from], &open[to + 1..]));
        }
    }
    out.into_iter().map(|address| address + &query).collect()
}

struct Walk {
    app: Router,
    signer: Signer,
}

impl Walk {
    async fn new() -> Self {
        let signer = Signer::generate();
        let file = |name: &str| std::env::temp_dir().join(format!("apiary-stored-documents-{}-{name}.jsonl", std::process::id()));
        let state = AppState {
            es: Arc::new(es::Es::connect(&stub().await).expect("client")),
            trust: Arc::new(Trust {
                bff: Some(Rotating::new(BFF.into())),
                mode: AssertionMode::Enforce,
                keys: Some(Rotating::new(signer.public())),
                dev: None,
                callers: Vec::new(),
                identity: crate::service_identity::Identity::default(),
            }),
            audit: Arc::new(audit::AuditLogger::new(file("audit"))),
            config_history: Arc::new(config_history::ConfigHistory::new(file("history"))),
            observability: Arc::new(obs::Obs::new(String::new())),
        };
        Walk { app: crate::router(state), signer }
    }

    /// Status and text of one read. A stream is read for as long as it takes to
    /// see its first events.
    async fn get(&self, role: &str, address: &str) -> (StatusCode, String) {
        let path = address.split('?').next().unwrap();
        let request = Request::get(address)
            .header("x-service-token", BFF)
            .header("x-actor-assertion", self.signer.mint(role, "GET", path, chrono::Utc::now().timestamp()))
            .body(Body::empty())
            .unwrap();
        let Ok(response) = tokio::time::timeout(Duration::from_secs(5), self.app.clone().oneshot(request)).await else {
            return (StatusCode::GATEWAY_TIMEOUT, String::new());
        };
        let response = response.unwrap();
        let status = response.status();
        let mut body = response.into_body().into_data_stream();
        let mut bytes = Vec::new();
        // A stream's first event may take a poll of the index.
        let mut patience = Duration::from_secs(5);
        while let Ok(Some(Ok(chunk))) = tokio::time::timeout(patience, body.next()).await {
            bytes.extend_from_slice(&chunk);
            if String::from_utf8_lossy(&bytes).contains("data:") {
                patience = Duration::from_millis(700);
            }
            if bytes.len() > 8 << 20 {
                break;
            }
        }
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }
}

#[tokio::test]
async fn no_read_route_hands_a_viewer_what_a_stored_document_withholds() {
    let walk = Walk::new().await;
    let document = crate::openapi::document();
    let (mut leaks, mut carried) = (Vec::new(), BTreeSet::new());
    for (path, item) in document["paths"].as_object().expect("paths") {
        let Some(operation) = item.get("get") else { continue };
        for address in addresses(path, operation) {
            let (status, text) = walk.get("viewer", &address).await;
            if text.contains("hush") {
                let at = text.find("hush").unwrap();
                let from = (0..=at.saturating_sub(90)).rev().find(|from| text.is_char_boundary(*from)).unwrap_or(0);
                leaks.push(format!("{address} ({status}): ...{}", text[from..].chars().take(130).collect::<String>()));
            }
            if status == StatusCode::OK && text.contains("marigold") {
                carried.insert(path.as_str());
            }
        }
    }
    assert!(leaks.is_empty(), "{} answers to a viewer hold a withheld value:\n{}", leaks.len(), leaks.join("\n"));
    // Not the live feed: its poller belongs to the process, so another test's
    // cluster may be behind it. Its rows have their own test (live.rs).
    for path in ["/api/v1/events", "/api/v1/event/{id}", "/api/v1/sources/{ip}/events", "/api/v1/sources/{ip}/timeline", "/api/v1/payloads/{id}/delivery"] {
        assert!(carried.contains(path), "{path} carries no document: {carried:?}");
    }
    assert!(carried.len() >= 40, "only {} routes carried a document: {carried:?}", carried.len());
}

/// The three source reads, side by side: an administrator's answer is the
/// document as stored, a viewer's says where something is hidden.
#[tokio::test]
async fn a_raw_document_says_where_something_is_hidden() {
    let walk = Walk::new().await;
    let hash = "a".repeat(64);
    for (address, rows) in [
        ("/api/v1/sources/192.0.2.7/events".to_string(), "rows"),
        ("/api/v1/sources/192.0.2.7/timeline".to_string(), "rows"),
        (format!("/api/v1/payloads/{hash}/delivery"), "events"),
    ] {
        let read = |role: &'static str| {
            let (walk, address) = (&walk, &address);
            async move {
                let (status, text) = walk.get(role, address).await;
                assert_eq!(status, StatusCode::OK, "{role} {address}: {text}");
                let answer: Value = serde_json::from_str(&text).unwrap();
                let find = |sensor: &str| {
                    let row = answer[rows].as_array().unwrap().iter().find(|row| row["event"]["sensor"] == sensor);
                    row.unwrap_or_else(|| panic!("{role} {address}: no {sensor} in {answer}")).clone()
                };
                (find("http-honeypot"), find("cowrie"))
            }
        };
        let (request, login) = read("viewer").await;
        let record = &request["honeypot"];
        assert_eq!(record["body"], "user=marigold&password=[redacted]&next=%2F", "{address}");
        for hidden in ["/password", "/headers/Authorization", "/headers/Cookie", "/form/session_id"] {
            assert_eq!(record.pointer(hidden), Some(&json!("[redacted]")), "{address} {hidden}: {record}");
        }
        assert_eq!((&record["username"], &record["path"], &record["headers"]["Accept"]), (&json!("marigold"), &json!("/marigold"), &json!("marigold")));
        assert_eq!((&login["honeypot"]["password"], &login["user"]["password"]), (&json!("[redacted]"), &json!("[redacted]")), "{address}");
        assert_eq!(login["honeypot"]["message"], "login attempt [marigold/[redacted]] failed");

        let (request, login) = read("admin").await;
        let stored = planted();
        assert_eq!((&request["honeypot"], &login["honeypot"]), (&stored[1]["_source"]["honeypot"], &stored[0]["_source"]["honeypot"]), "{address}");
    }
}
