//! Every read route, as a viewer, over stored documents that hold secrets in
//! every place one can stand.
//!
//! The routes come from the published contract, so a new one is walked without
//! being listed here. Elasticsearch is a stub that answers whatever it is asked
//! with the planted documents: as search hits, as single documents and as the
//! buckets of every aggregation, keyed by what the documents hold in the field
//! the aggregation asks for. Nothing that is withheld from a viewer (`hush`) may leave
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
/// A minted token that has not fired: only other sources name it.
const VEILED: &str = "veiledtoken0123456789abcd";
/// Under the zone of the DNS tokens, without being a minted one.
const ZONE: &str = "dns.canary.test";

/// The documents of sources other than a firing that name a token.
fn elsewhere() -> Vec<Value> {
    let (path, host) = (format!("/x/{VEILED}/a.gif"), format!("{VEILED}.{ZONE}"));
    let url = format!("https://canary.test{path}");
    let document = |index: &str, id: &str, sensor: &str, fields: Value| {
        let mut source = json!({"@timestamp": "2026-12-01T10:00:00.000Z", "event": {"sensor": sensor, "kind": "event", "id": id},
            "source": {"ip": "192.0.2.7"}, "note": "marigold"});
        source.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
        json!({"_index": index, "_id": id, "_source": source, "sort": [1, id]})
    };
    vec![
        document("traefik-v1-2026.12.01", "proxy", "traefik", json!({
            "url": {"path": path, "domain": host, "original": url}, "http": {"request": {"referrer": url}}, "user_agent": {"original": format!("marigold {VEILED}")},
        })),
        document("suricata-v2-2026.12.01", "wire", "suricata", json!({
            "dns": {"question": {"name": host.to_ascii_uppercase()}},
            "suricata": {"http": {"url": path, "hostname": "canary.test"}, "alert": {"signature": format!("marigold {VEILED}")}},
        })),
        document("zeek-v1-2026.12.01", "names", "zeek", json!({"zeek": {"query": format!("ab12.g12.{host}"), "uri": path}})),
        document("honeypot-v2-2026.12.01", "typed", "cowrie", json!({"honeypot": {
            "sensor": "cowrie", "src_ip": "192.0.2.7", "session": "s-typed", "eventid": "cowrie.command.input",
            "input": format!("wget {url}; ping never-minted.{ZONE}"), "payload_printable": format!("GET {path} HTTP/1.1\r\nHost: {host}"),
            "path": path, "message": format!("CMD: curl {url}"),
        }, "process": {"command_line": format!("curl {url}")}})),
    ]
}

/// What a viewer's answer names a token with, if it does.
fn names_a_token(text: &str) -> Option<usize> {
    let lower = text.to_ascii_lowercase();
    ["hush", "veiledtoken", "never-minted."].iter().filter_map(|secret| lower.find(secret)).min()
}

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
        "canonical_shasum": "a".repeat(64), "shasum": "a".repeat(64), "canonical_pass": "hush-n",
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
    .into_iter()
    .chain(elsewhere())
    .collect()
}

/// The values a document holds in an indexed field.
fn field_values(source: &Value, field: &str) -> Vec<Value> {
    let mut found = vec![source.clone()];
    for part in field.strip_suffix(".keyword").unwrap_or(field).split('.') {
        found = found.iter().filter_map(|value| value.get(part).cloned()).collect();
    }
    found.retain(|value| !value.is_object() && !value.is_array() && !value.is_null());
    found
}

/// The sensors a query or filter clause keeps, when it names any.
fn kept_sensors(clause: &Value) -> Option<Vec<Value>> {
    clause.as_object()?;
    for kind in ["term", "terms"] {
        for field in ["event.sensor", "honeypot.sensor"] {
            if let Some(wanted) = clause[kind].get(field) {
                return Some(wanted.as_array().cloned().unwrap_or_else(|| vec![wanted.clone()]));
            }
        }
    }
    ["filter", "must"].iter().find_map(|part| {
        let inner = &clause["bool"][part];
        inner.as_array().map_or_else(|| kept_sensors(inner), |all| all.iter().find_map(kept_sensors))
    })
}

fn narrowed(docs: &[Value], clause: &Value) -> Vec<Value> {
    let Some(sensors) = kept_sensors(clause) else { return docs.to_vec() };
    docs.iter().filter(|doc| sensors.contains(&doc["_source"]["event"]["sensor"])).cloned().collect()
}

/// The bucket keys Elasticsearch would make of the documents for one
/// aggregation that groups by a field.
fn keys(spec: &Value, docs: &[Value]) -> Vec<Value> {
    let fields = |spec: &Value| -> Vec<String> {
        match spec["field"].as_str() {
            Some(field) => vec![field.to_string()],
            // A script that reads fields named in its parameters.
            None => spec["script"]["params"].as_object().into_iter().flatten().filter_map(|(_, value)| value.as_str().map(String::from)).collect(),
        }
    };
    let mut out: Vec<Value> = Vec::new();
    for doc in docs {
        let source = &doc["_source"];
        let first = |field: &str| field_values(source, field).into_iter().next();
        let found: Vec<Value> = if let Some(terms) = spec["multi_terms"]["terms"].as_array() {
            let parts: Vec<Option<Value>> = terms.iter().map(|term| first(term["field"].as_str().unwrap_or(""))).collect();
            let missing = if parts.iter().all(Option::is_none) { "marigold" } else { "" };
            vec![parts.into_iter().map(|part| part.unwrap_or_else(|| json!(missing))).collect()]
        } else if let Some(sources) = spec["composite"]["sources"].as_array() {
            let mut key = serde_json::Map::new();
            for (name, source) in sources.iter().filter_map(Value::as_object).flatten() {
                if let Some(value) = first(source["terms"]["field"].as_str().unwrap_or("")) {
                    key.insert(name.clone(), value);
                }
            }
            for name in sources.iter().filter_map(Value::as_object).flat_map(|source| source.keys()) {
                key.entry(name.clone()).or_insert_with(|| json!("marigold"));
            }
            vec![Value::Object(key)]
        } else if let Some(terms) = ["terms", "significant_terms", "rare_terms"].iter().find_map(|kind| spec.get(kind)) {
            let fields = fields(terms);
            match fields.as_slice() {
                [field] => field_values(source, field),
                _ => {
                    let parts: Vec<String> = fields.iter().filter_map(|field| first(field)).filter_map(|value| value.as_str().map(String::from)).collect();
                    if parts.is_empty() || parts.len() < fields.len() { vec![] } else { vec![json!(parts.join(" / "))] }
                }
            }
        } else {
            vec![]
        };
        for key in found {
            if !out.contains(&key) {
                out.push(key);
            }
        }
    }
    out
}

/// What every requested aggregation answers: a bucket for each key the
/// documents give it (one harmless bucket when they give none), the planted
/// hits, and the same again for the aggregations inside it.
fn aggregations(asked: &Value, docs: &[Value]) -> Value {
    let hits = json!({"total": {"value": docs.len(), "relation": "eq"}, "max_score": 1, "hits": docs});
    let mut out = serde_json::Map::new();
    for (name, spec) in asked.as_object().into_iter().flatten() {
        let docs = narrowed(docs, spec.get("filter").unwrap_or(&Value::Null));
        let inner = spec.get("aggs").or_else(|| spec.get("aggregations")).map(|asked| aggregations(asked, &docs)).unwrap_or_else(|| json!({}));
        let mut keys = keys(spec, &docs);
        if keys.is_empty() {
            keys.push(json!("marigold"));
        }
        let mut answer = json!({"doc_count": 1, "value": 1, "value_as_string": "2026-12-01T10:00:00.000Z", "hits": hits, "location": {"lat": 52.5, "lon": 13.4}});
        let buckets: Vec<Value> = keys
            .into_iter()
            .map(|key| {
                let mut bucket = json!({"key": key, "key_as_string": "2026-12-01T10:00:00.000Z", "doc_count": 1});
                for (name, value) in inner.as_object().into_iter().flatten() {
                    bucket[name] = value.clone();
                    answer[name] = value.clone();
                }
                bucket
            })
            .collect();
        answer["buckets"] = Value::Array(buckets);
        out.insert(name.clone(), answer);
    }
    Value::Object(out)
}

/// Every request the stub was sent: its path and body.
type Asked = Arc<std::sync::Mutex<Vec<(String, String)>>>;

async fn stub(asked: Asked) -> String {
    let app = Router::new().fallback(move |uri: axum::http::Uri, body: String| async move {
        asked.lock().unwrap().push((uri.path().to_string(), body.clone()));
        let planted = planted();
        let search = |asked: &Value| {
            let docs = narrowed(&planted, &asked["query"]);
            let hits = json!({"total": {"value": docs.len(), "relation": "eq"}, "max_score": 1, "hits": docs});
            json!({"took": 1, "_scroll_id": "scroll", "timed_out": false, "_shards": {"total": 1, "successful": 1, "failed": 0}, "pit_id": "pit", "status": 200,
                "hits": hits, "aggregations": aggregations(asked.get("aggs").unwrap_or(&asked["aggregations"]), &docs)})
        };
        let path = uri.path();
        let one = |source: Value| json!({"_index": "stub", "_id": "stored", "found": true, "_seq_no": 1, "_primary_term": 1, "_source": source});
        let answer = if path.ends_with("/_field_caps") {
            json!({"fields": {"honeypot": {"flattened": {"type": "flattened", "searchable": true}}}})
        } else if path.starts_with("/cowrie-ttylog-v1/") {
            let record = one(json!({"shasum": "a".repeat(64), "size_bytes": 1, "imported_at": "2026-12-01T10:00:00.000Z", "ttylog_base64": coded(&recording())}));
            json!({"hits": {"total": {"value": 1, "relation": "eq"}, "hits": [record]}})
        } else if path.starts_with("/dashboard-canarytokens-v1/") {
            let record = one(json!({"id": VEILED, "hostname": format!("{VEILED}.{ZONE}"), "token_url": format!("https://canary.test/x/{VEILED}/a.gif")}));
            json!({"hits": {"total": {"value": 1, "relation": "eq"}, "hits": [record]}})
        } else if path.starts_with("/dashboard-payload-bytes-v1/") {
            let bytes = format!("GET /x/{VEILED}/a.gif HTTP/1.1\r\nHost: {VEILED}.{ZONE}\r\n");
            one(json!({"data_base64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes)}))
        } else if path.starts_with("/dashboard-reports-definitions-v1/_doc/") {
            one(json!({"payload": {"definitions": [{"id": "events", "name": "marigold", "template": "executive", "theme": "dark",
                "scope": {"text": format!("marigold {VEILED}")}}]}}))
        } else if path.starts_with("/reporter-metrics-v1/") {
            let record = one(json!({"updated_at": "2026-12-01T10:00:00.000Z", "reporter_metrics": {"sent": {"marigold": 1}, "last": format!("https://canary.test/x/{VEILED}/a.gif")}}));
            json!({"hits": {"total": {"value": 1, "relation": "eq"}, "hits": [record]}})
        } else if path.starts_with("/dashboard-generated-reports-v1/") {
            let title = format!("marigold https://canary.test/x/{VEILED}/a.gif");
            let record = one(json!({"id": "events", "name": title, "template": "executive", "theme": "dark", "title": title, "size_bytes": 3,
                "created_at": "2026-12-01T10:00:00.000Z", "origin": "manual", "pdf_base64": "cGRm"}));
            json!({"hits": {"total": {"value": 1, "relation": "eq"}, "hits": [record]}})
        } else if path.starts_with("/dashboard-ml-anomaly-ack-v1/") {
            json!({"_scroll_id": "scroll", "timed_out": false, "_shards": {"total": 1, "successful": 1, "failed": 0},
                "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}, "aggregations": {"visible": {"doc_count": 0, "rows": {"hits": {"hits": []}}}}})
        } else if path.starts_with("/cape-analysis-v1/_doc/") {
            one(json!({"target_url": format!("marigold https://canary.test/x/{VEILED}/a.gif"), "file": {"name": format!("{VEILED}.{ZONE}")}}))
        } else if path.starts_with("/attackers-v1/") && body.contains(r#""term":{"id":"identity"}"#) {
            let entity = planted.iter().find(|doc| doc["_id"] == "identity").cloned().unwrap_or_default();
            json!({"hits": {"total": {"value": 1, "relation": "eq"}, "hits": [entity]}})
        } else if path.ends_with("/_msearch") {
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

fn coded(bytes: &[u8]) -> String {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes)
}

/// A recording that names a token in one frame, and again echoed a few letters
/// at a time.
fn recording() -> Vec<u8> {
    let url = format!("wget https://canary.test/x/{VEILED}/a.gif\r\n");
    let frames = std::iter::once(url.as_bytes()).chain(url.as_bytes().chunks(3));
    let mut out = Vec::new();
    for frame in frames {
        for word in [3u32, 0, frame.len() as u32, 2, 1, 0] {
            out.extend(word.to_le_bytes());
        }
        out.extend(frame);
    }
    out
}

/// What the terminal of a recording shows, frame after frame.
fn played(raw: &[u8]) -> String {
    let (mut at, mut out) = (0, Vec::new());
    while at + 24 <= raw.len() {
        let length = u32::from_le_bytes(raw[at + 8..at + 12].try_into().unwrap()) as usize;
        out.extend(&raw[at + 24..at + 24 + length]);
        at += 24 + length;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Values for a path's parameters. A route takes the ones that fit it and
/// refuses the rest.
fn values(parameter: &str) -> Vec<String> {
    let mut values: Vec<String> = ["192.0.2.7", "login", "request", "declared", "firing", "identity", "events", "ip"].map(String::from).to_vec();
    values.push("a".repeat(64));
    if parameter == "kind" {
        values.extend(["username", "password", "credential", "command", "domain", "url", "fingerprint", "sandbox", "cape"].map(String::from));
    }
    if parameter == "id" {
        values.extend(["ip:192.0.2.7", "sensor:cowrie", "ioc:username:marigold", "cluster:username:marigold", "session:s-login"].map(String::from));
    }
    if parameter == "sensor" {
        values = planted().iter().filter_map(|doc| doc["_source"]["event"]["sensor"].as_str().map(String::from)).collect();
    }
    if parameter == "name" {
        values = ["report.txt", "summary.json", "iocs.csv", "ml-anomalies", "llm-analysis", "agent-campaigns", "yara", "sandbox-runs", "ghidra-runs", "static-analysis", "revdeck", "cape",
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
    // An optional choice from a list is walked once for each of its values,
    // and an optional search text once with a word every document carries.
    let choices: Vec<String> = operation["parameters"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|parameter| parameter["in"] == "query" && parameter["required"] != true)
        .flat_map(|parameter| {
            let name = parameter["name"].as_str().unwrap();
            let listed = parameter["schema"]["enum"].as_array().into_iter().flatten().filter_map(move |value| value.as_str().map(|value| format!("{name}={value}")));
            let example = match name {
                "q" => Some("q=marigold"),
                "id" => Some("id=identity"),
                "sensor" => Some("sensor=cowrie"),
                _ => None,
            };
            listed.chain(example.map(String::from))
        })
        .collect();
    let mut out = BTreeSet::from([path.to_string()]);
    while let Some(open) = out.iter().find(|address| address.contains('{')).cloned() {
        out.remove(&open);
        let (from, to) = (open.find('{').unwrap(), open.find('}').unwrap());
        for value in values(&open[from + 1..to]) {
            out.insert(format!("{}{value}{}", &open[..from], &open[to + 1..]));
        }
    }
    let chosen: Vec<String> = out
        .iter()
        .flat_map(|address| choices.iter().map({ let query = &query; move |choice| format!("{address}{query}{}{choice}", if query.is_empty() { "?" } else { "&" }) }))
        .collect();
    out.into_iter().map(|address| address + &query).chain(chosen).collect()
}

struct Walk {
    app: Router,
    signer: Signer,
    state: AppState,
    asked: Asked,
}

impl Walk {
    async fn new() -> Self {
        let asked = Asked::default();
        Walk::over(stub(asked.clone()).await, asked)
    }

    fn over(elasticsearch: String, asked: Asked) -> Self {
        let signer = Signer::generate();
        let file = |name: &str| std::env::temp_dir().join(format!("apiary-stored-documents-{}-{name}.jsonl", std::process::id()));
        let state = AppState {
            es: Arc::new(es::Es::connect(&elasticsearch).expect("client")),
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
        Walk { app: crate::router(state.clone()), signer, state, asked }
    }

    /// Status and text of one read. A stream is read for as long as it takes to
    /// see its first events.
    async fn get(&self, role: &str, address: &str) -> (StatusCode, String) {
        self.get_as("alice", role, address).await
    }

    async fn get_as(&self, name: &str, role: &str, address: &str) -> (StatusCode, String) {
        let path = address.split('?').next().unwrap();
        let request = Request::get(address)
            .header("x-service-token", BFF)
            .header("x-actor-assertion", self.signer.mint_as(name, role, "GET", path, chrono::Utc::now().timestamp()))
            .body(Body::empty())
            .unwrap();
        // Longer than a viewer's search may take.
        let Ok(response) = tokio::time::timeout(Duration::from_secs(20), self.app.clone().oneshot(request)).await else {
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
    let (mut leaks, mut carried, mut answered) = (Vec::new(), BTreeSet::new(), BTreeSet::new());
    for (path, item) in document["paths"].as_object().expect("paths") {
        let Some(operation) = item.get("get") else { continue };
        for address in addresses(path, operation) {
            let (status, text) = walk.get("viewer", &address).await;
            // Anywhere in the answer, in any case, whatever the field is called.
            if let Some(at) = names_a_token(&text) {
                let from = (0..=at.saturating_sub(90)).rev().find(|from| text.is_char_boundary(*from)).unwrap_or(0);
                leaks.push(format!("{address} ({status}): ...{}", text[from..].chars().take(130).collect::<String>()));
            }
            if status == StatusCode::OK {
                answered.insert(path.as_str());
                // How long a search took is not part of an answer.
                if text.contains("\"took\"") {
                    leaks.push(format!("{address}: says how long the search took"));
                }
            } else if status.is_server_error() && walk.get("admin", &address).await.0 == StatusCode::OK {
                leaks.push(format!("{address}: {status} for a viewer only: {text}"));
            }
            if status == StatusCode::OK && text.contains("marigold") {
                carried.insert(path.as_str());
            }
            if std::env::var_os("WALK").is_some() {
                let (status, text) = if status == StatusCode::OK { (status, text) } else { walk.get("admin", &address).await };
                eprintln!("WALK {status} {address} {}", text.chars().take(300).collect::<String>().replace('\n', " "));
            }
        }
    }
    assert!(leaks.is_empty(), "{} answers to a viewer hold a withheld value:\n{}", leaks.len(), leaks.join("\n"));
    // Not the live feed: its poller belongs to the process, so another test's
    // cluster may be behind it. Its rows have their own test (live.rs).
    for path in ["/api/v1/events", "/api/v1/event/{id}", "/api/v1/sources/{ip}/events", "/api/v1/sources/{ip}/timeline", "/api/v1/payloads/{id}/delivery"] {
        assert!(carried.contains(path), "{path} carries no document: {carried:?}");
    }
    // The reads that need documents of their own shape.
    for path in [
        "/api/v1/attackers/{id}/events", "/api/v1/attackers-graph", "/api/v1/charts/attacker-fusion", "/api/v1/ml-anomalies/page", "/api/v1/ml-anomalies/stats", "/api/v1/reporter-stats", "/api/v1/reports/definitions",
        "/api/v1/reports/definitions/{id}", "/api/v1/reports/history", "/api/v1/reports/page", "/api/v1/run-reports/{kind}/{id}/export/{name}",
        "/api/v1/payloads/{hash}/raw", "/api/v1/export/events.csv",
    ] {
        assert!(answered.contains(path), "{path} did not answer 200: {answered:?}");
    }
    assert!(carried.len() >= 40, "only {} routes carried a document: {carried:?}", carried.len());
    // The grouped answers are read too: their rows are what the buckets hold.
    for path in ["/api/v1/sensors/{sensor}/overview", "/api/v1/sensors/{sensor}/page", "/api/v1/overview/dashboard", "/api/v1/entities/{id}/related"] {
        assert!(carried.contains(path), "{path} carries no document: {carried:?}");
    }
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
                    let id = if sensor == "cowrie" { "login" } else { "request" };
                    let row = answer[rows].as_array().unwrap().iter().find(|row| row["event"]["id"] == id);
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

/// A sensor's lists, side by side: an administrator gets every one, a viewer's
/// answer names the one that is left out.
#[tokio::test]
async fn a_sensor_overview_names_the_list_it_leaves_out() {
    let walk = Walk::new().await;
    let read = |role: &'static str| {
        let walk = &walk;
        async move {
            let (status, text) = walk.get(role, "/api/v1/sensors/cowrie/overview").await;
            assert_eq!(status, StatusCode::OK, "{role}: {text}");
            let answer: Value = serde_json::from_str(&text).unwrap();
            let lists: Vec<String> = answer["top_lists"].as_array().unwrap().iter().map(|list| list["label"].as_str().unwrap().to_string()).collect();
            (lists, answer.get("admin_only_lists").cloned(), text)
        }
    };
    let (lists, held_back, text) = read("viewer").await;
    assert_eq!(lists, ["commands run", "usernames tried"]);
    assert_eq!(held_back, Some(json!(["passwords tried"])));
    assert!(!text.contains("hush"), "{text}");
    let (lists, held_back, text) = read("admin").await;
    assert_eq!(lists, ["commands run", "usernames tried", "passwords tried"]);
    assert_eq!(held_back, None);
    assert!(text.contains(r#"{"label":"passwords tried","rows":[{"key":"hush-a","count":1}]}"#), "{text}");
}

/// The boundary is the viewer's: an administrator reads the names as stored.
#[tokio::test]
async fn an_administrator_still_reads_the_token_names() {
    let walk = Walk::new().await;
    let hash = "a".repeat(64);
    for address in [
        "/api/v1/events".to_string(), "/api/v1/event/proxy".to_string(), "/api/v1/export/events.csv".to_string(), format!("/api/v1/payloads/{hash}/raw"),
        "/api/v1/reports/definitions".to_string(), "/api/v1/reporter-stats".to_string(), "/api/v1/reports/events/pdf".to_string(),
    ] {
        let (status, text) = walk.get("admin", &address).await;
        assert_eq!(status, StatusCode::OK, "{address}: {text}");
        assert!(address.ends_with("/pdf") || text.contains(VEILED), "{address}: {text}");
    }
    // A report rendered before reports were marked is not a viewer's.
    let (status, text) = walk.get("viewer", "/api/v1/reports/events/pdf").await;
    assert_eq!((status, text.as_str()), (StatusCode::FORBIDDEN, "this report is for administrators"));
}

/// The clauses of a search that match a part of a value, wherever they stand.
fn partial_clauses(value: &Value, out: &mut Vec<String>) {
    const PARTIAL: &[&str] = &["wildcard", "prefix", "regexp", "fuzzy", "match_phrase_prefix", "match_bool_prefix", "simple_query_string"];
    match value {
        Value::Object(map) => {
            for (key, inner) in map {
                // What stands in quotation marks or behind a backslash is a letter.
                let pattern = |text: &str| {
                    let unquoted: String = text.split('"').step_by(2).collect();
                    let plain = regex::Regex::new(r"\\.").unwrap().replace_all(&unquoted, "").into_owned();
                    plain.trim() != "*" && plain.contains(['*', '?', '~', '/', '[', '{', '<', '>'])
                };
                if PARTIAL.contains(&key.as_str()) || (key == "query_string" && inner["query"].as_str().is_some_and(pattern)) || (key == "include" && inner.is_string()) {
                    out.push(format!("{key}: {inner}"));
                }
                partial_clauses(inner, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| partial_clauses(item, out)),
        _ => {}
    }
}

/// Every read route, as a viewer, with a part of a token's id in every place
/// an address takes a text: as it is and as a pattern. No search it causes
/// matches a part of anything but the backend's own fixed patterns.
#[tokio::test]
async fn no_read_route_lets_a_viewer_ask_about_a_part_of_a_value() {
    const PROBE: &str = "edtoken01";
    let walk = Walk::new().await;
    let document = crate::openapi::document();
    let (mut wrong, mut searched, mut refused) = (Vec::new(), BTreeSet::new(), BTreeSet::new());
    for (path, item) in document["paths"].as_object().expect("paths") {
        let Some(operation) = item.get("get") else { continue };
        if path.contains("/live") {
            continue;
        }
        let mut probes = Vec::new();
        let mut plain: Vec<String> = addresses(path, operation).into_iter().filter(|address| !address.contains("q=")).collect();
        // `events` is the one kind some routes know.
        plain.sort_by_key(|address| !address.contains("/events"));
        plain.truncate(5);
        for parameter in operation["parameters"].as_array().into_iter().flatten() {
            let name = parameter["name"].as_str().unwrap();
            for text in [PROBE.to_string(), format!("*{PROBE}*")] {
                if parameter["in"] == "query" {
                    probes.extend(plain.iter().map(|address| (name, text.clone(), format!("{address}{}{name}={text}", if address.contains('?') { "&" } else { "?" }))));
                } else if parameter["in"] == "path" && !matches!(name, "kind" | "name" | "sensor") {
                    let mut address = path.replace(&format!("{{{name}}}"), &text);
                    while let (Some(from), Some(to)) = (address.find('{'), address.find('}')) {
                        let other = values(&address[from + 1..to]).pop().unwrap();
                        address.replace_range(from..=to, &other);
                    }
                    probes.push((name, text, address));
                }
            }
        }
        for (name, text, address) in probes {
            walk.asked.lock().unwrap().clear();
            let (status, answer) = walk.get("viewer", &address).await;
            let asked = walk.asked.lock().unwrap().clone();
            let bodies = asked.iter().flat_map(|(_, body)| body.lines().filter_map(|line| serde_json::from_str::<Value>(line).ok()));
            for body in bodies {
                if body.to_string().contains(PROBE) {
                    searched.insert(path.as_str());
                }
                let mut found = Vec::new();
                partial_clauses(&body, &mut found);
                let fixed = |clause: &String| !clause.contains(PROBE) && clause.starts_with("prefix: ") && ["127.", "169.254.", "192.168.", "172.", "\"10.", "\"f"].iter().any(|start| clause.contains(start));
                wrong.extend(found.into_iter().filter(|clause| !fixed(clause)).map(|clause| format!("{address}: {clause}")));
            }
            if text.contains('*') && status == StatusCode::FORBIDDEN && answer == crate::viewer_search::WHOLE_WORDS {
                refused.insert(format!("{path} {name}"));
            }
            if status.is_server_error() && walk.get("admin", &address).await.0 == StatusCode::OK {
                wrong.push(format!("{address}: {status} for a viewer only"));
            }
        }
    }
    assert!(wrong.is_empty(), "{} searches match in part:\n{}", wrong.len(), wrong.join("\n"));
    // A comparison is one however its sign is written.
    for route in ["/api/v1/events", "/api/v1/alerts", "/api/v1/campaigns", "/api/v1/clusters", "/api/v1/store/yara", "/api/v1/store/sandbox-runs", "/api/v1/store/llm-analysis", "/api/v1/store/intelligence", "/api/v1/store/agent-campaigns"] {
        for text in ["Key:%3E%3Dqk7v", "Key:%5C%3E%3Dqk7v", "Key:(%5C%3E%3Dqk7v)", "Key:%5Cu003e%3Dqk7v", "Key:(zz%20OR%20%5C%3Cqk7v)"] {
            walk.asked.lock().unwrap().clear();
            assert_eq!(walk.get("viewer", &format!("{route}?q={text}")).await, (StatusCode::FORBIDDEN, crate::viewer_search::WHOLE_WORDS.to_string()), "{route} {text}");
            assert!(!walk.asked.lock().unwrap().iter().any(|(_, body)| body.contains("qk7v")), "{route} {text}");
        }
    }
    // Whoever types a pattern is told, on every route that takes a search text.
    for route in [
        "/api/v1/events q", "/api/v1/facets/{kind} q", "/api/v1/export/events.csv q", "/api/v1/export/commands.csv q", "/api/v1/export/history.json q", "/api/v1/search q", "/api/v1/alerts q",
        "/api/v1/alerts text", "/api/v1/payloads q", "/api/v1/campaigns q", "/api/v1/clusters q", "/api/v1/attackers q", "/api/v1/store/{name} q", "/api/v1/ioc/catalog q", "/api/v1/workbench/targets q",
    ] {
        assert!(refused.contains(route), "{route} does not say why: {refused:?}");
    }
    assert!(searched.len() >= 25, "only {} routes searched for the text: {searched:?}", searched.len());
}

/// An administrator's searches are what they were.
#[tokio::test]
async fn an_administrator_still_searches_for_parts() {
    let walk = Walk::new().await;
    for (address, wanted) in [
        ("/api/v1/events?q=url.path:*edtoken01*", "url.path:*edtoken01*"), ("/api/v1/search?q=edtoken01", "\"wildcard\":{\"url.path\""), ("/api/v1/search?q=edtoken01", "\"prefix\":{\"honeypot.session\":\"edtoken01\"}"),
        ("/api/v1/store/yara?q=*edtoken01*", "*edtoken01*"), ("/api/v1/alerts?text=edtoken01", "\"wildcard\":{\"Key\""), ("/api/v1/payloads?q=edtoken01", "\"wildcard\":{\"Kind\""), ("/api/v1/ioc/catalog?kind=command&q=edtoken01", "\"wildcard\":{\"honeypot.canonical_command\""),
    ] {
        walk.asked.lock().unwrap().clear();
        let (status, text) = walk.get("admin", address).await;
        assert_eq!(status, StatusCode::OK, "{address}: {text}");
        let asked = walk.asked.lock().unwrap().clone();
        assert!(asked.iter().any(|(_, body)| body.contains(wanted)), "{address}: {asked:?}");
        assert!(!asked.iter().any(|(_, body)| body.contains("decides_nothing")), "{address}: {asked:?}");
    }
}

/// A sample's first bytes as digits name no token either, on any route that
/// shows them, stored or read from the sample.
#[tokio::test]
async fn a_dump_of_a_sample_names_no_token() {
    let hash = "d".repeat(64);
    let script = format!("#!/bin/sh\nwget -q http://canary.test/x/{VEILED}/a.gif -O /tmp/.a\n");
    let digits: String = script.bytes().map(|byte| format!("{byte:02x}")).collect();
    let sample = json!({"Hash": hash, "hash": hash, "Kind": "shell script", "Size": script.len(), "size_bytes": script.len(), "MtimeUTC": "2026-12-01T10:00:00Z", "@timestamp": "2026-12-01T10:00:00Z",
        "Preview": crate::payload_inventory::hex_dump(script.as_bytes()), "data_base64": coded(script.as_bytes()), "file": {"hash": {"sha256": hash}},
        "ghidra": {"status": "completed", "memory_map": [{"start": "0x1000", "size": 4096, "hexdump_preview": {"hex": digits, "ascii": script.replace('\n', ".")}}]}});
    let app = Router::new().fallback(move |uri: axum::http::Uri, body: String| {
        let sample = sample.clone();
        async move {
            let document = if uri.path().starts_with("/dashboard-canarytokens-v1/") {
                json!({"id": VEILED, "hostname": format!("{VEILED}.{ZONE}")})
            } else {
                sample
            };
            let hits = json!({"_shards": {"total": 1, "successful": 1, "failed": 0}, "hits": {"total": {"value": 1, "relation": "eq"}, "hits": [{"_index": "stub", "_id": "stored", "_source": document, "sort": [1]}]}, "aggregations": {"tokens": {"buckets": []}}});
            let one = json!({"_index": "stub", "_id": "stored", "found": true, "_seq_no": 1, "_primary_term": 1, "_source": document});
            axum::Json(if uri.path().ends_with("/_field_caps") {
                json!({"fields": {}})
            } else if uri.path().ends_with("/_msearch") {
                json!({"responses": vec![hits; body.lines().count() / 2]})
            } else if uri.path().contains("/_doc/") {
                one
            } else {
                hits
            })
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    let walk = Walk::over(url, Asked::default());
    // The pairs of digits in an answer, put together again across its lines.
    let read = |text: &str| {
        let lines = text.replace("\\n", "\n").replace("\",\"", "\n");
        let columns = lines.lines().filter_map(|line| line.split_once("  ").map(|(_, rest)| rest.split('|').next().unwrap_or("").to_string()));
        let pairs = columns.flat_map(|column| column.split_whitespace().map_while(|pair| u8::from_str_radix(pair, 16).ok().filter(|_| pair.len() == 2)).collect::<Vec<u8>>());
        let unbroken = text.split('"').filter(|part| part.len() > 40 && part.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let unbroken = unbroken.flat_map(|part| (0..part.len() / 2).filter_map(|at| u8::from_str_radix(&part[2 * at..2 * at + 2], 16).ok()));
        String::from_utf8_lossy(&pairs.chain(unbroken).collect::<Vec<u8>>()).into_owned()
    };
    for address in [format!("/api/v1/payloads/{hash}"), format!("/api/v1/payloads/{hash}/static"), "/api/v1/payloads".into(), format!("/api/v1/ghidra/{hash}"), "/api/v1/store/ghidra-runs".into()] {
        let (status, text) = walk.get("admin", &address).await;
        assert_eq!(status, StatusCode::OK, "{address}: {text}");
        assert!(read(&text).contains(VEILED), "{address} shows no dump: {text}");
        let (status, text) = walk.get("viewer", &address).await;
        assert_eq!(status, StatusCode::OK, "{address}: {text}");
        let shown = read(&text);
        assert!(shown.contains("wget -q http"), "{address}: {shown}");
        assert!(names_a_token(&text).is_none() && names_a_token(&shown).is_none(), "{address}: {shown}\n{text}");
    }
}

/// However many viewers search and whatever their texts cost: few of these
/// searches run at once, on few shards, for a short time, and whoever gets no
/// answer is told why. An administrator waits for none of them, and neither
/// does another viewer for one account's.
#[tokio::test]
async fn viewers_searches_cannot_fill_elasticsearch() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let (running, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    struct Runs(Arc<AtomicUsize>);
    impl Drop for Runs {
        fn drop(&mut self) {
            self.0.fetch_sub(1, SeqCst);
        }
    }
    let (now, top) = (running.clone(), most.clone());
    let app = Router::new().fallback(move |uri: axum::http::Uri, body: String| {
        let (now, top) = (now.clone(), top.clone());
        async move {
            if body.contains("neverending") {
                assert!(uri.query().unwrap_or("").contains("max_concurrent_shard_requests"), "{uri}");
                top.fetch_max(now.fetch_add(1, SeqCst) + 1, SeqCst);
                let _runs = Runs(now);
                std::future::pending::<()>().await;
            }
            axum::Json(json!({"_shards": {"failed": 0}, "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}, "aggregations": {"tokens": {"buckets": []}},
                "fields": {"honeypot": {"flattened": {"type": "flattened", "searchable": true}}}}))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    let walk = Walk::over(url, Asked::default());
    let endless = |names: Vec<&'static str>| {
        let walk = &walk;
        futures::future::join_all(names.into_iter().enumerate().map(move |(n, name)| async move { walk.get_as(name, "viewer", &format!("/api/v1/events?q=neverending{n}")).await }))
    };
    let meanwhile = async {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        for (name, role) in [("bob", "viewer"), ("carol", "admin")] {
            let began = std::time::Instant::now();
            assert_eq!(walk.get_as(name, role, "/api/v1/events?q=root").await.0, StatusCode::OK);
            assert!(began.elapsed() < std::time::Duration::from_secs(1), "{name} waited {:?}", began.elapsed());
        }
    };
    let (mut answers, ()) = tokio::join!(endless(vec!["alice"; 8]), meanwhile);
    assert_eq!(most.load(SeqCst), 1, "one account");
    answers.extend(endless(vec!["alice", "bob", "dave", "erin"]).await);
    assert_eq!(most.load(SeqCst), 2, "several accounts");
    for (status, text) in &answers {
        assert_eq!(*status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(text.starts_with("this search takes too long") || text.starts_with("too many searches are running"), "{text}");
    }
    assert!(answers.iter().any(|(_, text)| text.starts_with("this search takes too long")));
    // The ones that ran out of time were ended, not left behind.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(running.load(SeqCst), 0);
}

/// Whoever sends a decoy texts of his own and reads them back learns nothing
/// about a token's id: no letters are counted off by what is replaced.
#[tokio::test]
async fn a_viewer_learns_nothing_from_a_guess() {
    let in_base64 = |lead: &str| coded(format!("{lead}https://canary.test/x/{VEILED}/a.gif").as_bytes());
    let guesses: Vec<String> = (6..12).map(|n| format!("[{}zz]", &VEILED[..n])).collect();
    let near = format!("[a{}zzzz]", &VEILED[..15]);
    let body = format!("{}{near}{} {} {}", guesses.concat(), in_base64(""), in_base64("a"), in_base64("ab"));
    let searches = Asked::default();
    let asked = searches.clone();
    let app = Router::new().fallback(move |uri: axum::http::Uri, sent: String| {
        asked.lock().unwrap().push((uri.to_string(), sent));
        let source = if uri.path().starts_with("/dashboard-canarytokens-v1") {
            json!({"id": VEILED, "hostname": "", "token_url": ""})
        } else {
            json!({"@timestamp": "2026-12-01T10:00:00.000Z", "event": {"sensor": "cowrie", "id": "own"}, "source": {"ip": "192.0.2.7"}, "honeypot": {"sensor": "cowrie", "eventid": "cowrie.command.input", "input": body}})
        };
        let hit = json!({"_index": "honeypot-v2-2026.12.01", "_id": "own", "_source": source, "sort": [1, "own", 1]});
        let answer = json!({"took": 7, "timed_out": false, "_shards": {"total": 1, "successful": 1, "failed": 0}, "hits": {"total": {"value": 1, "relation": "eq"}, "hits": [hit]},
            "aggregations": {"tokens": {"buckets": []}}, "fields": {"honeypot": {"flattened": {"type": "flattened", "searchable": true}}}});
        async move { axum::Json(answer) }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    let walk = Walk::over(url, Asked::default());

    // The answer repeats the viewer's own text as it is, right or wrong.
    for text in [&VEILED[..8], &VEILED[..14], &VEILED[..24], "veiledtokenzz"] {
        let (status, answer) = walk.get("viewer", &format!("/api/v1/search?q={text}")).await;
        assert_eq!((status, serde_json::from_str::<Value>(&answer).unwrap()["query"].as_str()), (StatusCode::OK, Some(text)), "{answer}");
    }

    let (status, answer) = walk.get("viewer", "/api/v1/export/history.json").await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    // Few letters in common can be chance, or a guess: they stay. More of
    // them take the whole run with them, and the coded texts too.
    for guess in &guesses {
        assert!(answer.contains(guess.as_str()), "{guess} in {answer}");
    }
    assert!(answer.contains(&format!("{}[[redacted]]", guesses.last().unwrap())), "{answer}");
    for lead in ["", "a", "ab"] {
        assert!(!answer.contains(&in_base64(lead)[..40]), "{lead:?}: {answer}");
    }
    // Neither the time a search took nor a changing order is part of it.
    let answer: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(answer.as_object().unwrap().keys().collect::<Vec<_>>(), ["hits"]);
    let sort = searches.lock().unwrap().iter().filter_map(|(_, sent)| serde_json::from_str::<Value>(sent).ok()).find(|sent| sent["sort"].as_array().is_some_and(|sort| sort.len() > 1));
    assert!(sort.is_some(), "events of the same time have an order");
}

/// A list of tokens that does not answer holds nobody up for longer than the
/// one limit, whoever they waited behind.
#[tokio::test]
async fn a_token_list_that_hangs_holds_a_viewer_up_once() {
    let hanging = Router::new().fallback(std::future::pending::<StatusCode>);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move { axum::serve(listener, hanging).await.ok() });
    let walk = Walk::over(url, Asked::default());
    for known in [false, true] {
        if known {
            crate::canary_values::seed(&walk.state.es);
        }
        let waits = (0..4u64).map(|turn| {
            let state = walk.state.clone();
            async move {
                tokio::time::sleep(std::time::Duration::from_millis(turn * 900)).await;
                let began = std::time::Instant::now();
                (crate::canary_values::current(&state).await.is_ok(), began.elapsed())
            }
        });
        for (answered, waited) in futures::future::join_all(waits).await {
            assert_eq!(answered, known);
            assert!(waited < std::time::Duration::from_millis(3500), "waited {waited:?}");
        }
    }
}

/// Without the token records nothing can be left out, so a viewer is not
/// answered; an administrator's read does not depend on them.
#[tokio::test]
async fn a_viewer_is_not_answered_while_the_token_records_are_unread() {
    let walk = Walk::over("http://127.0.0.1:9/no-token-records".to_string(), Asked::default());
    let (status, text) = walk.get("viewer", "/api/v1/canarytokens/types").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{text}");
    let (status, text) = walk.get("admin", "/api/v1/canarytokens/types").await;
    assert_eq!(status, StatusCode::OK, "{text}");
}

/// A generated report says at its making whether it names a token: its file
/// cannot be redacted afterwards.
#[tokio::test]
async fn a_report_is_marked_by_what_it_is_drawn_from() {
    let definition = |title: &str| {
        serde_json::from_value::<crate::reports_store::ReportDefinition>(json!({"id": "d", "name": "weekly", "template": "executive", "theme": "dark",
            "branding": {"title": title}}))
        .unwrap()
    };
    let empty = Router::new().fallback(|| async {
        axum::Json(json!({"_shards": {"total": 1, "successful": 1, "failed": 0}, "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}, "found": false, "result": "created"}))
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
    let url = format!("http://{}", listener.local_addr().expect("stub addr"));
    tokio::spawn(async move { axum::serve(listener, empty).await.ok() });
    let quiet = Walk::over(url, Asked::default());
    let plain = crate::reports_api::render_definition_to_stored(&quiet.state, &definition("Weekly"), "manual", None).await.expect("renders");
    assert!(plain.viewer_readable);

    let walk = Walk::new().await;
    let naming = crate::reports_api::render_definition_to_stored(&walk.state, &definition("Weekly"), "manual", None).await.expect("renders");
    assert!(!naming.viewer_readable);
}

/// Every form a recording is handed out in, the frames read one after another.
#[tokio::test]
async fn a_viewer_s_recording_names_no_token() {
    let walk = Walk::new().await;
    let read = |role: &'static str, tail: &'static str| {
        let walk = &walk;
        async move {
            let address = format!("/api/v1/recordings/{}{tail}", "a".repeat(64));
            let (status, text) = walk.get(role, &address).await;
            assert_eq!(status, StatusCode::OK, "{role} {address}: {text}");
            text
        }
    };
    let frames = |cast: &str| cast.lines().skip(1).map(|line| serde_json::from_str::<Value>(line).unwrap()[2].as_str().unwrap().to_string()).collect::<String>();
    for role in ["viewer", "admin"] {
        let replay: Value = serde_json::from_str(&read(role, "").await).unwrap();
        let ttylog = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, replay["ttylog_base64"].as_str().unwrap()).unwrap();
        let shown = [frames(&read(role, "/cast").await), played(read(role, "/raw").await.as_bytes()), replay["transcript"].as_str().unwrap().to_string(), played(&ttylog)];
        for text in shown {
            assert_eq!(text.matches(VEILED).count(), if role == "admin" { 2 } else { 0 }, "{role}: {text}");
            assert!(text.contains("wget https://canary.test/x/"), "{role}: {text}");
        }
    }
}

/// The token records as a test hands them out: the ids minted, and whether a
/// shard of their index failed.
type Records = Arc<std::sync::Mutex<(Vec<&'static str>, u64)>>;

async fn records_stub(records: Records) -> String {
    let app = Router::new().fallback(move |uri: axum::http::Uri| {
        let records = records.clone();
        async move {
            let (ids, failed) = records.lock().unwrap().clone();
            let minted = uri.path().starts_with("/dashboard-canarytokens-v1/");
            let documents: Vec<Value> = if minted {
                ids.iter().map(|id| json!({"_id": id, "_source": {"id": id}, "sort": [1]})).collect()
            } else {
                let path = ["hush", "veiledtoken0123456789abcd", "newtoken9876543210gfedcba"].map(|id| format!("/x/{id}")).join(" ");
                vec![json!({"_id": "p", "_index": "traefik-v1-r", "sort": [1], "_source": {"@timestamp": "2026-12-01T10:00:00.000Z", "event": {"sensor": "traefik"}, "source": {"ip": "192.0.2.7"}, "url": {"path": path}}})]
            };
            let failed = if minted { failed } else { 0 };
            axum::Json(json!({"timed_out": false, "_shards": {"total": 2, "successful": 2 - failed, "failed": failed},
                "hits": {"total": {"value": documents.len(), "relation": "eq"}, "hits": documents}, "aggregations": {"tokens": {"buckets": []}}}))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
    let url = format!("http://{}", listener.local_addr().expect("stub addr"));
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    url
}

/// A read of the records that is not whole is no read: it neither answers a
/// first viewer nor takes away what is known. A token made since is hidden
/// from the next request.
#[tokio::test]
async fn the_token_records_are_read_whole_and_for_every_request() {
    let records = Records::new(std::sync::Mutex::new((vec![VEILED], 1)));
    let walk = Walk::over(records_stub(records.clone()).await, Asked::default());
    let (status, text) = walk.get("viewer", "/api/v1/events").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "a first read with a failed shard: {text}");

    records.lock().unwrap().1 = 0;
    let (status, text) = walk.get("viewer", "/api/v1/events").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(!text.contains(VEILED) && text.contains("newtoken"), "{text}");

    *records.lock().unwrap() = (Vec::new(), 1);
    let (status, text) = walk.get("viewer", "/api/v1/events").await;
    assert_eq!(status, StatusCode::OK, "a later read that fails keeps the known ids: {text}");
    assert!(!text.contains(VEILED), "{text}");

    *records.lock().unwrap() = (vec!["newtoken9876543210gfedcba"], 0);
    let (status, text) = walk.get("viewer", "/api/v1/events").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(!text.contains("newtoken") && !text.contains(VEILED), "the new one is hidden at once, the gone one still: {text}");
}
