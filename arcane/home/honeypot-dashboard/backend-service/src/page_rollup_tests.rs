//! #3910: the snapshot-served handlers against a stand-in Elasticsearch.
//!
//! Each test stores page documents the way the worker does
//! (`page_rollup::snapshot_doc`), answers every `_search` with a fixed live
//! answer, and records which searches the handler made. A fresh snapshot
//! must answer without a search and parse exactly like the live answer; a
//! stale, foreign-schema or missing snapshot must send the handler to its
//! live search; a parameterised request must stay live; and the worker must
//! not store a partial answer.
//!
//! No test writes `HONEYPOT_SELF_IPS` (#4319: the one that needs a list sets a
//! per-thread override), so the fleet address list cannot change between
//! building a snapshot and the handler checking it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::Router;
use chrono::{Duration, Utc};
use serde_json::{json, Value};

use crate::page_rollup::{self, snapshot_doc};
use crate::{audit, config_history, es, obs, trust, AppState};

#[derive(Default)]
struct Seen {
    preference_reads: usize,
    searches: Vec<String>,
    writes: Vec<String>,
    prunes: Vec<Value>,
}

struct Stub {
    docs: HashMap<String, Value>,
    answer: Value,
    seen: Mutex<Seen>,
}

async fn answer(
    State(stub): State<Arc<Stub>>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> axum::response::Response {
    let path = uri.path().to_string();
    if path == "/dashboard-users-v1/_doc/users" {
        stub.seen.lock().unwrap().preference_reads += 1;
        return axum::Json(json!({"_source":{"payload":{"users":[
            {"subject":"alice","preferences":{"timezone":"Europe/Berlin"}}
        ]}}})).into_response();
    }
    if path == "/geo-rollup-v1/_doc/current" && method == Method::GET {
        if let Some(doc) = stub.docs.get("geo") {
            return axum::Json(json!({"_source": doc})).into_response();
        }
    }
    if let Some(id) = path.strip_prefix(&format!("/{}/_doc/", page_rollup::INDEX)) {
        if method == Method::GET {
            return match stub.docs.get(id) {
                Some(doc) => axum::Json(json!({"_id": id, "found": true, "_seq_no": 1, "_primary_term": 1, "_source": doc})).into_response(),
                None => (StatusCode::NOT_FOUND, axum::Json(json!({"_id": id, "found": false}))).into_response(),
            };
        }
        stub.seen.lock().unwrap().writes.push(id.to_string());
        return (
            StatusCode::CREATED,
            axum::Json(json!({"result": "created"})),
        )
            .into_response();
    }
    if path == format!("/{}/_delete_by_query", page_rollup::INDEX) {
        let query = serde_json::from_slice(&body).unwrap();
        stub.seen.lock().unwrap().prunes.push(query);
        return axum::Json(json!({"deleted": 1})).into_response();
    }
    if path.ends_with("/_search") {
        stub.seen.lock().unwrap().searches.push(path);
        if let Some(next) = stub.docs.get("source_tail") {
            let query: Value = serde_json::from_slice(&body).unwrap();
            let ips = &query["aggs"]["ips"];
            assert_eq!(ips["composite"]["size"], 1000);
            assert_eq!(ips["aggs"]["org"]["terms"]["field"], "source.as.organization_name");
            if let Some(after) = ips["composite"].get("after") {
                assert_eq!(after["ip"], "192.0.5.231");
                return axum::Json(next.clone()).into_response();
            }
        }
        return axum::Json(stub.answer.clone()).into_response();
    }
    (
        StatusCode::NOT_FOUND,
        axum::Json(json!({"error": "not stubbed"})),
    )
        .into_response()
}

async fn state_with(docs: HashMap<String, Value>, live: Value) -> (AppState, Arc<Stub>) {
    let stub = Arc::new(Stub {
        docs,
        answer: live,
        seen: Mutex::new(Seen::default()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let url = format!("http://{}", listener.local_addr().expect("stub addr"));
    let app = Router::new().fallback(answer).with_state(stub.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    (state_at(&url), stub)
}

/// A state whose Elasticsearch does not answer, for tests that never ask it.
pub(crate) fn offline_state() -> AppState {
    state_at("http://127.0.0.1:1")
}

pub(crate) fn state_at(url: &str) -> AppState {
    AppState {
        es: Arc::new(es::Es::connect(url).expect("client")),
        trust: Arc::new(trust::Trust::bff_only(None)),
        audit: Arc::new(audit::AuditLogger::new(
            std::env::temp_dir().join("apiary-3910-audit.jsonl"),
        )),
        config_history: Arc::new(config_history::ConfigHistory::new(
            std::env::temp_dir().join("apiary-3910-history.jsonl"),
        )),
        observability: Arc::new(obs::Obs::new(String::new())),
    }
}

fn searches(stub: &Stub) -> Vec<String> {
    stub.seen.lock().unwrap().searches.clone()
}

/// An Elasticsearch answer carrying `aggregations`.
fn es_answer(aggregations: Value) -> Value {
    json!({
        "took": 12,
        "timed_out": false,
        "_shards": {"total": 3, "successful": 3, "failed": 0},
        "hits": {"total": {"value": 42, "relation": "eq"}, "hits": []},
        "aggregations": aggregations
    })
}

fn stacks(key: &str, ips: u64) -> Value {
    es_answer(
        json!({"stacks": {"buckets": [{"key": key, "doc_count": ips * 10, "ips": {"value": ips}}]}}),
    )
}

fn fresh(id: &str, result: &Value) -> (String, Value) {
    (
        id.to_string(),
        snapshot_doc(id, Utc::now() - Duration::seconds(30), result),
    )
}

async fn tcp_stack(state: AppState) -> Value {
    let response = crate::charts::tcp_stack_clusters(State(state))
        .await
        .expect("200");
    serde_json::to_value(&response.0).unwrap()
}

#[tokio::test]
async fn a_recent_snapshot_answers_without_a_search_and_parses_like_live() {
    let snapshot = stacks("t_snapshot", 7);
    let (state, stub) = state_with(
        HashMap::from([fresh(page_rollup::TCP_STACK_CLUSTERS, &snapshot)]),
        stacks("t_live", 3),
    )
    .await;
    assert_eq!(
        tcp_stack(state.clone()).await,
        json!([{"name": "t_snapshot", "value": 7}])
    );
    assert!(
        searches(&stub).is_empty(),
        "served from the snapshot: {:?}",
        searches(&stub)
    );

    let metrics = state.observability.metrics.render();
    assert!(metrics.contains(r#"apiary_backend_page_live_fallbacks_total{page="tcp-stack-clusters"} 0"#));

    // The same answer read live gives the same payload.
    let (state, stub) = state_with(HashMap::new(), snapshot).await;
    assert_eq!(
        tcp_stack(state).await,
        json!([{"name": "t_snapshot", "value": 7}])
    );
    assert_eq!(searches(&stub).len(), 1);
}

#[tokio::test]
async fn a_stale_foreign_or_missing_snapshot_falls_back_to_the_live_search() {
    let id = page_rollup::TCP_STACK_CLUSTERS;
    let snapshot = stacks("t_snapshot", 7);
    let stale = snapshot_doc(id, Utc::now() - Duration::seconds(901), &snapshot);
    let mut schema = snapshot_doc(id, Utc::now(), &snapshot);
    schema["schema"] = json!(1);
    let mut request = snapshot_doc(id, Utc::now(), &snapshot);
    request["request"] = json!("written for another request");
    for (case, docs) in [
        ("stale", HashMap::from([(id.to_string(), stale)])),
        ("schema", HashMap::from([(id.to_string(), schema)])),
        ("request", HashMap::from([(id.to_string(), request)])),
        ("missing", HashMap::new()),
    ] {
        let (state, stub) = state_with(docs, stacks("t_live", 3)).await;
        assert_eq!(
            tcp_stack(state.clone()).await,
            json!([{"name": "t_live", "value": 3}]),
            "{case}"
        );
        assert_eq!(searches(&stub).len(), 1, "{case}: one live search");
        let metrics = state.observability.metrics.render();
        let expired = u8::from(case == "stale");
        assert!(metrics.contains(&format!(r#"apiary_backend_page_live_fallbacks_total{{page="{id}"}} 1"#)));
        assert!(metrics.contains(&format!(r#"apiary_backend_page_expired_reads_total{{page="{id}"}} {expired}"#)));
        assert_eq!(metrics.contains("apiary_backend_page_last_read_age_ms{"), case != "missing");
    }
}

#[tokio::test]
async fn only_the_unfiltered_explorer_reads_the_facet_snapshots() {
    let snapshot = es_answer(json!({"sensors": {"buckets": [{"key": "cowrie", "doc_count": 5}]}}));
    let providers =
        es_answer(json!({"providers": {"buckets": [{"key": "hosting", "doc_count": 4}]}}));
    let docs = HashMap::from([
        fresh(page_rollup::FACETS_EVENTS, &snapshot),
        fresh(page_rollup::FACETS_EVENTS_PROVIDERS, &providers),
    ]);
    let live = es_answer(json!({"sensors": {"buckets": [{"key": "dionaea", "doc_count": 9}]}}));

    // What the events page sends: `offset=0`, no filter.
    let (state, stub) = state_with(docs.clone(), live.clone()).await;
    let default = serde_json::from_value(json!({"offset": 0})).unwrap();
    let facets = crate::facets::get(State(state), Path("events".to_string()), Query(default))
        .await
        .expect("200")
        .0;
    assert!(searches(&stub).is_empty(), "{:?}", searches(&stub));
    assert_eq!(
        (
            facets.total,
            facets.sensors[0].value.as_str(),
            facets.providers[0].value.as_str()
        ),
        (42, "cowrie", "hosting")
    );

    // A filter makes it another request: live, both searches.
    let (state, stub) = state_with(docs, live).await;
    let filtered = serde_json::from_value(json!({"sensor": "cowrie"})).unwrap();
    let facets = crate::facets::get(State(state), Path("events".to_string()), Query(filtered))
        .await
        .expect("200")
        .0;
    assert_eq!(searches(&stub).len(), 2);
    assert_eq!(facets.sensors[0].value, "dionaea");
}

#[tokio::test]
async fn only_the_hubs_catalog_request_reads_the_ioc_snapshot() {
    let docs = HashMap::from([fresh(page_rollup::IOC_CATALOG, &es_answer(json!({})))]);
    let call = |query: Value, docs: HashMap<String, Value>| async move {
        let (state, stub) = state_with(docs, es_answer(json!({}))).await;
        let query = serde_json::from_value(query).unwrap();
        let response = crate::entity_details::ioc_catalog(State(state), Query(query)).await;
        assert!(response.is_ok());
        searches(&stub).len()
    };
    assert_eq!(
        call(json!({"size": 100, "range": "30d"}), docs.clone()).await,
        0
    );
    assert_eq!(
        call(json!({"size": 100, "range": "7d"}), docs.clone()).await,
        1
    );
    assert_eq!(
        call(
            json!({"size": 100, "range": "30d", "kind": "hash"}),
            docs.clone()
        )
        .await,
        1
    );
    assert_eq!(
        call(json!({}), docs).await,
        1,
        "the endpoint default (7d, 25) is not the hub's request"
    );
}

#[tokio::test]
async fn each_ics_protocol_falls_back_on_its_own() {
    let fns = |key: &str| es_answer(json!({"fn": {"buckets": [{"key": key, "doc_count": 2}]}}));
    let docs = HashMap::from([fresh("ics-functions-modbus", &fns("READ_COILS"))]);
    let (state, stub) = state_with(docs, fns("live")).await;
    let bar = crate::charts::ics_functions(State(state))
        .await
        .expect("200")
        .0;
    assert_eq!(
        bar.categories,
        vec![
            "modbus: READ_COILS",
            "s7comm: live",
            "dnp3: live",
            "iec104: live"
        ]
    );
    assert_eq!(
        searches(&stub).len(),
        3,
        "only the three protocols without a snapshot"
    );
}

#[tokio::test]
async fn the_sankey_snapshot_answers_before_the_rollup() {
    let groups = es_answer(json!({
        "sessions": {"buckets": [{"key": "s1", "doc_count": 3, "techs": {"buckets": [{"key": "T1110"}, {"key": "T1059"}]}}]},
        "ips": {"buckets": []}
    }));
    let (state, stub) = state_with(
        HashMap::from([fresh(page_rollup::KILL_CHAIN_SANKEY, &groups)]),
        es_answer(json!({})),
    )
    .await;
    let data = serde_json::to_value(
        crate::kill_chain::sankey(State(state), axum::extract::Query(Default::default()))
            .await
            .expect("200")
            .0,
    )
    .unwrap();
    assert!(searches(&stub).is_empty(), "{:?}", searches(&stub));
    assert_eq!(
        data["nodes"],
        json!([{"name": "Execution"}, {"name": "Credential Access"}])
    );
    assert_eq!(
        data["links"],
        json!([{"source": "Execution", "target": "Credential Access", "value": 1}])
    );
}

#[tokio::test]
async fn page_refresh_precedes_bucket_work_and_coverage_consumes_the_budget() {
    use crate::rollups;
    use std::time::Duration as Span;

    let (state, stub) = state_with(HashMap::new(), es_answer(json!({}))).await;
    page_rollup::write_cycle(&state).await;
    let pages = searches(&stub);
    stub.seen.lock().unwrap().searches.clear();
    rollups::run_cycle(&state, Span::ZERO).await;
    let cycle = searches(&stub);
    assert!(cycle.starts_with(&pages));
    assert!(cycle.len() > pages.len());
    assert!(!cycle.iter().any(|path| path.contains(rollups::OVERVIEW_INDEX)));

    // The scan reports a completely empty index. With one nanosecond
    // left the HTTP round trip alone exhausts the budget.
    stub.seen.lock().unwrap().searches.clear();
    let count = rollups::backfill(&state, Utc::now(), &[], Span::from_nanos(1)).await;
    assert_eq!(count, 0);
    assert_eq!(searches(&stub).len(), 1);
    assert!(searches(&stub)[0].contains(rollups::OVERVIEW_INDEX));
}

#[tokio::test]
async fn the_worker_stores_complete_answers_and_skips_partial_ones() {
    let mut result = es_answer(json!({"ips": {"buckets": []}, "source_events": {
        "doc_count": 0,
        "countries": {"buckets": [], "sum_other_doc_count": 0, "doc_count_error_upper_bound": 0}
    }}));
    let (state, stub) = state_with(HashMap::new(), result.clone()).await;
    page_rollup::write_cycle(&state).await;
    let pages = stub.seen.lock().unwrap().writes.len();
    assert_eq!(pages, searches(&stub).len(), "one write per page searched");
    assert!(pages >= 17);

    result["aggregations"]["source_events"]["countries"]["sum_other_doc_count"] = json!(1);
    let (state, stub) = state_with(HashMap::new(), result).await;
    page_rollup::write_cycle(&state).await;
    {
        let seen = stub.seen.lock().unwrap();
        assert_eq!(seen.writes.len(), pages - 1);
        assert!(!seen.writes.iter().any(|id| id == page_rollup::SOURCES));
    }

    let mut partial = es_answer(json!({"x": {"value": 1}}));
    partial["_shards"]["failed"] = json!(1);
    let (state, stub) = state_with(HashMap::new(), partial).await;
    page_rollup::write_cycle(&state).await;
    assert!(
        stub.seen.lock().unwrap().writes.is_empty(),
        "a partial answer is never stored"
    );
}

/// #5132: a page that is renamed or removed leaves its document behind, which
/// nothing renews again. The cycle removes it, and only it: a registered
/// page whose refresh failed keeps its old snapshot for the freshness watch.
#[tokio::test]
async fn the_worker_removes_the_documents_of_pages_it_no_longer_has() {
    let mut partial = es_answer(json!({"x": {"value": 1}}));
    partial["_shards"]["failed"] = json!(1);
    let (state, stub) = state_with(HashMap::new(), partial).await;
    page_rollup::write_cycle(&state).await;

    let seen = stub.seen.lock().unwrap();
    assert!(seen.writes.is_empty(), "no page was refreshed");
    assert_eq!(seen.prunes.len(), 1, "one sweep a cycle");
    let must_not = &seen.prunes[0]["query"]["bool"]["must_not"];
    let kept = must_not[0]["ids"]["values"].as_array().expect("kept ids");
    assert_eq!(kept.len(), seen.searches.len(), "every page it has, refreshed or not");
    assert!(kept.contains(&json!(page_rollup::SOURCE_HEALTH)));
    assert!(!kept.contains(&json!("source-health-modbus")));
}

#[tokio::test]
async fn kpis_without_rollup_coverage_read_the_fallback_snapshot() {
    let mut answer = es_answer(
        json!({"last24h": {"doc_count": 30, "hourly": {"buckets": []}}, "previous24h": {"doc_count": 12}}),
    );
    answer["hits"]["total"]["value"] = json!(42);
    let docs = HashMap::from([fresh(page_rollup::OVERVIEW_KPIS, &answer)]);
    // The stand-in has no rollup hours, so the handler takes its fallback.
    let (state, stub) = state_with(docs, es_answer(json!({}))).await;
    let kpis =
        serde_json::to_value(crate::overview::kpis_24h(state).await.expect("200").0).unwrap();
    assert_eq!(
        searches(&stub),
        vec!["/overview-rollup-v1/_search".to_string()],
        "only the rollup probe"
    );
    assert_eq!(
        (
            kpis["total"].as_u64(),
            kpis["last24h"].as_u64(),
            kpis["previous24h"].as_u64()
        ),
        (Some(42), Some(30), Some(12))
    );
}

#[tokio::test]
async fn source_page_reuses_the_snapshot_even_when_the_map_is_empty() {
    let mut source = es_answer(json!({"ips": {"buckets": []}, "source_events": {
        "doc_count": 3,
        "countries": {
            "buckets": [{"key":"DE","doc_count":2},{"key":"-","doc_count":1}],
            "sum_other_doc_count": 0, "doc_count_error_upper_bound": 0
        }
    }}));
    source["rows"] = json!([]);
    let (id, doc) = fresh(page_rollup::SOURCES, &source);
    let generated = doc["generated_at"].clone();
    let (state, _) = state_with(HashMap::from([(id, doc)]), es_answer(json!({
        "points": {"doc_count": 0, "by_place": {"buckets": []}}
    }))).await;
    let page = crate::sources_list::page(State(state), None, axum::extract::Query(Default::default())).await.unwrap().0;
    assert_eq!(page["country_coverage"]["as_of"], generated);
    assert_eq!(page["country_coverage"]["unknown_events"], 1);
    assert_eq!(page["map_window_hours"], 48);
    assert_eq!(page["map_points"], json!([]));
    assert_eq!(page["stats"]["countries"], 1);
    assert_eq!(page["by_country"][0]["events"], 2);
}

#[tokio::test]
async fn a_quiet_geo_snapshot_skips_the_live_search_and_partial_live_results_fail() {
    let end = Utc::now() - Duration::seconds(60);
    let doc = json!({
        "generation": end.timestamp_micros(), "window_start": end - Duration::hours(24),
        "window_end": end, "completed_at": end, "source_status": "complete",
        "row_count": 0, "rows": []
    });
    let mut partial = es_answer(json!({"points": {"doc_count": 0, "by_place": {"buckets": []}}}));
    partial["_shards"]["failed"] = json!(1);
    let map = |state| crate::dashboard::dashboard(State(state), Query(crate::dashboard::DashboardQuery { parts: Some("map_points".into()) }));
    let (state, stub) = state_with(HashMap::from([("geo".into(), doc)]), partial.clone()).await;
    let page = map(state.clone()).await.unwrap().0;
    assert!(page.map_points.is_empty());
    assert!(page.map_snapshot_age_seconds.unwrap() >= 60);
    assert!(searches(&stub).is_empty());
    assert!(crate::rollups::geo::refresh(&state).await.is_err());
    assert!(state.observability.metrics.render().contains("apiary_backend_geo_rejected_publications_total 1"));
    assert!(map(state).await.unwrap().0.map_points.is_empty());

    let (state, _) = state_with(HashMap::new(), partial).await;
    assert!(matches!(map(state.clone()).await, Err((StatusCode::BAD_GATEWAY, _))));
    assert!(state.observability.metrics.render().contains("apiary_backend_geo_live_fallbacks_total 1"));
}

#[tokio::test]
async fn source_export_matches_all_filtered_pages_including_the_second_batch() {
    use crate::{exports, sources_list};
    let first: Vec<_> = (0..1000).map(|i| json!({
        "key": {"ip": format!("192.0.{}.{}", 2 + i / 256, i % 256)}, "doc_count": 2,
        "country": {"buckets": [{"key":"FR"}]},
    })).collect();
    let tail: Vec<_> = (1..=3).map(|i| json!({
        "key": {"ip": format!("203.0.113.{i}")}, "doc_count": 1,
        "country": {"buckets": [{"key":"DE"}]}, "org": {"buckets": [{"key":"Rare + Co"}]},
    })).collect();
    let first = es_answer(json!({"ips": {"buckets": first, "after_key": {"ip":"192.0.5.231"}}}));
    let tail = es_answer(json!({"ips": {"buckets": tail}}));
    let (state, stub) = state_with(HashMap::from([("source_tail".into(), tail)]), first).await;
    let snapshot = sources_list::population(&state, Utc::now()).await.unwrap();
    assert_eq!(searches(&stub).len(), 2);
    // #4951: past the cap the busiest stay and the total still counts all.
    let capped = sources_list::walk(&state, Utc::now(), 400, std::time::Duration::from_secs(60)).await.unwrap();
    assert_eq!(capped["rows"].as_array().unwrap().len(), 400);
    assert_eq!(capped["rows"][0]["events"], 2);
    assert_eq!(capped["aggregations"]["unique"]["value"], 1003);
    assert!(sources_list::walk(&state, Utc::now(), 400, std::time::Duration::ZERO).await.is_err(), "the walk has a time limit");
    let docs = HashMap::from([fresh(page_rollup::SOURCES, &snapshot)]);
    let (state, _) = state_with(docs, es_answer(json!({"points": {"doc_count": 0, "by_place": {"buckets": []}}}))).await;
    for (q, expected, cap) in [
        (None, 1003, 5000), (Some("203.0.113."), 3, 3), (Some("  rArE + co "), 3, 2),
        (Some("de"), 3, 5000), (Some("d"), 0, 5000), (Some("  "), 1003, 2),
    ] {
        let mut addresses = Vec::new();
        for page in 1..=6 {
            let query = sources_list::PageQuery {
                q: q.map(str::to_owned), page: Some(page), size: Some(if expected > 3 { 200 } else { 2 }), tz: None,
            };
            let answer = sources_list::page(State(state.clone()), None, Query(query)).await.unwrap().0;
            addresses.extend(answer["rows"].as_array().unwrap().iter().map(|r| r["ip"].as_str().unwrap().to_string()));
            if answer["pages"] == page { break; }
        }
        assert_eq!(addresses.len(), expected, "{q:?}");
        let snapshot = sources_list::sources(&state).await.unwrap();
        let response = exports::source_response(&snapshot.listed, q, cap);
        assert_eq!(response.headers()["x-export-state"], if expected > cap { "limited" } else { "complete" });
        assert_eq!(response.headers()["x-export-limit"], cap.to_string());
        assert_eq!(response.headers()["x-export-rows"], expected.min(cap).to_string());
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let mut lines = std::str::from_utf8(&bytes).unwrap().lines();
        assert_eq!(lines.next(), Some("ip,country,events,logins,sessions,sensors,first,last"));
        assert!(lines.map(|line| line.split(',').next().unwrap()).eq(addresses.iter().take(cap)));
    }
}

fn no_map() -> Value {
    es_answer(json!({"points": {"doc_count": 0, "by_place": {"buckets": []}}}))
}

fn source_rows(events: u64) -> Value {
    json!([{"ip": "192.0.2.1", "country": "NL", "events": events, "logins": 0, "sessions": 1,
        "sensors": ["cowrie"], "first": "2026-12-20T00:00:00.000Z", "last": "2026-12-21T00:00:00.000Z", "org": "Example"}])
}

/// #4951: when the worker stops renewing the snapshot, a request serves the
/// last one and says how old it is. It searches nothing for the list.
#[tokio::test]
async fn an_old_source_snapshot_is_served_with_its_age() {
    let mut source = es_answer(json!({"unique": {"value": 1}, "source_events": {"doc_count": 0, "countries": {
        "buckets": [], "sum_other_doc_count": 0, "doc_count_error_upper_bound": 0
    }}}));
    source["rows"] = source_rows(7);
    let doc = snapshot_doc(page_rollup::SOURCES, Utc::now() - Duration::hours(3), &source);
    let (state, stub) = state_with(HashMap::from([(page_rollup::SOURCES.to_string(), doc)]), no_map()).await;
    let load = || crate::sources_list::page(State(state.clone()), None, Query(Default::default()));
    let page = load().await.unwrap().0;
    assert_eq!(page["rows"][0]["ip"], "192.0.2.1");
    assert!(page["snapshot_age_seconds"].as_i64().unwrap() >= 3 * 3600);
    assert!(page["listed_note"].as_str().unwrap().contains("The list is 3 hours old"));
    let fleet = searches(&stub).iter().filter(|path| path.contains("suricata-v2")).count();
    assert_eq!(fleet, 1, "the map's search only: {:?}", searches(&stub));
    let metrics = state.observability.metrics.render();
    assert!(metrics.contains("apiary_backend_page_expired_reads_total{page=\"sources\"} 1"), "{metrics}");
    // `/api/v1/sources` promises recent data, so it does not take the old one.
    assert!(crate::sources_list::recent(&state).await.is_none());
}

/// #4951: with no usable snapshot (none, too old, or in the layout before
/// this one) a request reads the busiest addresses in one search.
#[tokio::test]
async fn without_a_snapshot_the_source_page_reads_the_busiest_and_says_so() {
    let live = es_answer(json!({
        "unique": {"value": 53_577},
        "ips": {"buckets": [{"key": "192.0.2.9", "doc_count": 12, "org": {"buckets": [{"key": "Example"}]}}]},
        "source_events": {"doc_count": 12, "countries": {
            "buckets": [{"key": "NL", "doc_count": 12}], "sum_other_doc_count": 0, "doc_count_error_upper_bound": 0
        }},
        "points": {"doc_count": 0, "by_place": {"buckets": []}}
    }));
    let mut old = es_answer(json!({"unique": {"value": 1}}));
    old["rows"] = source_rows(7);
    let too_old = snapshot_doc(page_rollup::SOURCES, Utc::now() - Duration::hours(25), &old);
    let mut buckets = snapshot_doc(page_rollup::SOURCES, Utc::now(), &live);
    buckets["request"] = json!("the fingerprint of the bucket layout");
    for doc in [None, Some(too_old), Some(buckets)] {
        let docs = doc.into_iter().map(|doc| (page_rollup::SOURCES.to_string(), doc)).collect();
        let (state, stub) = state_with(docs, live.clone()).await;
        let page = crate::sources_list::page(State(state.clone()), None, Query(Default::default())).await.unwrap().0;
        assert_eq!(page["rows"][0]["ip"], "192.0.2.9");
        assert_eq!(page["truncated"], true);
        assert_eq!(page["stats"]["unique"], 53_577);
        assert!(page["listed_note"].as_str().unwrap().contains("The busiest 1 of 53,577 sources are listed."));
        let fleet = searches(&stub).iter().filter(|path| path.contains("suricata-v2")).count();
        assert!(fleet <= 2, "one search for the list, one for the map: {:?}", searches(&stub));
        let response = crate::exports::ips_csv(State(state), Query(serde_json::from_value(json!({"q": "NL"})).unwrap()))
            .await.unwrap().into_response();
        assert_eq!(response.headers()["x-export-state"], "limited", "a truncated list may lack matches");
    }
}

#[tokio::test]
async fn only_overview_regions_formatting_timestamps_read_preferences() {
    use crate::overview_page::{page, PageQuery};
    let (state, stub) = state_with(HashMap::new(), es_answer(json!({}))).await;
    let actor = trust::VerifiedActor {
        subject: "alice".into(),
        username: "alice".into(),
        role: trust::Role::Viewer,
    };
    let load = |part: &str, custom: bool| {
        let q = PageQuery {
            part: part.into(),
            tz: Some("Asia/Tokyo".into()),
            from: custom.then(|| "2026-01-01T00:00:00Z".into()),
            to: custom.then(|| "2026-01-02T00:00:00Z".into()),
            ..Default::default()
        };
        page(State(state.clone()), Some(axum::Extension(actor.clone())), Query(q))
    };
    let reads = || stub.seen.lock().unwrap().preference_reads;
    for part in ["activity", "origins", "vectors"] {
        let _ = load(part, false).await.unwrap();
        assert_eq!(reads(), 0, "{part}");
    }
    assert!(matches!(load("unknown", false).await, Err((StatusCode::BAD_REQUEST, _))));
    assert_eq!(reads(), 0);
    let head = load("head", false).await.unwrap().0;
    assert_eq!(reads(), 1);
    assert!(matches!(head["zone"].as_str(), Some("CET" | "CEST")));
    let vectors = load("vectors", true).await.unwrap().0;
    assert_eq!(reads(), 2);
    assert!(vectors["empty_text"].as_str().unwrap().contains("01:00:00"));
}

#[tokio::test]
async fn sensor_summary_skips_the_history_search_but_legacy_pages_keep_it() {
    use crate::page_compose::sensor_page;
    use axum::Json;
    let (state, stub) = state_with(HashMap::new(), es_answer(json!({}))).await;
    let load = |params| sensor_page(State(state.clone()), Path("mailoney".into()), Query(params));
    let (_, Json(summary)) = load(HashMap::from([("view".into(), "summary".into())])).await.unwrap();
    assert!(summary.get("events").is_none());
    assert_eq!(summary["overview"]["events"], 42);
    let count = || searches(&stub).iter().filter(|p| *p == "/honeypot-v2-*/_search").count();
    let shared = count();
    let (_, Json(mut legacy)) = load(HashMap::new()).await.unwrap();
    assert_eq!(count(), shared * 2 + 1);
    assert_eq!(legacy["events"]["total"], 42);
    assert!(legacy["events"].get("pageable").is_none());
    legacy.as_object_mut().unwrap().remove("events");
    assert_eq!(summary, legacy);
}
