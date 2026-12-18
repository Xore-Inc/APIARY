use super::*;
use axum::{
    http::{Method, Uri},
    Router,
};
use std::sync::{Arc, Mutex};

#[test]
fn the_filter_excludes_decisions_once_and_only_on_live_ids() {
    // IDs 1 and 2 have dispositions. 3 has been reopened, 6 expired.
    let live = [
        ("1", "false_positive"),
        ("2", "true_positive"),
        ("3", "open"),
        ("4", ""),
        ("5", ""),
    ];
    for (acked, expected) in [
        (vec![], 3),
        (vec!["3"], 2),
        (vec!["2", "3"], 2),
        (vec!["1", "2", "6"], 3),
    ] {
        let ids = acked.into_iter().map(str::to_string).collect::<Vec<_>>();
        let query = backlog_query(&ids);
        assert_eq!(query["size"], 0);
        assert_eq!(query["track_total_hits"], true);
        let excluded = query["aggs"]["open"]["filter"]["bool"]["must_not"]
            .as_array()
            .unwrap();
        assert_eq!(
            excluded[0]["terms"]["status"],
            json!(["false_positive", "true_positive", "benign_known"])
        );
        let open = live
            .iter()
            .filter(|(id, status)| {
                !excluded.iter().any(|q| {
                    q["terms"]["status"]
                        .as_array()
                        .is_some_and(|terms| terms.contains(&json!(status)))
                        || q["ids"]["values"]
                            .as_array()
                            .is_some_and(|ids| ids.contains(&json!(id)))
                })
            })
            .count();
        assert_eq!(open, expected);
    }
}

#[derive(Default)]
struct Fixture {
    requests: Mutex<Vec<String>>,
    active: usize,
}

async fn answer(
    State(f): State<Arc<Fixture>>,
    method: Method,
    uri: Uri,
    Json(body): Json<Value>,
) -> Json<Value> {
    let path = uri.path();
    f.requests.lock().unwrap().push(format!("{method} {path}"));
    let mut result = json!({
        "_shards":{"total":1,"successful":1,"failed":0},"timed_out":false,
        "hits":{"total":{"value":f.active,"relation":"eq"}}
    });
    if method == Method::DELETE {
        assert_eq!(
            body["scroll_id"],
            if f.active == 10001 { "second" } else { "first" }
        );
    } else if path == "/_search/scroll" {
        assert_eq!(body["scroll_id"], "first");
        result["_scroll_id"] = json!("second");
        result["hits"]["hits"] = json!([{"_id":"10000"}]);
    } else if path == "/dashboard-ml-anomaly-ack-v1/_search" {
        assert_eq!(body["post_filter"]["term"]["Acknowledged"], true);
        assert_eq!(body["_source"], false);
        result["_scroll_id"] = json!("first");
        if f.active > 0 {
            result["hits"]["hits"] = Value::Array(
                (0..f.active.min(10000))
                    .map(|i| json!({"_id":i.to_string()}))
                    .collect(),
            );
        }
        if let Some(aggs) = body.get("aggs") {
            assert_eq!(
                aggs["visible"]["filter"]["ids"]["values"],
                json!(["reopened"])
            );
            assert_eq!(aggs["visible"]["aggs"]["rows"]["top_hits"]["size"], 1);
            result["aggregations"] = json!({"visible":{"doc_count":1,"rows":{"hits":{"hits":[
                {"_id":"reopened","_source":{"Acknowledged":false}}
            ]}}}});
        }
    } else {
        assert_eq!(path, "/ml-anomalies/_search");
        let clauses = body["aggs"]["open"]["filter"]["bool"]["must_not"]
            .as_array()
            .unwrap();
        let ids = clauses
            .iter()
            .skip(1)
            .flat_map(|c| c["ids"]["values"].as_array().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(ids.len(), f.active);
        if f.active > 0 {
            assert_eq!(ids.last().unwrap().as_str(), Some("10000"));
        }
        result["hits"]["total"]["value"] = json!(20001);
        result["aggregations"] = json!({"open":{"doc_count":20001-f.active}});
    }
    Json(result)
}

async fn fixture(active: usize) -> (AppState, Arc<Fixture>) {
    let fixture = Arc::new(Fixture {
        active,
        ..Default::default()
    });
    let app = Router::new().fallback(answer).with_state(fixture.clone());
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    let tmp = std::env::temp_dir();
    let state = AppState {
        es: Arc::new(crate::es::Es::connect(&url).unwrap()),
        trust: Arc::new(crate::trust::Trust::bff_only(None)),
        audit: Arc::new(crate::audit::AuditLogger::new(
            tmp.join("apiary-4678-audit.jsonl"),
        )),
        config_history: Arc::new(crate::config_history::ConfigHistory::new(
            tmp.join("apiary-4678-history.jsonl"),
        )),
        observability: Arc::new(crate::obs::Obs::new(String::new())),
    };
    (state, fixture)
}

#[tokio::test]
async fn page_annotations_share_the_id_read_even_above_ten_thousand() {
    for active in [0, 10001] {
        let (state, f) = fixture(active).await;
        let (stats, acks) = ml_decisions(&state, &["reopened"]).await.unwrap();
        assert_eq!(acks, json!({"reopened":{"Acknowledged":false}}));
        assert_eq!(stats, json!({"total":20001,"open":20001-active}));
        let calls = std::mem::take(&mut *f.requests.lock().unwrap());
        assert_eq!(calls.iter().filter(|s| s.contains(ML_ACK_INDEX)).count(), 1);
        assert_eq!(calls.len(), if active > 10000 { 4 } else { 3 });
        assert_eq!(ml_anomaly_stats(State(state)).await.unwrap().0, stats);
    }
}

#[tokio::test]
async fn over_budget_does_not_return_a_capped_count_and_releases_the_scroll() {
    let (state, f) = fixture(100001).await;
    assert_eq!(
        ml_anomaly_stats(State(state)).await.unwrap_err().0,
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        *f.requests.lock().unwrap(),
        [
            "POST /dashboard-ml-anomaly-ack-v1/_search",
            "DELETE /_search/scroll"
        ]
    );
}

#[test]
fn partial_or_inexact_counts_are_unavailable() {
    let mut status = json!({"timed_out":false,"_shards":{"total":2,"successful":2,"failed":0}});
    let total = json!({"value":10000,"relation":"eq"});
    assert!(crate::es::exact_total(&status, &json!({"value":10000,"relation":"gte"})).is_err());
    status["_shards"]["failed"] = json!(1);
    assert!(crate::es::exact_total(&status, &total).is_err());
    status["_shards"]["failed"] = json!(0);
    status["timed_out"] = json!(true);
    assert!(crate::es::exact_total(&status, &total).is_err());
}
