//! `/api/v1/event/{id}` — everything behind one event, on one page.
//!
//! The events list opens a record pane beside the table, which is the
//! right shape for scanning: it keeps the list in view and shows the
//! document. It is the wrong shape for actually working an event, because
//! the pane is narrow, it dies on navigation, and it holds one document
//! and nothing around it — no session, no flow, no payload, no other
//! sensor that saw the same connection. There was no full view of an
//! event anywhere in the dashboard.
//!
//! This endpoint assembles that view. It returns the document itself plus
//! the things that are only findable by asking Elasticsearch a second
//! question: the rest of the session, the rest of the flow, and what else
//! the same source did. Those are counts and samples, not full lists — the
//! pages that own each of them do that better, and this page links to
//! them rather than reimplementing them.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::Serialize;
use serde_json::{json, Value};

use crate::secrets_boundary;
use crate::AppState;

/// How many neighbouring events to sample per relation. Enough to see the
/// shape of what happened; the owning page is one click away for the rest.
const RELATED_SAMPLE: u64 = 25;

#[derive(Serialize, Default)]
pub struct RelatedEvent {
    pub time: String,
    pub sensor: String,
    pub src_ip: String,
    pub detail: String,
}

/// One relation, as a count plus a sample. The count is the honest total;
/// the sample is what fits.
#[derive(Serialize, Default)]
pub struct Relation {
    pub key: String,
    pub total: u64,
    pub rows: Vec<RelatedEvent>,
    /// The same events as the events list's rows (apiary-dashboard#578 PR 7),
    /// so the page's relation tabs render them without a second read.
    pub events: Vec<crate::events::EventRow>,
}

#[derive(Serialize)]
pub struct EventPage {
    pub id: String,
    pub index: String,
    pub time: String,
    pub sensor: String,
    /// How to read this sensor's own fields, from its add-on manifest (#4112).
    pub reading: Value,
    pub src_ip: String,
    pub session: String,
    pub community_id: String,
    /// Hashes named anywhere in the document, so the page can link to the
    /// payload record without knowing each sensor's field for it.
    pub hashes: Vec<String>,
    /// The complete document, exactly as indexed.
    pub record: Value,
    /// This event as the events list writes its row (port, protocol,
    /// detail, pivots), so the page needs no list read for it (#578 PR 7).
    pub row: crate::events::EventRow,
    /// Other events in the same session.
    pub session_events: Relation,
    /// Other events on the same flow — the community_id every sensor
    /// computes independently for one connection.
    pub flow_events: Relation,
    /// What else this source address did, inside the recent window.
    pub source_events: Relation,
    /// #2047: the materialized cross-family summary for this event's
    /// connection (`flow-links-v1`), when the correlator has seen the flow
    /// from at least two sensor families. Absent otherwise — most flows
    /// never qualify, and that is a normal answer rather than an error.
    pub flow_link: Option<Value>,
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or("").to_string()
}

/// First non-empty of several candidate paths. Sensors disagree about
/// where the same fact lives, and the document is the authority.
fn first(source: &Value, paths: &[&[&str]]) -> String {
    for path in paths {
        let mut node = source;
        for part in *path {
            node = &node[*part];
        }
        let value = text(node);
        if !value.is_empty() {
            return value;
        }
    }
    String::new()
}

/// Every 32/40/64/128-hex string in the document, deduplicated.
///
/// Walking for the shape rather than reading a field list because each
/// sensor names its hash differently (`md5hash`, `sha512`, `body_sha256`,
/// `file.hash.sha256`, …) and a field list would silently miss the next
/// one. The one thing of that shape that is no file is a fingerprint, and it
/// is skipped by its key: HASSH, JA3 and JA4 digests describe a client, and
/// `log.file.fingerprint` is Filebeat's name for the log the record came
/// from, on every record. The page offered them as captured files and
/// looked them up on VirusTotal (apiary-dashboard#571).
fn collect_hashes(node: &Value, into: &mut Vec<String>) {
    match node {
        Value::String(value) => {
            let length = value.len();
            if matches!(length, 32 | 40 | 64 | 128)
                && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && !into.iter().any(|seen| seen == value)
            {
                into.push(value.clone());
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect_hashes(item, into)),
        Value::Object(fields) => {
            fields.iter().filter(|(key, _)| !names_a_fingerprint(key)).for_each(|(_, value)| collect_hashes(value, into))
        }
        _ => {}
    }
}

fn names_a_fingerprint(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.contains("fingerprint") || ["hassh", "ja3", "ja4", "jarm"].iter().any(|kind| key.starts_with(kind))
}

fn related_row(hit: &Value) -> RelatedEvent {
    let source = &hit["_source"];
    let sensor = first(source, &[&["event", "sensor"], &["honeypot", "sensor"]]);
    RelatedEvent {
        time: text(&source["@timestamp"]),
        detail: crate::event_detail::detail_for(&sensor, source),
        sensor,
        src_ip: crate::events::attacker_ip(source),
    }
}

/// The event itself and the events list's noise: what a relation leaves out.
fn must_not(exclude_id: &str) -> Value {
    let mut clauses = vec![json!({"ids": {"values": [exclude_id]}})];
    if let Value::Array(noise) = crate::events::suricata_noise_exclusion() {
        clauses.extend(noise);
    }
    Value::Array(clauses)
}

/// One relation: count everything that matches, return the newest few.
async fn relation(state: &AppState, key: &str, filter: Value, exclude_id: &str) -> Relation {
    if key.is_empty() {
        return Relation::default();
    }
    let body = json!({
        "size": RELATED_SAMPLE,
        "track_total_hits": true,
        "sort": [{"@timestamp": {"order": "desc"}}],
        // The list's own exclusions (flow records, the fleet probing
        // itself), so a relation shows what the events list would.
        "query": {"bool": {
            "filter": [filter],
            "must_not": must_not(exclude_id)
        }}
    });
    let Ok(result) = state.es.search(body).await else {
        return Relation { key: key.to_string(), ..Default::default() };
    };
    let hits: Vec<&Value> = result["hits"]["hits"]
        .as_array()
        .map(|hits| hits.iter().filter(|hit| !crate::events::fleet_sourced(&hit["_source"])).collect())
        .unwrap_or_default();
    Relation {
        key: key.to_string(),
        total: result["hits"]["total"]["value"].as_u64().unwrap_or(0),
        rows: hits.iter().map(|hit| related_row(hit)).collect(),
        events: hits.iter().map(|hit| crate::events::row_from_hit(hit)).collect(),
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/event/{id}",
    summary = "One event, with the pivot groups its detail pane needs.",
    params(
        ("id" = inline(String), Path, description = "Event document id."),
    ),
    responses(
        (status = 200, description = "The event: {id, index, time, sensor, reading: {what, nameLabel?, columns: [{header, field, mono?, badge?}], artefacts: [{label, field}]} from the sensor's add-on manifest (empty when none describes it), src_ip, session, community_id, hashes, record, row, session_events, flow_events, source_events, flow_link}.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn get(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<EventPage>, (StatusCode, String)> {
    let id = id.trim().to_string();
    if id.is_empty() || id.len() > 512 {
        return Err((StatusCode::BAD_REQUEST, "invalid event id".into()));
    }

    // `ids` rather than a GET by index, so the caller needs only the id --
    // the events list does not currently carry which index a row came
    // from, and requiring it would leak an ES detail into every link.
    let body = json!({"size": 1, "query": {"ids": {"values": [id]}}});
    let result = state
        .es
        .search(body)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    let hit = result["hits"]["hits"]
        .as_array()
        .and_then(|hits| hits.first())
        .cloned()
        .ok_or((StatusCode::NOT_FOUND, "no such event".to_string()))?;
    let source = hit["_source"].clone();
    let row = crate::events::row_from_hit(&hit);

    let sensor = first(&source, &[&["event", "sensor"], &["honeypot", "sensor"]]);
    // #1873: the same guard the list applies, for the same reason.
    //
    // Found by checking the deployed endpoint against real data rather
    // than by reading it: the list had the guard and this page did not, so
    // one screen said "unattributed" and the page behind it named our own
    // tunnel peer as the attacker. Two answers to one question is worse
    // than either answer alone.
    let src_ip = {
        let observed = first(
            &source,
            &[
                &["honeypot", "src_ip"],
                &["source", "ip"],
                &["honeypot", "data", "connection", "remote_ip"],
                &["honeypot", "data", "parent", "remote_ip"],
            ],
        );
        if crate::events::is_fleet_address(&observed) { String::new() } else { observed }
    };
    let session = first(
        &source,
        &[
            &["honeypot", "session"],
            &["honeypot", "session_id"],
            &["session", "id"],
        ],
    );
    let community_id = first(&source, &[&["network", "community_id"]]);
    // #3975 (947900814): the hashes are read from the scrubbed document. A
    // redacted password that happens to be hash-shaped used to be listed here.
    let scrubbed = secrets_boundary::scrub_source(&sensor, &source);
    let mut hashes = Vec::new();
    collect_hashes(scrubbed.as_ref().unwrap_or(&source), &mut hashes);

    // The materialized link is a point lookup, so it rides the same join
    // as the three live relations instead of serializing behind them.
    let (session_events, flow_events, source_events, flow_link) = tokio::join!(
        relation(
            &state,
            &session,
            json!({"bool": {"should": [
                {"term": {"honeypot.session": session.clone()}},
                {"term": {"honeypot.session_id": session.clone()}},
                {"term": {"session.id": session.clone()}}
            ], "minimum_should_match": 1}}),
            &id,
        ),
        relation(&state, &community_id, json!({"term": {"network.community_id": community_id.clone()}}), &id),
        // The source relation is windowed: a busy scanner has millions of
        // events and "everything it ever did" is the attacker profile's
        // job, not this page's.
        // Keyed on the attributed address, so "what else did this source
        // do" cannot become "what else came through our own tunnel", which
        // is every relayed event on the fleet.
        relation(
            &state,
            &src_ip,
            json!({"bool": {"filter": [
                {"term": {"source.ip": src_ip.clone()}},
                {"range": {"@timestamp": {"gte": "now-24h"}}}
            ]}}),
            &id,
        ),
        async {
            if community_id.is_empty() {
                return None;
            }
            // A correlator hiccup must not take the event page down; the
            // page simply renders without the summary.
            state
                .es
                .get_doc(crate::correlations::FLOW_INDEX, &format!("flv1-{community_id}"))
                .await
                .unwrap_or_default()
        },
    );

    // #3213: `record` is the document AS STORED, which is the whole reason
    // it is the field most likely to hand an analyst a captured password --
    // Elasticsearch kept every one this fleet indexed before the sensors were
    // fixed, and this page is where someone opens one. Scrubbed here rather
    // than in the frontend, because a browser-side scrub is a scrub that
    // anything else reading this endpoint skips. Sensors outside #3213's
    // scope keep the original document, un-cloned.
    let time = text(&source["@timestamp"]);
    let record = scrubbed.unwrap_or(source);

    Ok(Json(EventPage {
        reading: crate::sensor_catalog::reading(&sensor),
        id,
        index: text(&hit["_index"]),
        time,
        sensor,
        src_ip,
        session,
        community_id,
        hashes,
        record,
        row,
        session_events,
        flow_events,
        source_events,
        flow_link,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relation_leaves_out_the_event_and_the_lists_noise() {
        // #578 PR 7: the relation's rows are the page's tabs now, so they
        // leave out what the events list leaves out.
        let clauses = must_not("evt-1");
        let clauses = clauses.as_array().unwrap();
        assert_eq!(clauses[0], json!({"ids": {"values": ["evt-1"]}}));
        assert_eq!(
            clauses.len(),
            1 + crate::events::suricata_noise_exclusion().as_array().unwrap().len()
        );
    }

    #[test]
    fn collect_hashes_finds_hashes_by_shape_not_by_field_name() {
        // Each sensor names its hash differently, so a field list would
        // silently miss the next one. Shape is the reliable signal.
        let doc = json!({
            "honeypot": {"md5hash": "d41d8cd98f00b204e9800998ecf8427e"},
            "file": {"hash": {"sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}},
            "note": "not a hash",
            "port": 445
        });
        let mut found = Vec::new();
        collect_hashes(&doc, &mut found);
        assert!(found.contains(&"d41d8cd98f00b204e9800998ecf8427e".to_string()));
        assert!(found.contains(&"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string()));
        assert_eq!(found.len(), 2, "{found:?}");
    }

    #[test]
    fn collect_hashes_leaves_fingerprints_out() {
        let md5 = "f02b0c4629050efa53687c1acd216b58";
        let sha256 = "a0cd12ce4a9a1c693cce774baa01b9f9c3bc58cb576cb534a558aafd810eb3d3";
        let doc = json!({
            "log": {"file": {"fingerprint": sha256}},
            "honeypot": {"hassh": md5, "canonical_fingerprint": md5},
            "fingerprint": {"kind": "HASSH", "value": md5},
            "zeek": {"hasshServer": md5},
            "suricata": {"eve": {"tls": {"ja3": {"hash": md5}, "ja3s": {"hash": md5}}, "fileinfo": {"md5": "d41d8cd98f00b204e9800998ecf8427e"}}}
        });
        let mut found = Vec::new();
        collect_hashes(&doc, &mut found);
        assert_eq!(found, ["d41d8cd98f00b204e9800998ecf8427e"]);
    }

    #[test]
    fn collect_hashes_rejects_hex_looking_strings_of_the_wrong_length() {
        let doc = json!({"a": "abcdef", "b": "deadbeef", "c": "0123456789abcdef0123456789abcde"});
        let mut found = Vec::new();
        collect_hashes(&doc, &mut found);
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn collect_hashes_deduplicates_a_hash_that_appears_twice() {
        let hash = "d41d8cd98f00b204e9800998ecf8427e";
        let doc = json!({"a": hash, "b": {"c": hash}});
        let mut found = Vec::new();
        collect_hashes(&doc, &mut found);
        assert_eq!(found, vec![hash.to_string()]);
    }

    #[test]
    fn the_full_page_agrees_with_the_list_about_a_fleet_address() {
        // #1873: the list guarded and this page did not, so one screen said
        // "unattributed" and the page behind it named our own tunnel peer
        // as the attacker. Caught on the deployed endpoint, not in review.
        let doc = json!({"honeypot": {"src_ip": "10.8.0.1"}, "source": {"ip": "10.8.0.1"}});
        let observed = first(&doc, &[&["honeypot", "src_ip"], &["source", "ip"]]);
        assert!(crate::events::is_fleet_address(&observed));
    }

    #[test]
    fn the_full_page_reads_dionaeas_nested_peer() {
        let doc = json!({"honeypot": {"data": {"parent": {"remote_ip": "198.51.100.4"}}}});
        let observed = first(
            &doc,
            &[
                &["honeypot", "src_ip"],
                &["source", "ip"],
                &["honeypot", "data", "connection", "remote_ip"],
                &["honeypot", "data", "parent", "remote_ip"],
            ],
        );
        assert_eq!(observed, "198.51.100.4");
        assert!(!crate::events::is_fleet_address(&observed));
    }

    #[test]
    fn first_returns_the_first_populated_path() {
        let doc = json!({"honeypot": {"src_ip": ""}, "source": {"ip": "203.0.113.5"}});
        assert_eq!(first(&doc, &[&["honeypot", "src_ip"], &["source", "ip"]]), "203.0.113.5");
        assert_eq!(first(&doc, &[&["nothing", "here"]]), "");
    }
}
