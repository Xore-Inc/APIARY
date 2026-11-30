//! Seen, not captured (#4126 follow-up). Sensors log downloads that never
//! produced a payload on disk: cowrie's `file_download.failed` events carry the
//! URL the attacker tried and nothing else. Each failed URL is recorded as one
//! document in `dashboard-payload-seen-v1`, keyed by the SHA-256 of the URL, so
//! the inventory keeps its content-hash keys. The URL is written down and never
//! fetched.
//!
//! The same module answers the per-sensor source-health question for the last
//! 24 hours: how many downloads a sensor reported, how many of those payloads
//! are in the inventory, how many are truncated, and how many are missing.

use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

use crate::AppState;

pub const SEEN_INDEX: &str = "dashboard-payload-seen-v1";
const INVENTORY_INDEX: &str = "dashboard-payload-inventory-v1";
const COWRIE_EVENT_INDICES: &[&str] = &["honeypot-v2-*"];
const DIONAEA_INDICES: &[&str] = &["dionaea-incidents-v1-*"];
const ZEEK_INDICES: &[&str] = &["extracted-files-v1-*"];
/// Zeek extractions that are payloads: scripts, archives and executables.
/// Text (html, json, xml, fonts, images) is not a payload by design.
const ZEEK_PAYLOAD_MIMES: &[&str] = &[
    "text/x-php",
    "application/zip",
    "application/x-executable",
    "application/x-msdownload",
    "application/x-sh",
    "text/x-shellscript",
];
const URL_LIMIT: u64 = 2000;
const HASH_LIMIT: u64 = 5000;

/// The seen-not-captured document id: SHA-256 of the URL, so a URL keeps one
/// document across scans and the URL itself is never used as a key.
pub fn seen_id(url: &str) -> String {
    Sha256::digest(url.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// One document per failed-download URL, overwritten each cycle with the
/// current first/last seen and count. Returns the number of write failures.
pub async fn refresh_seen(state: &AppState) -> u32 {
    let body = json!({
        "size": 0,
        "track_total_hits": false,
        "query": {"term": {"honeypot.eventid": "cowrie.session.file_download.failed"}},
        "aggs": {"url": {
            "terms": {"field": "honeypot.url", "size": URL_LIMIT},
            "aggs": {
                "sensor": {"terms": {"field": "event.sensor", "size": 3}},
                "first": {"min": {"field": "@timestamp"}},
                "last": {"max": {"field": "@timestamp"}}
            }
        }}
    });
    let response = match state.es.search_index(COWRIE_EVENT_INDICES, body).await {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(%error, "payload-seen: failed-download query failed");
            return 1;
        }
    };
    let mut failures = 0u32;
    for bucket in response["aggregations"]["url"]["buckets"].as_array().into_iter().flatten() {
        let Some(url) = bucket["key"].as_str() else { continue };
        let sensor = bucket["sensor"]["buckets"][0]["key"].as_str().unwrap_or("cowrie");
        let doc = json!({
            "URL": url,
            "Sensor": sensor,
            "FirstSeen": bucket["first"]["value_as_string"],
            "LastSeen": bucket["last"]["value_as_string"],
            "Count": bucket["doc_count"],
            "State": "seen-not-captured",
        });
        if let Err(error) = state.es.index_doc(SEEN_INDEX, &seen_id(url), doc).await {
            tracing::warn!(%error, "payload-seen: index_doc failed");
            failures += 1;
        }
    }
    failures
}

/// One sensor's last 24 hours of payload capture.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct PayloadCaptureHealth {
    pub sensor: String,
    /// Distinct payloads the sensor reported in the last 24 hours.
    pub seen_24h: u64,
    /// Of those, how many are in the inventory (by content hash, or by MD5 for Dionaea).
    pub captured_24h: u64,
    /// Inventory entries from this sensor in the last 24 hours that are truncated.
    pub truncated_24h: u64,
    /// Seen-but-not-captured: distinct payload hashes missing from the inventory,
    /// plus the failed-download URLs seen in the last 24 hours (never fetched).
    pub seen_not_captured: u64,
    /// "gap" when seen_not_captured > 0, "ok" otherwise, "idle" when nothing was seen.
    pub state: String,
}

fn state_of(seen: u64, missing: u64) -> &'static str {
    if missing > 0 {
        "gap"
    } else if seen == 0 {
        "idle"
    } else {
        "ok"
    }
}

/// Distinct values of `field` over `indices` in the last 24 hours, with an
/// optional extra filter. Values come back as strings.
async fn distinct_last_day(state: &AppState, indices: &[&str], field: &str, extra: Value) -> Vec<String> {
    let mut filter = vec![json!({"range": {"@timestamp": {"gte": "now-24h"}}})];
    if let Some(clause) = extra.as_object() {
        if !clause.is_empty() {
            filter.push(extra.clone());
        }
    }
    let body = json!({
        "size": 0,
        "query": {"bool": {"filter": filter}},
        "aggs": {"v": {"terms": {"field": field, "size": HASH_LIMIT}}}
    });
    match state.es.search_index(indices, body).await {
        Ok(response) => response["aggregations"]["v"]["buckets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|b| b["key"].as_str().map(str::to_string))
            .collect(),
        Err(error) => {
            tracing::warn!(%error, field, "payload-seen: 24h distinct query failed");
            Vec::new()
        }
    }
}

/// The subset of `hashes` that the inventory holds (by document id).
async fn inventory_has_ids(state: &AppState, hashes: &[String]) -> HashSet<String> {
    let mut found = HashSet::new();
    for chunk in hashes.chunks(1000) {
        let body = json!({"size": chunk.len(), "_source": false, "query": {"ids": {"values": chunk}}});
        if let Ok(response) = state.es.search_index(&[INVENTORY_INDEX], body).await {
            for hit in response["hits"]["hits"].as_array().into_iter().flatten() {
                if let Some(id) = hit["_id"].as_str() {
                    found.insert(id.to_string());
                }
            }
        }
    }
    found
}

/// The subset of `md5s` present in the inventory's `md5` alias field (a text
/// field with a keyword subfield, so the match is on `md5.keyword`).
async fn inventory_has_md5(state: &AppState, md5s: &[String]) -> HashSet<String> {
    let mut found = HashSet::new();
    for chunk in md5s.chunks(1000) {
        let body = json!({
            "size": 0,
            "query": {"terms": {"md5.keyword": chunk}},
            "aggs": {"m": {"terms": {"field": "md5.keyword", "size": chunk.len()}}}
        });
        if let Ok(response) = state.es.search_index(&[INVENTORY_INDEX], body).await {
            for bucket in response["aggregations"]["m"]["buckets"].as_array().into_iter().flatten() {
                if let Some(key) = bucket["key"].as_str() {
                    found.insert(key.to_string());
                }
            }
        }
    }
    found
}

/// Inventory documents from one sensor, modified in the last 24 hours:
/// (captured, truncated).
async fn captured_last_day(state: &AppState, sensor: &str) -> (u64, u64) {
    let body = json!({
        "size": 0,
        "track_total_hits": true,
        "query": {"bool": {"filter": [
            {"term": {"Sources": sensor}},
            {"range": {"MtimeUTC": {"gte": "now-24h"}}}
        ]}},
        "aggs": {"truncated": {"filter": {"term": {"Truncated": true}}}}
    });
    match state.es.search_index(&[INVENTORY_INDEX], body).await {
        Ok(response) => (
            response["hits"]["total"]["value"].as_u64().unwrap_or(0),
            response["aggregations"]["truncated"]["doc_count"].as_u64().unwrap_or(0),
        ),
        Err(_) => (0, 0),
    }
}

/// Failed-download URLs whose last sighting is inside the last 24 hours.
async fn failed_urls_last_day(state: &AppState, sensor: &str) -> u64 {
    let body = json!({
        "size": 0,
        "track_total_hits": true,
        "query": {"bool": {"filter": [
            {"term": {"Sensor": sensor}},
            {"range": {"LastSeen": {"gte": "now-24h"}}}
        ]}}
    });
    match state.es.search_index(&[SEEN_INDEX], body).await {
        Ok(response) => response["hits"]["total"]["value"].as_u64().unwrap_or(0),
        Err(_) => 0,
    }
}

/// Per-sensor capture health for the source-health page: cowrie, dionaea and zeek.
pub async fn capture_health(state: &AppState) -> Vec<PayloadCaptureHealth> {
    let mut out = Vec::new();

    // cowrie: download hashes reported in the last day, checked against the inventory.
    let cowrie_seen = distinct_last_day(
        state,
        COWRIE_EVENT_INDICES,
        "honeypot.shasum",
        json!({"term": {"honeypot.eventid": "cowrie.session.file_download"}}),
    )
    .await;
    let cowrie_found = inventory_has_ids(state, &cowrie_seen).await;
    let cowrie_missing = cowrie_seen.iter().filter(|h| !cowrie_found.contains(*h)).count() as u64;
    let (cowrie_captured, cowrie_truncated) = captured_last_day(state, "cowrie").await;
    let cowrie_failed = failed_urls_last_day(state, "cowrie").await;
    let cowrie_gap = cowrie_missing + cowrie_failed;
    out.push(PayloadCaptureHealth {
        sensor: "cowrie".into(),
        seen_24h: cowrie_seen.len() as u64,
        captured_24h: cowrie_captured,
        truncated_24h: cowrie_truncated,
        seen_not_captured: cowrie_gap,
        state: state_of(cowrie_seen.len() as u64 + cowrie_failed, cowrie_gap).into(),
    });

    // dionaea: MD5 names from incident events, matched on the inventory's md5 alias.
    let dionaea_seen = distinct_last_day(
        state,
        DIONAEA_INDICES,
        "canonical_shasum.keyword",
        json!({"exists": {"field": "canonical_shasum.keyword"}}),
    )
    .await;
    let dionaea_found = inventory_has_md5(state, &dionaea_seen).await;
    let dionaea_missing = dionaea_seen.iter().filter(|m| !dionaea_found.contains(*m)).count() as u64;
    let (dionaea_captured, dionaea_truncated) = captured_last_day(state, "dionaea").await;
    out.push(PayloadCaptureHealth {
        sensor: "dionaea".into(),
        seen_24h: dionaea_seen.len() as u64,
        captured_24h: dionaea_captured,
        truncated_24h: dionaea_truncated,
        seen_not_captured: dionaea_missing,
        state: state_of(dionaea_seen.len() as u64, dionaea_missing).into(),
    });

    // zeek: extracted payload-type files (not text) in the last day.
    let zeek_seen = distinct_last_day(
        state,
        ZEEK_INDICES,
        "file.hash.sha256",
        json!({"terms": {"file.mime_type": ZEEK_PAYLOAD_MIMES}}),
    )
    .await;
    let zeek_found = inventory_has_ids(state, &zeek_seen).await;
    let zeek_missing = zeek_seen.iter().filter(|h| !zeek_found.contains(*h)).count() as u64;
    let (zeek_captured, zeek_truncated) = captured_last_day(state, "zeek-proxy-extract").await;
    out.push(PayloadCaptureHealth {
        sensor: "zeek-proxy-extract".into(),
        seen_24h: zeek_seen.len() as u64,
        captured_24h: zeek_captured,
        truncated_24h: zeek_truncated,
        seen_not_captured: zeek_missing,
        state: state_of(zeek_seen.len() as u64, zeek_missing).into(),
    });

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seen_id_is_the_sha256_of_the_url_and_hides_it() {
        let url = "http://192.0.2.10:8080/i";
        let id = seen_id(url);
        assert_eq!(id.len(), 64);
        assert!(!id.contains("192.0.2"));
        assert_eq!(id, seen_id(url));
    }

    #[test]
    fn gap_is_any_missing_payload() {
        assert_eq!(state_of(5, 1), "gap");
        assert_eq!(state_of(5, 0), "ok");
        assert_eq!(state_of(0, 0), "idle");
    }
}
