//! /api/v1/search?q= — the grouped investigate search, ported from
//! search.go. The Go tier substring-scanned its in-memory event cache;
//! this tier runs one aggregation pass with per-group prefix filters
//! (prefix queries are supported on flattened fields — verified live,
//! unlike wildcard) plus keyword wildcards where the mapping allows.
//! `redirect` is the exact-single-entity check the caller uses to jump
//! straight to a detail page (quick-search's "Enter" row).
//!
//! #1611 workstream F: "HTTP paths" used to be prefix-only, like every
//! other flattened-field group below (`honeypot.path` can't do substring
//! matching). It now queries `url.path` instead — a real `wildcard`-typed
//! field the geoip-honeypot ingest pipeline already copies `honeypot.path`
//! into (elasticsearch-setup.sh) — so this group alone gets genuine
//! substring/infix hunting, the same trick "Suricata signatures" already
//! used against a keyword field.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;

use crate::AppState;

const WINDOW: &str = "now-48h";
const GROUP_LIMIT: usize = 8;

#[derive(Deserialize)]
pub struct SearchQuery {
    #[serde(default)]
    pub q: String,
}

#[derive(Serialize)]
pub struct Hit {
    pub label: String,
    pub count: u64,
    pub url: String,
}

#[derive(Serialize)]
pub struct Group {
    pub title: String,
    pub hits: Vec<Hit>,
    /// How many further matches the GROUP_LIMIT-capped terms agg left out
    /// (sum_other_doc_count) — feeds the "N more →" overflow link the Go
    /// results page carried (search.html:51, #1653).
    pub more: u64,
    /// Where the overflow link goes: the raw ES history console scoped to
    /// this query, the one surface guaranteed to show everything.
    pub more_url: String,
}

#[derive(Serialize)]
pub struct SearchResult {
    pub query: String,
    /// Set when the query unambiguously names one entity.
    pub redirect: Option<String>,
    pub groups: Vec<Group>,
    pub total: usize,
}

struct GroupSpec {
    title: &'static str,
    agg: &'static str,
    field: &'static str,
    url: fn(&str) -> String,
}

/// One document per value, the newest, so a value that matches exactly one
/// event can lead to that event (#palette).
fn sample_doc() -> Value {
    json!({"top_hits": {"size": 1, "_source": false}})
}

/// The groups whose values are event attributes: a hit there is an explorer
/// filter, and a hit matching one event is that event's own page.
fn is_event_pivot(agg: &str) -> bool {
    matches!(agg, "users" | "commands" | "fingerprints" | "personas")
}

/// Where a value's palette hit leads: its own event page when exactly one
/// document matches it, otherwise the explorer filtered to the value.
fn event_or(list_url: String, bucket: &Value) -> String {
    if bucket["doc_count"].as_u64() == Some(1) {
        if let Some(id) = bucket["sample"]["hits"]["hits"][0]["_id"].as_str().filter(|id| !id.is_empty()) {
            return format!("/events/{}", crate::services_control::urlencode(id));
        }
    }
    list_url
}

const GROUPS: &[GroupSpec] = &[
    GroupSpec { title: "Sessions", agg: "sessions", field: "honeypot.session", url: |v| format!("/sessions/{v}") },
    // Per-hit pivots target the events explorer's pivot filters
    // (events.rs, #1653) — a search hit lands on the exact filtered
    // scope, not a generic list page (the Go tier's own hit-URL shape).
    GroupSpec { title: "Payloads", agg: "payloads", field: "honeypot.shasum", url: |v| format!("/payload-analysis/{v}") },
    GroupSpec { title: "Commands", agg: "commands", field: "honeypot.canonical_command", url: |v| format!("/events?command={}", crate::services_control::urlencode(v)) },
    // "HTTP paths" (url.path, wildcard) is queried separately below.
    GroupSpec { title: "Credentials (usernames)", agg: "users", field: "honeypot.username", url: |v| format!("/events?kind=login&username={}", crate::services_control::urlencode(v)) },
    GroupSpec { title: "Fingerprints", agg: "fingerprints", field: "honeypot.canonical_fingerprint", url: |v| format!("/events?fingerprint={}", crate::services_control::urlencode(v)) },
    GroupSpec { title: "Personas", agg: "personas", field: "honeypot.persona_id", url: |v| format!("/events?persona={}", crate::services_control::urlencode(v)) },
];

/// An address or a CIDR block (`addr/len`, len within the family's width):
/// what the `source.ip` term below accepts. Any other text with a `/` in it
/// (an HTTP path such as `/.env`) used to be sent as that term too, and
/// Elasticsearch refused the whole search ("is not an IP string literal"),
/// so the omnibox found nothing for a path typed with its leading slash.
fn is_ip_or_cidr(needle: &str) -> bool {
    if needle.parse::<IpAddr>().is_ok() {
        return true;
    }
    let Some((addr, len)) = needle.split_once('/') else { return false };
    let (Ok(addr), Ok(len)) = (addr.parse::<IpAddr>(), len.parse::<u8>()) else { return false };
    len <= if addr.is_ipv4() { 32 } else { 128 }
}

#[utoipa::path(
    get,
    path = "/api/v1/search",
    summary = "Cross-surface search for the omnibox.",
    params(
        ("q" = inline(Option<String>), Query, description = "What to search for. A viewer finds whole words and values; parts of words need administrator rights."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "A viewer: the search text asks for a part of a word (`*`, `?`); the text says so.", body = String, content_type = "text/plain"),
        (status = 503, description = "A viewer: the search took longer than 10 seconds, or too many viewers' searches are running; the text says which.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn search(
    State(state): State<AppState>,
    Query(query): Query<SearchQuery>,
) -> Result<Json<SearchResult>, (StatusCode, String)> {
    let needle = query.q.trim().to_string();
    if needle.is_empty() || needle.len() > 256 {
        return Ok(Json(SearchResult { query: needle, redirect: None, groups: Vec::new(), total: 0 }));
    }

    // A viewer's text is a whole value, or whole words of a signature
    // (`viewer_search`).
    let whole = crate::credential_view::accounts_only();
    if whole {
        crate::viewer_search::whole_words(&needle)?;
    }
    let mut aggs = serde_json::Map::new();
    for spec in GROUPS {
        aggs.insert(
            spec.agg.to_string(),
            // The prefix filter narrows to docs whose value matches; these
            // fields are single-valued per doc, so the terms sub-agg then
            // only surfaces prefix-matching values (no include-regex — not
            // supported on flattened leaves).
            json!({
                "filter": if whole { json!({"term": {spec.field: needle.clone()}}) } else { json!({"prefix": {spec.field: needle.clone()}}) },
                "aggs": {"values": {"terms": {"field": spec.field, "size": GROUP_LIMIT}, "aggs": {"sample": sample_doc()}}}
            }),
        );
    }
    // Suricata signatures: keyword mapping, real substring wildcard.
    aggs.insert(
        "signatures".to_string(),
        json!({
            "filter": if whole {
                json!({"match_phrase": {"suricata.eve.alert.signature": needle.clone()}})
            } else {
                json!({"wildcard": {"suricata.eve.alert.signature.keyword": {"value": format!("*{needle}*"), "case_insensitive": true}}})
            },
            "aggs": {"values": {"terms": {"field": "suricata.eve.alert.signature.keyword", "size": GROUP_LIMIT}, "aggs": {"sample": sample_doc()}}}
        }),
    );
    // HTTP paths: wildcard mapping (workstream F), real substring wildcard
    // — same trick as signatures above, on the ingest-pipeline-promoted
    // url.path field instead of the flattened honeypot.path.
    aggs.insert(
        "paths".to_string(),
        json!({
            "filter": if whole {
                json!({"term": {"url.path": needle.clone()}})
            } else {
                json!({"wildcard": {"url.path": {"value": format!("*{needle}*"), "case_insensitive": true}}})
            },
            "aggs": {"values": {"terms": {"field": "url.path", "size": GROUP_LIMIT}, "aggs": {"sample": sample_doc()}}}
        }),
    );
    // Exact IP (or CIDR) → source group with count.
    let ip_query: Option<Value> = if is_ip_or_cidr(&needle) {
        Some(json!({"term": {"source.ip": needle.clone()}}))
    } else {
        None
    };
    if let Some(ip_term) = &ip_query {
        aggs.insert("ips".to_string(), json!({"filter": ip_term}));
    }

    let body = json!({
        "size": 0,
        "query": {"range": {"@timestamp": {"gte": WINDOW}}},
        "aggs": aggs
    });
    let result = state
        .es
        .search(body)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    let result_aggs = &result["aggregations"];

    let mut groups: Vec<Group> = Vec::new();
    let mut total = 0usize;
    let more_url = format!("/history?q={}", crate::services_control::urlencode(&needle));
    let overflow = |agg: &Value| agg["values"]["sum_other_doc_count"].as_u64().unwrap_or(0);

    if ip_query.is_some() {
        let count = result_aggs["ips"]["doc_count"].as_u64().unwrap_or(0);
        if count > 0 {
            total += 1;
            groups.push(Group {
                title: "Attack sources".to_string(),
                more: 0,
                more_url: more_url.clone(),
                hits: vec![Hit {
                    label: needle.clone(),
                    count,
                    url: format!("/investigate/ip/{needle}"),
                }],
            });
        }
    }

    for spec in GROUPS {
        let hits: Vec<Hit> = result_aggs[spec.agg]["values"]["buckets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|bucket| {
                let label = bucket["key"].as_str()?.to_string();
                let url = if is_event_pivot(spec.agg) { event_or((spec.url)(&label), bucket) } else { (spec.url)(&label) };
                Some(Hit { url, count: bucket["doc_count"].as_u64().unwrap_or(0), label })
            })
            .collect();
        if !hits.is_empty() {
            total += hits.len();
            let more = overflow(&result_aggs[spec.agg]);
            groups.push(Group { title: spec.title.to_string(), hits, more, more_url: more_url.clone() });
        }
    }

    let signature_hits: Vec<Hit> = result_aggs["signatures"]["values"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|bucket| {
            let label = bucket["key"].as_str()?.to_string();
            let url = event_or(format!("/events?signature={}", crate::services_control::urlencode(&label)), bucket);
            Some(Hit { url, count: bucket["doc_count"].as_u64().unwrap_or(0), label })
        })
        .collect();
    if !signature_hits.is_empty() {
        total += signature_hits.len();
        let more = overflow(&result_aggs["signatures"]);
        groups.push(Group { title: "Suricata signatures".to_string(), hits: signature_hits, more, more_url: more_url.clone() });
    }

    let path_hits: Vec<Hit> = result_aggs["paths"]["values"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|bucket| {
            let label = bucket["key"].as_str()?.to_string();
            let url = event_or(format!("/events?path={}", crate::services_control::urlencode(&label)), bucket);
            Some(Hit { url, count: bucket["doc_count"].as_u64().unwrap_or(0), label })
        })
        .collect();
    if !path_hits.is_empty() {
        total += path_hits.len();
        let more = overflow(&result_aggs["paths"]);
        groups.push(Group { title: "HTTP paths".to_string(), hits: path_hits, more, more_url: more_url.clone() });
    }

    // Exact-entity redirect: a session id or payload hash that matched a
    // whole value, or a literal IP.
    let redirect = groups.iter().find_map(|group| {
        let hit = group.hits.first()?;
        let exact = hit.label.eq_ignore_ascii_case(&needle);
        match group.title.as_str() {
            "Sessions" if exact => Some(format!("/sessions/{}", hit.label)),
            "Attack sources" => Some(format!("/investigate/ip/{}", hit.label)),
            _ => None,
        }
    });

    Ok(Json(SearchResult { query: needle, redirect, groups, total }))
}

#[cfg(test)]
mod palette_link_tests {
    use super::*;

    fn bucket(count: u64, id: Option<&str>) -> Value {
        let sample = match id {
            Some(id) => json!({"hits": {"hits": [{"_id": id}]}}),
            None => json!({"hits": {"hits": []}}),
        };
        json!({"key": "luca", "doc_count": count, "sample": sample})
    }

    #[test]
    fn a_value_matching_one_event_leads_to_that_event() {
        assert_eq!(event_or("/events?kind=login&username=luca".into(), &bucket(1, Some("evt-42"))), "/events/evt-42");
    }

    #[test]
    fn a_value_matching_several_events_leads_to_the_filtered_explorer() {
        assert_eq!(event_or("/events?kind=login&username=luca".into(), &bucket(3, Some("evt-42"))), "/events?kind=login&username=luca");
    }

    #[test]
    fn a_single_match_without_an_id_keeps_the_filter() {
        assert_eq!(event_or("/events?path=%2Fx".into(), &bucket(1, None)), "/events?path=%2Fx");
    }

    #[test]
    fn only_attribute_groups_are_event_pivots() {
        for agg in ["users", "commands", "fingerprints", "personas"] {
            assert!(is_event_pivot(agg), "{agg}");
        }
        for agg in ["sessions", "payloads", "ips", "signatures", "paths"] {
            assert!(!is_event_pivot(agg), "{agg}");
        }
    }

    #[test]
    fn a_credential_hit_is_the_login_filter_for_that_username() {
        let spec = GROUPS.iter().find(|g| g.agg == "users").expect("credentials group");
        assert_eq!((spec.url)("luca"), "/events?kind=login&username=luca");
    }
}

#[cfg(test)]
mod ip_needle_tests {
    use super::is_ip_or_cidr;

    #[test]
    fn only_addresses_and_cidr_blocks_become_a_source_ip_term() {
        for needle in ["192.0.2.1", "2001:db8::1", "192.0.2.0/24", "2001:db8::/48", "0.0.0.0/0"] {
            assert!(is_ip_or_cidr(needle), "{needle}");
        }
        for needle in ["/.env", "/cgi-bin/", "/wp-login.php", "192.0.2.0/33", "2001:db8::/129", "a/24", "192.0.2.1/", "/24", "root"] {
            assert!(!is_ip_or_cidr(needle), "{needle}");
        }
    }
}
