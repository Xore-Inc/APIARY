//! /api/v1/overview/dashboard — the whole overview page's panel data in
//! one call: every top-N leaderboard, the per-sensor hourly heatmap, the
//! geo map points, and sensor feed freshness. The main aggregation is
//! es_aggregate.go's esOverviewAggQuery ported field-for-field (same
//! window, sizes, exclusions); the attacker-behavior tables the Go tier
//! built in-process from its event cache are re-derived live from the
//! fields verified present in ES (multi_terms credential pairs,
//! honeypot.canonical_command, honeypot.version client banners,
//! honeypot.canonical_fingerprint, suricata alert signature/category).
//!
//! #1963: `?parts=` narrows the response to a comma-separated subset of
//! the Dashboard fields, and only the aggregations backing those fields
//! are sent to Elasticsearch at all. The overview page shows one tab at a
//! time and refreshes it on the shared tick; without this every tick paid
//! for all eighteen slices -- the most expensive aggregation sets on this
//! fleet -- while the visible tab rendered a third of them. Absent or
//! empty keeps the full payload; unknown names are ignored rather than
//! rejected, so an older frontend asking for a slice this build no longer
//! knows still gets everything it did before.

use std::collections::HashSet;

use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{es::logins_filter, AppState};

#[derive(Deserialize)]
pub struct DashboardQuery {
    /// Comma-separated subset of Dashboard field names (#1963). Absent or
    /// empty means every slice, which is also what any caller that has not
    /// learned about `parts` yet implicitly asks for.
    pub parts: Option<String>,
}

/// Which of the two searches a slice's aggregation lives in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Search {
    Main,
    Behavior,
}

/// Every response field mapped to where it comes from: the name the
/// frontend uses in `?parts=`, the search that computes it, and the agg
/// key inside that search. Kept next to the response assembly below so a
/// new slice is one row here plus its assembly line, with no way to add
/// one and forget the other.
const SLICES: &[(&str, Search, &str)] = &[
    ("sensors", Search::Main, "sensors"),
    ("protocols", Search::Main, "protocols"),
    ("top_ports", Search::Main, "ports"),
    ("countries", Search::Main, "countries"),
    ("asns", Search::Main, "asns"),
    ("providers", Search::Main, "providers"),
    ("top_ips", Search::Main, "top_ips"),
    ("top_paths", Search::Main, "paths"),
    ("logins", Search::Main, "logins"),
    ("heatmap", Search::Main, "heatmap"),
    ("map_points", Search::Main, "points"),
    ("top_creds", Search::Behavior, "creds"),
    ("top_commands", Search::Behavior, "commands"),
    ("clients", Search::Behavior, "clients"),
    ("fingerprints", Search::Behavior, "fingerprints"),
    ("alerts", Search::Behavior, "alerts"),
    ("alert_cats", Search::Behavior, "alert_cats"),
    ("payloads", Search::Behavior, "payloads"),
];

/// Resolve `?parts=` into the aggregation keys each search may run.
fn allowed_aggs(parts: Option<&str>) -> (HashSet<&'static str>, HashSet<&'static str>) {
    let requested: Vec<&str> = parts
        .map(|value| value.split(',').map(str::trim).filter(|name| !name.is_empty()).collect())
        .unwrap_or_default();
    let wants = |field: &str| requested.is_empty() || requested.contains(&field);
    let mut main = HashSet::new();
    let mut behavior = HashSet::new();
    for &(field, search, agg) in SLICES {
        if !wants(field) {
            continue;
        }
        match search {
            Search::Main => {
                main.insert(agg);
            }
            Search::Behavior => {
                behavior.insert(agg);
            }
        }
    }
    (main, behavior)
}

/// Strip every aggregation the caller didn't ask for, so Elasticsearch
/// never computes a slice the response won't carry. An empty allow-set
/// leaves `"aggs": {}` behind, which is fine: the handler skips that
/// search entirely when nothing in it was requested.
fn limit_aggs(mut body: Value, allowed: &HashSet<&str>) -> Value {
    if let Some(aggs) = body.get_mut("aggs").and_then(Value::as_object_mut) {
        aggs.retain(|name, _| allowed.contains(name.as_str()));
    }
    body
}

const WINDOW: &str = "now-48h";

/// The overview's main search (every main slice), shared with its
/// snapshot. The snapshot holds the heatmap and map points too: their
/// rollups answer first when they cover the window (#2046), and while they
/// do not (#3929) the snapshot answers instead of the live search.
pub(crate) fn main_body() -> Value {
    json!({
    "size": 0,
    // #1677: self-generated probe traffic is excluded from every figure on
    // this page, not just from top_ips. A Docker healthcheck connecting to
    // its own sensor is not an attack, and it was inflating sensor
    // rankings, event counts and -- because conpot's healthcheck events
    // arrive tagged T0886 -- the MITRE ICS technique tallies. 312,905 such
    // events in 24 hours, 13.5% of everything ingested.
    "query": {"bool": {
        "filter": [{"range": {"@timestamp": {"gte": WINDOW}}}],
        "must_not": [
            crate::es::internal_probe_exclusion(),
            // #1677: and the fleet's own traffic -- see self_addresses().
            {"terms": {"source.ip": self_addresses()}}
        ]
    }},
    "aggs": {
        "sensors": {
            "terms": {"field": "event.sensor", "size": 50},
            "aggs": {"last_seen": {"max": {"field": "@timestamp"}}}
        },
        "protocols": {"terms": {"field": "network.protocol", "size": 30}},
        "ports": {"terms": {"field": "destination.port", "size": 15}},
        "countries": {"terms": {"field": "source.geo.country_iso_code", "size": 12}},
        "providers": {"terms": {"field": "source.as.type", "size": 12}},
        "asns": {
            "terms": {"field": "source.as.asn", "size": 12},
            "aggs": {"org": {"terms": {"field": "source.as.organization_name", "size": 1}}}
        },
        // #1677: no per-agg exclusion any more. Hiding an address here
        // only ever fixed this one list while `countries`, `asns` and
        // `map_points` -- which aggregate the same documents -- kept
        // counting them. Both classes of non-attacker are now filtered
        // by the query above instead: self-generated healthchecks by
        // their `internal_probe` mark, and the fleet's own addresses,
        // tunnel endpoint included, by self_addresses().
        "top_ips": {"terms": {"field": "source.ip", "size": 15}},
        "paths": {"terms": {"field": "url.path", "size": 15}},
        "logins": {"filter": logins_filter()},
        "heatmap": {
            "filter": {"range": {"@timestamp": {"gte": "now-24h"}}},
            "aggs": {"sensors": {
                "terms": {"field": "event.sensor", "size": 50, "order": {"_count": "desc"}},
                "aggs": {"hourly": {"date_histogram": {
                    "field": "@timestamp", "fixed_interval": "1h", "min_doc_count": 0,
                    "extended_bounds": {"min": "now-23h/h", "max": "now/h"}
                }}}
            }}
        },
        "points": {
            "filter": {"exists": {"field": "source.geo.location"}},
            "aggs": {"by_place": {
                "multi_terms": {
                    "terms": [{"field": "source.geo.city_name"}, {"field": "source.geo.country_iso_code"}],
                    "size": 500
                },
                "aggs": {
                    "centroid": {"geo_centroid": {"field": "source.geo.location"}},
                    "unique_ips": {"cardinality": {"field": "source.ip"}}
                }
            }}
        }
    }
})
}

/// The overview's behavior search (every behavior slice), shared with its
/// snapshot.
pub(crate) fn behavior_body() -> Value {
    json!({
    "size": 0,
    // #1677: self-generated probe traffic is excluded from every figure on
    // this page, not just from top_ips. A Docker healthcheck connecting to
    // its own sensor is not an attack, and it was inflating sensor
    // rankings, event counts and -- because conpot's healthcheck events
    // arrive tagged T0886 -- the MITRE ICS technique tallies. 312,905 such
    // events in 24 hours, 13.5% of everything ingested.
    "query": {"bool": {
        "filter": [{"range": {"@timestamp": {"gte": WINDOW}}}],
        "must_not": [
            crate::es::internal_probe_exclusion(),
            // #1677: and the fleet's own traffic -- see self_addresses().
            {"terms": {"source.ip": self_addresses()}}
        ]
    }},
    "aggs": {
        // #3213: this was a `multi_terms` over (username, password), so
        // the panel was showing the most common PASSWORDS in the fleet.
        // An aggregation bucket key is the one value on this page that
        // cannot be scrubbed on the way out -- it is assembled by
        // Elasticsearch and never passes through a document -- so the
        // field cannot be asked for at all. Accounts are the analytic
        // value anyway: a credential spray is a spray of accounts.
        //
        // This changes the panel for EVERY sensor, not only the two in
        // #3213's scope, and that is deliberate: one aggregation over
        // one time window cannot be sensor-scoped without a second pass,
        // and leaving cowrie's passwords here would be the same leak with
        // a smaller blast radius. The response shape is unchanged -- a
        // `terms` key is a string where a `multi_terms` key was an array,
        // and the `kv()` helper already accepts both.
        "creds": {"terms": {"field": "honeypot.username", "size": 15}},
        "commands": {"terms": {"field": "honeypot.canonical_command", "size": 15}},
        "clients": {"terms": {"field": "honeypot.version", "size": 15}},
        "fingerprints": {"terms": {"field": "honeypot.canonical_fingerprint", "size": 15}},
        "alerts": {"terms": {"field": "suricata.eve.alert.signature.keyword", "size": 15}},
        "alert_cats": {"terms": {"field": "suricata.eve.alert.category.keyword", "size": 15}},
        // aggregate.go's payload leaderboard keyed on ev.shasum;
        // canonical_shasum is that same promotion (and, per
        // ip_enrichment/canonical.rs, never set on cowrie.log.closed,
        // so TTY recordings don't count as payload deliveries — #1266).
        "payloads": {
            "terms": {"field": "honeypot.canonical_shasum", "size": 50},
            "aggs": {"latest": {"top_hits": {
                "size": 1,
                "sort": [{"@timestamp": {"order": "desc"}}],
                "_source": {"includes": ["honeypot.destfile", "honeypot.url", "honeypot.filename"]}
            }}}
        }
    }
})
}

/// A snapshot answer cut down to the `allowed` aggregations, as the live
/// search with `limit_aggs` would have answered; `None` when the snapshot
/// lacks one of them.
fn slices(snapshot: &Value, allowed: &HashSet<&str>) -> Option<Value> {
    let aggregations = snapshot["aggregations"].as_object()?;
    if !allowed.iter().all(|name| aggregations.contains_key(*name)) {
        return None;
    }
    let kept: serde_json::Map<String, Value> =
        aggregations.iter().filter(|(name, _)| allowed.contains(name.as_str())).map(|(name, agg)| (name.clone(), agg.clone())).collect();
    Some(json!({"aggregations": kept}))
}

/// Each sensor's last event over the last hour, under the main search's own
/// exclusions: the live part next to the main snapshot (#3910).
fn recent_sensors_body() -> Value {
    json!({
        "size": 0,
        "track_total_hits": false,
        "query": {"bool": {
            "filter": [{"range": {"@timestamp": {"gte": "now-1h"}}}],
            "must_not": [
                crate::es::internal_probe_exclusion(),
                {"terms": {"source.ip": self_addresses()}}
            ]
        }},
        "aggs": {"sensors": {
            "terms": {"field": "event.sensor", "size": 50},
            "aggs": {"last_seen": {"max": {"field": "@timestamp"}}}
        }}
    })
}

/// The snapshot's sensors with each `last_seen` moved to the later of the
/// snapshot's and the last hour's. Counts and the sensor list stay as of the
/// snapshot.
fn with_recent_sensors(mut snapshot: Value, recent: &Value) -> Value {
    let live: Vec<Value> = recent["aggregations"]["sensors"]["buckets"].as_array().cloned().unwrap_or_default();
    if let Some(buckets) = snapshot["aggregations"]["sensors"]["buckets"].as_array_mut() {
        for bucket in buckets {
            let Some(newer) = live.iter().find(|live| live["key"] == bucket["key"]) else {
                continue;
            };
            let old = bucket["last_seen"]["value"].as_f64();
            let new = newer["last_seen"]["value"].as_f64();
            if matches!((old, new), (Some(old), Some(new)) if new > old) || (old.is_none() && new.is_some()) {
                bucket["last_seen"] = newer["last_seen"].clone();
            }
        }
    }
    snapshot
}

/// The admin-only credential pairs (D4): the top username and password pairs
/// over the overview window, with their counts.
///
/// #3213 kept passwords out of every overview aggregation, because a bucket key
/// cannot be scrubbed after Elasticsearch assembles it. Xore decided
/// (2026-11-29) that credential pairs are admin-only, so this one query carries
/// them. The BFF refuses it to a viewer (`ADMIN_READS` in authorize.ts), and the
/// viewer keeps the account-only panel (`top_creds`). Nothing here logs a key.
pub(crate) fn credential_pairs_body() -> Value {
    // The same window, probe and self-address exclusions as the overview; only
    // the aggregation differs.
    let mut body = behavior_body();
    body["aggs"] = json!({"pairs": {"multi_terms": {
        "terms": [{"field": "honeypot.username"}, {"field": "honeypot.password"}],
        "size": 15
    }}});
    body
}

/// One pair. The password is the captured value, shown only to an administrator.
#[derive(Serialize, utoipa::ToSchema)]
pub struct CredentialPair {
    pub username: String,
    pub password: String,
    pub count: u64,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct CredentialPairs {
    pub pairs: Vec<CredentialPair>,
}

/// The pairs in an answer to `credential_pairs_body`. A bucket without both a
/// username and a password is not a credential and is dropped.
pub(crate) fn credential_pairs_from(result: &Value) -> Vec<CredentialPair> {
    result["aggregations"]["pairs"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|bucket| {
            let key = bucket["key"].as_array()?;
            let username = clean(key.first()?.as_str()?);
            let password = clean(key.get(1)?.as_str()?);
            if username.trim().is_empty() || password.is_empty() {
                return None;
            }
            Some(CredentialPair {
                username,
                password,
                count: bucket["doc_count"].as_u64().unwrap_or(0),
            })
        })
        .collect()
}

#[utoipa::path(
    get,
    path = "/api/v1/overview/credential-pairs",
    summary = "Admin-only: the top username and password pairs over the overview window, with counts.",
    responses(
        (status = 200, description = "Success.", body = CredentialPairs, content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn credential_pairs(
    State(state): State<AppState>,
) -> Result<Json<CredentialPairs>, (StatusCode, String)> {
    let result = state
        .es
        .search_agg(credential_pairs_body())
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(CredentialPairs {
        pairs: credential_pairs_from(&result),
    }))
}

#[cfg(test)]
mod credential_pair_tests {
    use super::*;

    #[test]
    fn the_pairs_body_keeps_the_overview_window_and_aggregates_only_pairs() {
        let body = credential_pairs_body();
        let base = behavior_body();
        assert_eq!(body["query"], base["query"], "the window and exclusions are the overview's");
        let aggs = body["aggs"].as_object().unwrap();
        assert_eq!(aggs.keys().collect::<Vec<_>>(), vec!["pairs"]);
        let terms = &aggs["pairs"]["multi_terms"]["terms"];
        assert_eq!(terms[0]["field"], "honeypot.username");
        assert_eq!(terms[1]["field"], "honeypot.password");
    }

    /// #4319: another test changing the fleet address list on its own thread
    /// must not leak into the bodies this thread builds.
    #[test]
    fn a_neighbouring_tests_address_list_never_reaches_this_threads_bodies() {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let list = override_self_ips("203.0.113.7");
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    list.set("203.0.113.7,198.51.100.2");
                    list.set("");
                }
            })
        };
        for _ in 0..2000 {
            assert_eq!(credential_pairs_body()["query"], behavior_body()["query"]);
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().unwrap();
    }

    #[test]
    fn a_pair_keeps_its_account_password_and_count() {
        // Shape of the live multi_terms answer. The password is a sentinel, not a
        // captured value.
        let result = json!({"aggregations": {"pairs": {"buckets": [
            {"key": ["root", "sentinel-password-1"], "doc_count": 280653},
            {"key": ["admin", "sentinel-password-2"], "doc_count": 151537},
        ]}}});
        let pairs = credential_pairs_from(&result);
        let rows: Vec<(&str, &str, u64)> = pairs.iter().map(|p| (p.username.as_str(), p.password.as_str(), p.count)).collect();
        assert_eq!(rows, vec![("root", "sentinel-password-1", 280653), ("admin", "sentinel-password-2", 151537)]);
    }

    #[test]
    fn a_bucket_without_both_halves_is_not_a_credential() {
        let result = json!({"aggregations": {"pairs": {"buckets": [
            {"key": ["root"], "doc_count": 9},
            {"key": ["", "x"], "doc_count": 4},
            {"key": ["admin", ""], "doc_count": 2},
        ]}}});
        assert!(credential_pairs_from(&result).is_empty());
    }
}

#[cfg(test)]
const TUNNEL_PEER_IP: &str = crate::fleet::DEFAULT_TUNNEL_PEER_IP;

/// Addresses that belong to this fleet, and so can never be an attacker in
/// its own data.
///
/// #1677: `source.ip` on suricata-v2-* is whichever end Suricata saw as the
/// source, and for the honeypot's own machines that is *both* halves of an
/// attacker's session and the host's own outbound traffic. Measured live,
/// the VPS's own public address was the second-highest "attacker" on the
/// dashboard at 607,288 events over 48h -- reply packets to the real top
/// attacker, plus things like the host's own `apt update` to a Debian
/// mirror, which Suricata alerts on. Every one of those also contributed a
/// phantom entry to `countries`, `asns` and `map_points`, attributed to our
/// own hosting provider.
///
/// Configured rather than hardcoded: which addresses the fleet answers on
/// is a property of a deployment, not of this code. The tunnel peer is
/// always included, which preserves the exclusion this handler has always
/// had.
///
/// The list is the one `main` resolved at boot ([`install_self_addresses`]).
/// A process that never ran that step (the unit tests) reads the plain
/// variable on every call, which is what this function always did.
pub(crate) fn self_addresses() -> Vec<String> {
    #[cfg(test)]
    if let Some(raw) = TEST_SELF_IPS.with(|slot| slot.borrow().clone()) {
        return self_addresses_from(&raw, crate::fleet::tunnel_peer_ip());
    }
    let raw = match CONFIGURED_SELF_ADDRESSES.get() {
        Some(raw) => std::borrow::Cow::Borrowed(raw.as_str()),
        None => std::borrow::Cow::Owned(std::env::var("HONEYPOT_SELF_IPS").unwrap_or_default()),
    };
    self_addresses_from(&raw, crate::fleet::tunnel_peer_ip())
}

static CONFIGURED_SELF_ADDRESSES: std::sync::OnceLock<String> = std::sync::OnceLock::new();

#[cfg(test)]
thread_local! {
    static TEST_SELF_IPS: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// #4319: a test that needs a particular fleet address list sets it for its
/// own thread only, for as long as the returned guard lives. The process
/// environment is never written by a test: `std::env::set_var` is visible to
/// every test thread, so a test that built two request bodies could see the
/// variable change between the two builds (the old `HONEYPOT_SELF_IPS` race).
/// `#[tokio::test]` runs on the test's own thread, so the override holds
/// across its awaits.
#[cfg(test)]
pub(crate) fn override_self_ips(raw: &str) -> SelfIpsOverride {
    TEST_SELF_IPS.with(|slot| *slot.borrow_mut() = Some(raw.to_string()));
    SelfIpsOverride
}

#[cfg(test)]
pub(crate) struct SelfIpsOverride;

#[cfg(test)]
impl SelfIpsOverride {
    pub(crate) fn set(&self, raw: &str) {
        TEST_SELF_IPS.with(|slot| *slot.borrow_mut() = Some(raw.to_string()));
    }
}

#[cfg(test)]
impl Drop for SelfIpsOverride {
    fn drop(&mut self) {
        TEST_SELF_IPS.with(|slot| *slot.borrow_mut() = None);
    }
}

/// #3790: `HONEYPOT_SELF_IPS`, or the file `HONEYPOT_SELF_IPS_FILE` names.
/// Swarm stacks have no `.env` interpolation and these are the fleet's real
/// public addresses, so the stacks hand them over as a secret. Same rules as
/// every other `_FILE` value (`trust::secret`): both set, an unreadable file
/// or an empty file refuse to boot. Unset is the old behaviour (the tunnel
/// peer only). Pure, so its truth table is tested without the process
/// environment.
pub fn self_addresses_from_env(
    env: &dyn Fn(&str) -> Option<String>,
    read: &dyn Fn(&str) -> std::io::Result<String>,
) -> Result<String, crate::trust::TrustRefusal> {
    Ok(crate::trust::secret(env, read, "HONEYPOT_SELF_IPS")?.unwrap_or_default())
}

/// Called once by `main`, before either listener or any worker loop starts.
/// A second call keeps the first value.
pub fn install_self_addresses(raw: String) {
    let _ = CONFIGURED_SELF_ADDRESSES.set(raw);
}

/// Entries are separated by commas or whitespace, so a secret file can hold
/// one address per line as well as the variable's comma-separated form.
fn self_addresses_from(raw: &str, tunnel_peer: &str) -> Vec<String> {
    let mut addresses: Vec<String> = raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|value| !value.is_empty())
        .map(String::from)
        .collect();
    if !addresses.iter().any(|value| value == tunnel_peer) {
        addresses.push(tunnel_peer.to_string());
    }
    addresses
}

#[derive(Serialize)]
pub struct Kv {
    pub key: String,
    pub count: u64,
    /// Investigate link, same pivot targets as the Go "tbl" template.
    pub link: String,
}

#[derive(Serialize)]
pub struct HeatCell {
    pub label: String,
    pub count: u64,
    /// 0-100 intensity relative to the row's own max.
    pub pct: u8,
}

#[derive(Serialize)]
pub struct HeatRow {
    pub sensor: String,
    pub cells: Vec<HeatCell>,
}

#[derive(Serialize)]
pub struct MapPoint {
    pub city: String,
    pub country: String,
    pub lat: f64,
    pub lon: f64,
    pub events: u64,
    pub ips: u64,
    /// Marker drill-down target. Since #2045 the events endpoint takes a
    /// city filter, so pins drill to the exact city (the Go tier's
    /// mapPointEventsURL behaviour); country-only when the city is empty.
    pub url: String,
}

/// One row of the overview "Captured payloads" card — aggregate.go's
/// payloadRow (shasum / attacker target path / seen count / lookup links).
#[derive(Serialize)]
pub struct PayloadRow {
    pub shasum: String,
    /// Where the attacker tried to write the payload (classify.go's
    /// ev.download: destfile/url/filename, whichever the sensor filled).
    pub download: String,
    pub count: u64,
    pub link: String,
    pub vt: String,
}

#[derive(Serialize)]
pub struct SensorFeed {
    pub name: String,
    pub count: u64,
    pub last_seen: String,
    pub state: String,
}

#[derive(Serialize)]
pub struct Dashboard {
    pub protocols: Vec<Kv>,
    pub top_ports: Vec<Kv>,
    pub countries: Vec<Kv>,
    pub asns: Vec<Kv>,
    /// ASNs' deliberate half/half sibling (#1565, overview.html:259).
    pub providers: Vec<Kv>,
    pub top_ips: Vec<Kv>,
    pub top_paths: Vec<Kv>,
    pub top_creds: Vec<Kv>,
    pub top_commands: Vec<Kv>,
    pub clients: Vec<Kv>,
    pub fingerprints: Vec<Kv>,
    pub alerts: Vec<Kv>,
    pub alert_cats: Vec<Kv>,
    pub payloads: Vec<PayloadRow>,
    pub logins: u64,
    pub heatmap: Vec<HeatRow>,
    pub map_points: Vec<MapPoint>,
    #[serde(skip)]
    pub(crate) map_window_hours: u8,
    pub sensors: Vec<SensorFeed>,
}

fn key_string(bucket: &Value) -> String {
    let key = &bucket["key"];
    key.as_str()
        .map(String::from)
        .or_else(|| key.as_i64().map(|n| n.to_string()))
        .or_else(|| key.as_f64().map(|n| n.to_string()))
        .unwrap_or_default()
}

/// The overview's top-credentials rows: accounts with their counts.
///
/// #3213 narrowed the `creds` aggregation from a `multi_terms` over
/// (username, password) to one `terms` on the username, so a bucket key is
/// a string. This parser still read the key as an array, found nothing, and
/// the panel showed "nothing recorded" against a populated index. Both
/// shapes are read here, and only the account is ever kept: a legacy pair
/// key contributes its first part and the password is dropped, so the
/// #3213 rule holds for old snapshots too.
fn top_creds_rows(behavior: &Value) -> Vec<Kv> {
    behavior["aggregations"]["creds"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|bucket| {
            let account = match &bucket["key"] {
                Value::Array(parts) => parts.first().and_then(Value::as_str).unwrap_or(""),
                other => other.as_str().unwrap_or(""),
            };
            let account = clean(account);
            (!account.trim().is_empty()).then(|| Kv {
                key: account,
                count: bucket["doc_count"].as_u64().unwrap_or(0),
                link: "/events?kind=login".to_string(),
            })
        })
        .collect()
}

fn kv_rows(result: &Value, agg: &str, link: impl Fn(&str) -> String) -> Vec<Kv> {
    result["aggregations"][agg]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|bucket| {
            let key = key_string(bucket);
            Kv { link: link(&key), count: bucket["doc_count"].as_u64().unwrap_or(0), key }
        })
        .filter(|row| !row.key.is_empty())
        .collect()
}

/// Strip trailing NULs and control bytes attackers embed in telnet
/// credentials (the Go classify path trimmed these in-process).
fn clean(value: &str) -> String {
    value.chars().filter(|c| !c.is_control()).collect::<String>().replace("\\x00", "")
}

#[utoipa::path(
    get,
    path = "/api/v1/overview/dashboard",
    summary = "The one aggregation the overview page renders, sliced by ?parts=.",
    params(
        ("parts" = inline(Option<String>), Query, description = "Comma-separated subset of slice names; absent or empty means every slice."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn dashboard(
    State(state): State<AppState>,
    Query(query): Query<DashboardQuery>,
) -> Result<Json<Dashboard>, (StatusCode, String)> {
    let (main_allowed, behavior_allowed) = allowed_aggs(query.parts.as_deref());
    // #2046: when a caller asks for the heatmap or map points and a rollup
    // covers the window, the panel is served from its derived index and the
    // corresponding agg is dropped from the live search entirely. An
    // uncovered page (fresh deploy before the dashboard-rollups worker's
    // backfill lands, or a disabled loop) falls through to the original
    // aggregation slices unchanged.
    let mut main_allowed = main_allowed;
    let rolled_heatmap = if main_allowed.contains("heatmap") {
        heatmap_from_rollup(&state).await
    } else {
        None
    };
    if rolled_heatmap.is_some() {
        main_allowed.remove("heatmap");
    }
    let rolled_points = if main_allowed.contains("points") {
        map_points_from_rollup(&state).await
    } else {
        None
    };
    if rolled_points.is_some() {
        main_allowed.remove("points");
    }
    // #1963: a tab asking only for its own slices skips the other search
    // entirely -- the evidence tab never needed the geo_centroid sweep,
    // and the live tab never needed the multi_terms credential pair.
    // try_join! keeps them concurrent when both do run, as before.
    //
    // #3910: each search is first the worker's snapshot of it
    // (`page_rollup`), cut down to the requested slices; a slice the
    // snapshot lacks sends that search live. The sensors' last-seen times are
    // brought up to date from the last hour, so a sensor's state never
    // trails by a cycle.
    let (main, behavior) = tokio::try_join!(
        async {
            if main_allowed.is_empty() {
                return Ok(json!({}));
            }
            let snapshot = crate::page_rollup::read(&state, crate::page_rollup::OVERVIEW_MAIN).await;
            match snapshot.and_then(|snapshot| slices(&snapshot, &main_allowed)) {
                Some(snapshot) if main_allowed.contains("sensors") => {
                    let recent = state
                        .es
                        .search_agg(recent_sensors_body())
                        .await
                        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
                    Ok(with_recent_sensors(snapshot, &recent))
                }
                Some(snapshot) => Ok(snapshot),
                None => state
                    .es
                    .search_agg(limit_aggs(main_body(), &main_allowed))
                    .await
                    .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string())),
            }
        },
        async {
            if behavior_allowed.is_empty() {
                return Ok(json!({}));
            }
            let snapshot = crate::page_rollup::read(&state, crate::page_rollup::OVERVIEW_BEHAVIOR).await;
            match snapshot.and_then(|snapshot| slices(&snapshot, &behavior_allowed)) {
                Some(snapshot) => Ok(snapshot),
                None => state
                    .es
                    .search_agg(limit_aggs(behavior_body(), &behavior_allowed))
                    .await
                    .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string())),
            }
        },
    )?;

    // ASN rows: "AS<number> <org>", same label shape as the Go tier.
    let asns = main["aggregations"]["asns"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|bucket| {
            let number = key_string(bucket);
            let org = bucket["org"]["buckets"]
                .as_array()
                .and_then(|orgs| orgs.first())
                .map(key_string)
                .unwrap_or_default();
            Kv {
                key: format!("AS{number} {org}").trim_end().to_string(),
                count: bucket["doc_count"].as_u64().unwrap_or(0),
                link: format!("/events?asn={number}"),
            }
        })
        .collect();

    let top_creds = top_creds_rows(&behavior);

    // Payload rows: "seen | sha-256 | attacker target path | lookup",
    // ported from aggregate.go's payloadRows (overview.html:400-412).
    let payloads = behavior["aggregations"]["payloads"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|bucket| {
            let shasum = key_string(bucket);
            let hp = &bucket["latest"]["hits"]["hits"][0]["_source"]["honeypot"];
            let download = ["destfile", "url", "filename"]
                .iter()
                .map(|field| hp[*field].as_str().unwrap_or(""))
                .find(|value| !value.is_empty())
                .unwrap_or("")
                .to_string();
            PayloadRow {
                count: bucket["doc_count"].as_u64().unwrap_or(0),
                link: format!("/events?shasum={shasum}"),
                vt: format!("https://www.virustotal.com/gui/file/{shasum}"),
                shasum,
                download,
            }
        })
        .filter(|row| !row.shasum.is_empty())
        .collect();

    // #2046: primary path is the rollup (see the gated reads above); this
    // assembly runs only on the fall-through path.
    let heatmap = match rolled_heatmap {
        Some(rows) => rows,
        None => main["aggregations"]["heatmap"]["sensors"]["buckets"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|sensor| {
                let counts: Vec<(String, u64)> = sensor["hourly"]["buckets"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|bucket| {
                        (
                            bucket["key_as_string"].as_str().unwrap_or("").to_string(),
                            bucket["doc_count"].as_u64().unwrap_or(0),
                        )
                    })
                    .collect();
                let max = counts.iter().map(|(_, count)| *count).max().unwrap_or(0).max(1);
                HeatRow {
                    sensor: sensor["key"].as_str().unwrap_or("").to_string(),
                    cells: counts
                        .into_iter()
                        .map(|(label, count)| {
                            HeatCell { pct: ((count * 100) / max) as u8, label, count }
                        })
                        .collect(),
                }
            })
            .collect(),
    };

    let (map_points, map_window_hours) = match rolled_points {
        Some(points) => (points, 24),
        None => (build_live_map_points(&main), 48),
    };

    let now_ms = chrono::Utc::now().timestamp_millis();
    let sensors = main["aggregations"]["sensors"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|bucket| {
            let last_seen = bucket["last_seen"]["value_as_string"].as_str().unwrap_or("").to_string();
            let last_ms = bucket["last_seen"]["value"].as_f64().unwrap_or(0.0) as i64;
            let age_s = ((now_ms - last_ms) / 1000).max(0);
            SensorFeed {
                name: bucket["key"].as_str().unwrap_or("").to_string(),
                count: bucket["doc_count"].as_u64().unwrap_or(0),
                last_seen,
                state: if age_s < 300 {
                    "active"
                } else if age_s < 3600 {
                    "quiet"
                } else {
                    "stale"
                }
                .to_string(),
            }
        })
        .collect();

    Ok(Json(Dashboard {
        protocols: kv_rows(&main, "protocols", |key| format!("/events?proto={key}")),
        top_ports: kv_rows(&main, "ports", |key| format!("/events?port={key}")),
        countries: kv_rows(&main, "countries", |key| format!("/events?country={key}")),
        asns,
        providers: kv_rows(&main, "providers", |key| format!("/events?provider={key}")),
        top_ips: kv_rows(&main, "top_ips", |key| format!("/events?ip={key}")),
        top_paths: kv_rows(&main, "paths", |key| format!("/events?path={key}")),
        top_creds,
        top_commands: kv_rows(&behavior, "commands", |_| "/commands".to_string()),
        clients: kv_rows(&behavior, "clients", |_| "/events".to_string()),
        fingerprints: kv_rows(&behavior, "fingerprints", |_| "/events".to_string()),
        alerts: kv_rows(&behavior, "alerts", |_| "/events".to_string()),
        alert_cats: kv_rows(&behavior, "alert_cats", |_| "/events".to_string()),
        payloads,
        logins: main["aggregations"]["logins"]["doc_count"].as_u64().unwrap_or(0),
        heatmap,
        map_points,
        map_window_hours,
        sensors,
    }))
}

/// The drill-in target for one map pin: the exact city since #2045 (the
/// Go tier's mapPointEventsURL behaviour), country-only when a pin lacks
/// the city key. Shared by both point sources below so the two can never
/// drift apart.
fn pin_url(country: &str, city: &str) -> String {
    if city.is_empty() {
        format!("/events?country={country}")
    } else {
        format!("/events?city={}", crate::services_control::urlencode(city))
    }
}

/// The live multi_terms aggregation result → MapPoints: the original path,
/// kept as #2046's fall-through when geo-rollup-v1 isn't populated yet.
fn build_live_map_points(main: &Value) -> Vec<MapPoint> {
    main["aggregations"]["points"]["by_place"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|bucket| {
            let key = bucket["key"].as_array()?;
            let country = key.get(1)?.as_str().unwrap_or("").to_string();
            let city = key.first()?.as_str().unwrap_or("").to_string();
            Some(MapPoint {
                url: pin_url(&country, &city),
                city,
                country,
                lat: bucket["centroid"]["location"]["lat"].as_f64()?,
                lon: bucket["centroid"]["location"]["lon"].as_f64()?,
                events: bucket["doc_count"].as_u64().unwrap_or(0),
                ips: bucket["unique_ips"]["value"].as_u64().unwrap_or(0),
            })
        })
        .collect()
}

/// #2046: 24h heat rows from rolled fleet hour docs — per-hour per-sensor
/// counts folded across 24 buckets into rows ordered by their 24h total
/// (the live terms agg's implicit `_count desc` order), capped at the same
/// 50 sensors the slice always carried. Cell labels reuse the date_histogram
/// `key_as_string` format so tooltip text is byte-identical to the live path.
async fn heatmap_from_rollup(state: &AppState) -> Option<Vec<HeatRow>> {
    let docs = crate::rollups::fleet_hours(state, 24).await.ok()?;
    if !crate::rollups::covered(docs.len(), 24) {
        return None;
    }
    let start = crate::rollups::hour_floor(chrono::Utc::now()) - chrono::Duration::hours(23);
    let mut totals: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut cells: std::collections::HashMap<String, [u64; 24]> = std::collections::HashMap::new();
    for (hour, doc) in &docs {
        let offset = (*hour - start).num_hours();
        if !(0..24).contains(&offset) {
            continue;
        }
        for entry in doc["sensors"].as_array().into_iter().flatten() {
            let sensor = entry["key"].as_str().unwrap_or("");
            if sensor.is_empty() {
                continue;
            }
            let count = entry["count"].as_u64().unwrap_or(0);
            *totals.entry(sensor.to_string()).or_insert(0) += count;
            cells.entry(sensor.to_string()).or_default()[offset as usize] += count;
        }
    }
    let mut rows: Vec<(String, u64)> = totals.into_iter().collect();
    rows.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    Some(
        rows.into_iter()
            .take(50)
            .map(|(sensor, _)| {
                let counts = cells.remove(&sensor).unwrap_or([0; 24]);
                // pct relative to the row's own max, same as the live path.
                let max = counts.iter().copied().max().unwrap_or(0).max(1);
                HeatRow {
                    sensor,
                    cells: counts
                        .iter()
                        .enumerate()
                        .map(|(offset, count)| HeatCell {
                            pct: ((count * 100) / max) as u8,
                            label: crate::rollups::bucket_label(
                                start + chrono::Duration::hours(offset as i64),
                            ),
                            count: *count,
                        })
                        .collect(),
                }
            })
            .collect(),
    )
}

/// #2046: map points from geo-rollup-v1's per-city docs. An empty/unreadable
/// rollup index falls through to the live aggregation rather than serving an
/// empty map — for a genuinely quiet window both paths agree on "no pins",
/// so no coverage gate is needed here.
async fn map_points_from_rollup(state: &AppState) -> Option<Vec<MapPoint>> {
    let cities = crate::rollups::geo_cities(state).await.ok()?;
    if cities.is_empty() {
        return None;
    }
    Some(cities.iter().filter_map(map_point_from_geo_city).collect())
}

/// One geo-rollup-v1 city doc to a map pin. The IP count is stored as
/// `unique_ips` by `rollups::geo_city_doc` (#3938: this used to read `ips`,
/// so every rollup pin showed 0 addresses).
fn map_point_from_geo_city(city: &Value) -> Option<MapPoint> {
    let country = city["country"].as_str()?;
    let name = city["city"].as_str()?;
    Some(MapPoint {
        url: pin_url(country, name),
        city: name.to_string(),
        country: country.to_string(),
        lat: city["lat"].as_f64()?,
        lon: city["lon"].as_f64()?,
        events: city["events"].as_u64().unwrap_or(0),
        ips: city["unique_ips"].as_u64().unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #3938: a city doc written by the geo writer must read back with its
    /// address count (the rollup path used to read `ips` and serve 0).
    #[test]
    fn map_pin_reads_the_unique_ip_count_the_geo_writer_stores() {
        let doc = crate::rollups::geo_city_doc(
            "Munich",
            "DE",
            48.14,
            11.58,
            42,
            7,
            "2026-11-30T00:00:00.000Z",
        );
        let pin = map_point_from_geo_city(&doc).expect("a complete city doc makes a pin");
        assert_eq!(pin.ips, 7);
        assert_eq!(pin.events, 42);
        assert_eq!(pin.city, "Munich");
        assert_eq!(pin.country, "DE");
    }

    #[test]
    fn a_different_relay_is_always_excluded_once() {
        assert_eq!(
            self_addresses_from("203.0.113.7,192.0.2.7", "192.0.2.7"),
            vec!["203.0.113.7", "192.0.2.7"]
        );
        assert_eq!(
            self_addresses_from("203.0.113.7", "192.0.2.7"),
            vec!["203.0.113.7", "192.0.2.7"]
        );
    }

    /// #3790: the plain variable, the swarm secret file, and the refusals,
    /// over an injected environment and file system (no process state).
    #[test]
    fn self_addresses_come_from_the_variable_or_a_secret_file() {
        use std::collections::HashMap;
        let files: HashMap<&str, &str> = [
            ("/run/secrets/self_ips", "203.0.113.7\n198.51.100.2\n"),
            ("/run/secrets/self_ips_commas", "203.0.113.7, 198.51.100.2\n"),
            ("/run/secrets/empty", " \n"),
        ]
        .into();
        let resolve = |pairs: &[(&str, &str)]| {
            let env: HashMap<String, String> =
                pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            self_addresses_from_env(&|key| env.get(key).cloned(), &|path| {
                files.get(path).map(|v| v.to_string()).ok_or_else(|| std::io::Error::other("no such file"))
            })
            .map(|raw| self_addresses_from(&raw, "192.0.2.7"))
            .map_err(|refusal| refusal.to_string())
        };
        let ours = vec!["203.0.113.7".to_string(), "198.51.100.2".to_string(), "192.0.2.7".to_string()];

        // Neither set: the tunnel peer only, as before.
        assert_eq!(resolve(&[]), Ok(vec!["192.0.2.7".to_string()]));
        // An empty variable still counts as unset.
        assert_eq!(resolve(&[("HONEYPOT_SELF_IPS", "")]), Ok(vec!["192.0.2.7".to_string()]));
        // The variable, unchanged.
        assert_eq!(resolve(&[("HONEYPOT_SELF_IPS", "203.0.113.7,198.51.100.2")]), Ok(ours.clone()));
        // The file, one address per line or comma-separated.
        assert_eq!(resolve(&[("HONEYPOT_SELF_IPS_FILE", "/run/secrets/self_ips")]), Ok(ours.clone()));
        assert_eq!(resolve(&[("HONEYPOT_SELF_IPS_FILE", "/run/secrets/self_ips_commas")]), Ok(ours));

        // Both set: refused rather than picking one.
        let both = resolve(&[
            ("HONEYPOT_SELF_IPS", "203.0.113.7"),
            ("HONEYPOT_SELF_IPS_FILE", "/run/secrets/self_ips"),
        ])
        .unwrap_err();
        assert!(both.contains("E-TRUST-CONFIG") && both.contains("both"), "{both}");
        // An empty or unreadable file is a broken secret, not "no addresses":
        // booting on it would rank the fleet's own hosts as attackers.
        let empty = resolve(&[("HONEYPOT_SELF_IPS_FILE", "/run/secrets/empty")]).unwrap_err();
        assert!(empty.contains("empty"), "{empty}");
        let missing = resolve(&[("HONEYPOT_SELF_IPS_FILE", "/run/secrets/missing")]).unwrap_err();
        assert!(missing.contains("cannot be read"), "{missing}");
    }

    /// #4319: the list is set through a per-thread override, never through
    /// the process environment, so no other test can observe these values.
    /// (Before, this test wrote `HONEYPOT_SELF_IPS` with `set_var`, and any
    /// test that built two request bodies could straddle a write.)
    #[test]
    fn self_addresses_reads_config_and_always_keeps_the_tunnel() {
        // Unset: the exclusion this handler has always had, and nothing else.
        let list = override_self_ips("");
        assert_eq!(self_addresses(), vec![TUNNEL_PEER_IP.to_string()]);

        // Configured: the deployment's own addresses, tunnel still included.
        list.set("203.0.113.7, 198.51.100.2");
        assert_eq!(
            self_addresses(),
            vec!["203.0.113.7".to_string(), "198.51.100.2".to_string(), TUNNEL_PEER_IP.to_string()]
        );

        // Naming the tunnel explicitly must not list it twice -- a duplicated
        // term is harmless to Elasticsearch but the operator would have to
        // wonder whether it meant something.
        list.set("10.8.0.1,203.0.113.7");
        assert_eq!(
            self_addresses(),
            vec![TUNNEL_PEER_IP.to_string(), "203.0.113.7".to_string()]
        );

        // Empty and whitespace-only entries are operator typos, not addresses.
        list.set(" , ,203.0.113.7, ");
        assert_eq!(
            self_addresses(),
            vec!["203.0.113.7".to_string(), TUNNEL_PEER_IP.to_string()]
        );

        // #2113: the configuration-dependent halves of events.rs's
        // fleet-attribution coverage live here, with the list this test owns:
        // a public address is ours ONLY when it is configured.
        list.set("");
        assert!(
            !crate::events::is_fleet_address("203.0.113.4"),
            "an unconfigured public address must not count as ours"
        );

        list.set("203.0.113.4,198.51.100.7");
        let configured = self_addresses();
        assert!(configured.iter().any(|own| own == "203.0.113.4"), "{configured:?}");
        assert!(
            crate::events::is_fleet_address("203.0.113.4"),
            "the same address configured is ours"
        );
    }

    #[test]
    fn parts_absent_or_empty_means_every_slice() {
        let main_count = SLICES.iter().filter(|(_, search, _)| *search == Search::Main).count();
        let behavior_count = SLICES.iter().filter(|(_, search, _)| *search == Search::Behavior).count();

        for parts in [None, Some(""), Some(", ")] {
            let (main, behavior) = allowed_aggs(parts);
            assert_eq!(main.len(), main_count, "parts={parts:?}");
            assert_eq!(behavior.len(), behavior_count, "parts={parts:?}");
        }
    }

    #[test]
    fn parts_pick_only_their_own_search() {
        // The overview live tab's three slices all come from the main
        // search, so a tick parked there never runs the behavior side at
        // all -- that is the whole point (#1963).
        let (main, behavior) = allowed_aggs(Some("sensors,heatmap,map_points"));
        assert_eq!(main, HashSet::from(["sensors", "heatmap", "points"]));
        assert!(behavior.is_empty());
    }

    #[test]
    fn parts_ignore_unknown_and_blank_names() {
        // A frontend older than a renamed slice must not lose the rest of
        // its payload for asking about it.
        let (_, behavior) = allowed_aggs(Some("payloads,retired_slice,, "));
        assert_eq!(behavior, HashSet::from(["payloads"]));
    }

    #[test]
    fn the_snapshots_hold_every_slice() {
        let (main_body, behavior_body) = (main_body(), behavior_body());
        let main: HashSet<&str> = main_body["aggs"].as_object().unwrap().keys().map(String::as_str).collect();
        let behavior: HashSet<&str> = behavior_body["aggs"].as_object().unwrap().keys().map(String::as_str).collect();
        let (all_main, all_behavior) = allowed_aggs(None);
        assert_eq!(main, all_main);
        assert_eq!(behavior, all_behavior);
    }

    #[test]
    fn a_snapshot_is_cut_to_the_requested_slices_or_not_used() {
        let snapshot = json!({"aggregations": {"countries": {"buckets": []}, "sensors": {"buckets": []}}});
        let (main, _) = allowed_aggs(Some("countries"));
        assert_eq!(slices(&snapshot, &main), Some(json!({"aggregations": {"countries": {"buckets": []}}})));
        // A slice the snapshot does not hold (the heatmap while its rollup
        // is not covered) sends the search live.
        let (main, _) = allowed_aggs(Some("countries,heatmap"));
        assert_eq!(slices(&snapshot, &main), None);
        assert_eq!(slices(&json!({}), &main), None);
    }

    #[test]
    fn the_last_hour_moves_a_sensors_last_seen_forward_only() {
        let snapshot = json!({"aggregations": {"sensors": {"buckets": [
            {"key": "cowrie", "doc_count": 9, "last_seen": {"value": 100.0, "value_as_string": "old"}},
            {"key": "wordpot", "doc_count": 1, "last_seen": {"value": 300.0, "value_as_string": "kept"}}
        ]}}});
        let recent = json!({"aggregations": {"sensors": {"buckets": [
            {"key": "cowrie", "doc_count": 2, "last_seen": {"value": 200.0, "value_as_string": "new"}},
            {"key": "wordpot", "doc_count": 1, "last_seen": {"value": 250.0, "value_as_string": "older"}},
            {"key": "dionaea", "doc_count": 1, "last_seen": {"value": 900.0, "value_as_string": "unknown"}}
        ]}}});
        let merged = with_recent_sensors(snapshot, &recent);
        let buckets = merged["aggregations"]["sensors"]["buckets"].as_array().unwrap();
        assert_eq!(buckets.len(), 2, "the sensor list stays the snapshot's");
        assert_eq!((buckets[0]["last_seen"]["value_as_string"].as_str(), buckets[0]["doc_count"].as_u64()), (Some("new"), Some(9)));
        assert_eq!(buckets[1]["last_seen"]["value_as_string"], "kept");
    }

    #[test]
    fn limit_aggs_drops_unrequested_aggregations_but_keeps_the_rest_of_the_body() {
        let (main_allowed, _) = allowed_aggs(Some("heatmap"));
        let body = limit_aggs(json!({"size": 0, "query": {"match_all": {}}, "aggs": {"heatmap": {}, "points": {}}}), &main_allowed);
        assert_eq!(body["size"], 0);
        assert!(body["aggs"].get("heatmap").is_some());
        assert!(body["aggs"].get("points").is_none());

        // Nothing requested from this search: aggs ends up empty rather
        // than absent -- harmless, because the handler skips the search.
        let (_, behavior_allowed) = allowed_aggs(Some("heatmap"));
        let body = limit_aggs(json!({"size": 0, "aggs": {"creds": {}}}), &behavior_allowed);
        assert!(body["aggs"].as_object().unwrap().is_empty());
    }

    #[test]
    fn top_creds_reads_the_account_bucket_key_and_keeps_counts() {
        // Shape of the live `creds` terms aggregation (accounts, 7-day
        // window, real counts). #3213: no password reaches an aggregation.
        let behavior = json!({"aggregations": {"creds": {"buckets": [
            {"key": "root", "doc_count": 280653},
            {"key": "admin", "doc_count": 151537},
            {"key": "enable", "doc_count": 15422},
            {"key": "", "doc_count": 3},
        ]}}});
        let rows: Vec<(String, u64)> = top_creds_rows(&behavior).into_iter().map(|r| (r.key, r.count)).collect();
        assert_eq!(
            rows,
            vec![("root".to_string(), 280653), ("admin".to_string(), 151537), ("enable".to_string(), 15422)]
        );
    }

    #[test]
    fn top_creds_reads_a_legacy_pair_key_as_its_account_only() {
        // The pre-#3213 multi_terms key is still accepted from an old
        // snapshot, but the password half is dropped before the row is built.
        let behavior = json!({"aggregations": {"creds": {"buckets": [
            {"key": ["root", "sentinel-not-a-real-pw"], "doc_count": 9},
        ]}}});
        let rows = top_creds_rows(&behavior);
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].key.as_str(), rows[0].count), ("root", 9));
        assert!(!rows.iter().any(|r| r.key.contains("sentinel")));
    }
}
