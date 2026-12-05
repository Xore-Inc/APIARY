//! Reputation of indicators (#4339 feeds-2): what the upstream feeds and the
//! lookup services say about an IP address, a payload SHA-256 or a domain.
//!
//! Two stores, both written by `scripts/upstream-reputation-feeds.py load`:
//!
//! * `apiary-knowledge-ioc-v1`: one row per feed (Feodo Tracker, SSLBL,
//!   Spamhaus DROP, FireHOL level1, ET compromised, blocklist.de, CINS Army,
//!   Tor exit list, DShield, OpenPhish, CIRCL and Botvrij.eu MISP, abuse.ch
//!   URLhaus / ThreatFox / MalwareBazaar) and indicator. A source address is
//!   matched against `network` (an `ip_range`), so a blocklist CIDR covers
//!   every address inside it; a MISP row carries the event it came from as its
//!   "pulse".
//! * `apiary-knowledge-reputation-v1`: one row per lookup service (AbuseIPDB,
//!   OTX, CrowdSec, GreyNoise, VirusTotal, Hybrid Analysis, MalShare,
//!   Pulsedive, URLScan, Shodan InternetDB) and indicator, with the verdict,
//!   the provider's own words, the OTX pulses and when it was looked up.
//!
//! Every entry names its source and version (the feed's upstream version or
//! the provider's API version). Read-only here: nothing in this module sends
//! anything to a provider.
//!
//! `GET /api/v1/reputation?ips=&hashes=&domains=` answers per indicator; the
//! source and indicator lists carry the same answer as a compact `rep` badge
//! (level, number of sources that flagged it, their names).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use axum::{extract::{Query, State}, http::StatusCode, Json};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::AppState;

pub const REPUTATION_INDEX: &str = "apiary-knowledge-reputation-v1";
pub const IOC_INDEX: &str = "apiary-knowledge-ioc-v1";
/// Indicators per kind one request may name.
pub const MAX_VALUES: usize = 100;
/// The most rows of a list a badge is computed for (the busiest ones).
pub const LIST_CAP: usize = 300;
const HIT_CAP: u64 = 4000;

#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct Pulse {
    pub id: String,
    pub name: String,
    pub url: String,
}

#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct RepSource {
    pub source: String,
    /// feed or lookup.
    pub kind: String,
    /// malicious, suspicious, benign or unknown.
    pub verdict: String,
    pub score: Option<f64>,
    pub summary: String,
    /// The feed's upstream version, or the provider's API version.
    pub version: String,
    pub looked_up_at: String,
    pub reference: String,
    pub malware: Vec<String>,
    pub tags: Vec<String>,
    pub pulses: Vec<Pulse>,
    pub ports: Vec<u64>,
    pub cves: Vec<String>,
    pub details: Value,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Rep {
    /// The worst verdict any source gave: malicious, suspicious, benign or unknown.
    pub level: String,
    /// Sources that flagged it malicious or suspicious.
    pub flagged: usize,
    pub sources: Vec<RepSource>,
}

/// The compact form lists carry.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Badge {
    pub level: String,
    pub flagged: usize,
    pub names: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Ip,
    Sha256,
    Domain,
}

fn rank(verdict: &str) -> u8 {
    match verdict {
        "malicious" => 3,
        "suspicious" => 2,
        "benign" => 1,
        _ => 0,
    }
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::Array(items) => items.iter().filter_map(|x| x.as_str()).filter(|s| !s.is_empty()).map(String::from).collect(),
        Value::String(s) if !s.is_empty() => vec![s.clone()],
        _ => vec![],
    }
}

/// Whether `ip` lies inside the CIDR (or equals the single address) `network`.
pub fn contains(network: &str, ip: &IpAddr) -> bool {
    let (addr, bits) = match network.split_once('/') {
        Some((a, b)) => match (a.parse::<IpAddr>(), b.parse::<u32>()) {
            (Ok(a), Ok(b)) => (a, b),
            _ => return false,
        },
        None => match network.parse::<IpAddr>() {
            Ok(a) => (a, if a.is_ipv4() { 32 } else { 128 }),
            Err(_) => return false,
        },
    };
    match (addr, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) if bits <= 32 => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(n) & mask == u32::from(*i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) if bits <= 128 => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(n) & mask == u128::from(*i) & mask
        }
        _ => false,
    }
}

/// The two searches (reputation rows, indicator catalog rows) for `values`.
pub fn bodies(kind: Kind, values: &[String]) -> (Value, Value) {
    let rep = json!({"size": HIT_CAP, "query": {"terms": {"indicator": values}}});
    let field = match kind {
        Kind::Ip => "network",
        Kind::Sha256 => "sha256",
        Kind::Domain => "domain",
    };
    let ioc = json!({
        "size": HIT_CAP,
        "query": {"terms": {field: values}},
        "_source": ["source", "type", "value", "network", "verdict", "threat", "malware", "tags", "confidence", "reference", "ioc_version", "first_seen", "last_seen",
                    "pulse_id", "pulse_name", "pulse_url", "pulse_author"],
    });
    (rep, ioc)
}

fn hits(result: &Value) -> Vec<Value> {
    result["hits"]["hits"].as_array().cloned().unwrap_or_default().into_iter().map(|h| h["_source"].clone()).collect()
}

fn feed_entry(doc: &Value) -> RepSource {
    let mut pulses = vec![];
    if let Some(id) = doc["pulse_id"].as_str().filter(|s| !s.is_empty()) {
        pulses.push(Pulse { id: id.into(), name: text(&doc["pulse_name"]), url: text(&doc["pulse_url"]) });
    }
    let first = text(&doc["first_seen"]);
    let last = text(&doc["last_seen"]);
    RepSource {
        source: text(&doc["source"]),
        kind: "feed".into(),
        verdict: Some(text(&doc["verdict"])).filter(|v| !v.is_empty()).unwrap_or_else(|| "malicious".into()),
        score: doc["confidence"].as_f64(),
        summary: [text(&doc["threat"]), if first.is_empty() { String::new() } else { format!("first seen {first}") }, if last.is_empty() { String::new() } else { format!("last seen {last}") }]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        version: text(&doc["ioc_version"]),
        looked_up_at: String::new(),
        reference: text(&doc["reference"]),
        malware: strings(&doc["malware"]),
        tags: strings(&doc["tags"]),
        pulses,
        ..RepSource::default()
    }
}

fn lookup_entry(doc: &Value) -> RepSource {
    let pulses = doc["pulses"]
        .as_array()
        .map(|items| items.iter().map(|p| Pulse { id: text(&p["id"]), name: text(&p["name"]), url: text(&p["url"]) }).collect())
        .unwrap_or_default();
    RepSource {
        source: text(&doc["source"]),
        kind: "lookup".into(),
        verdict: Some(text(&doc["verdict"])).filter(|v| !v.is_empty()).unwrap_or_else(|| "unknown".into()),
        score: doc["score"].as_f64(),
        summary: text(&doc["summary"]),
        version: text(&doc["source_version"]),
        looked_up_at: text(&doc["looked_up_at"]),
        reference: text(&doc["reference"]),
        malware: strings(&doc["malware"]),
        tags: strings(&doc["tags"]),
        pulses,
        ports: doc["ports"].as_array().map(|p| p.iter().filter_map(Value::as_u64).collect()).unwrap_or_default(),
        cves: strings(&doc["cves"]),
        details: doc["details"].clone(),
    }
}

/// Folds a second row of the same source into the first (a MISP feed lists an
/// indicator once per event: the events become the entry's pulses).
fn merge(into: &mut RepSource, other: RepSource) {
    if rank(&other.verdict) > rank(&into.verdict) {
        into.verdict = other.verdict;
    }
    for pulse in other.pulses {
        if !into.pulses.iter().any(|p| p.id == pulse.id) {
            into.pulses.push(pulse);
        }
    }
    for m in other.malware {
        if !into.malware.contains(&m) {
            into.malware.push(m);
        }
    }
    for t in other.tags {
        if !into.tags.contains(&t) {
            into.tags.push(t);
        }
    }
    if into.reference.is_empty() {
        into.reference = other.reference;
    }
}

/// Per indicator: every source's entry and the worst verdict. Indicators with
/// no entry at all are absent. Pure, so the matching rules are testable.
pub fn assemble(kind: Kind, values: &[String], rep_rows: &[Value], ioc_rows: &[Value]) -> BTreeMap<String, Rep> {
    let mut per: BTreeMap<String, BTreeMap<(String, String), RepSource>> = BTreeMap::new();
    let parsed: Vec<(String, Option<IpAddr>)> = values.iter().map(|v| (v.clone(), v.parse::<IpAddr>().ok())).collect();
    let mut add = |value: &str, entry: RepSource| {
        let slot = per.entry(value.to_string()).or_default();
        match slot.get_mut(&(entry.kind.clone(), entry.source.clone())) {
            Some(existing) => merge(existing, entry),
            None => {
                slot.insert((entry.kind.clone(), entry.source.clone()), entry);
            }
        }
    };
    for row in rep_rows {
        let indicator = text(&row["indicator"]);
        if values.contains(&indicator) {
            add(&indicator, lookup_entry(row));
        }
    }
    for row in ioc_rows {
        match kind {
            Kind::Ip => {
                let network = Some(text(&row["network"])).filter(|n| !n.is_empty()).unwrap_or_else(|| text(&row["value"]));
                for (value, ip) in &parsed {
                    if ip.as_ref().is_some_and(|ip| contains(&network, ip)) {
                        add(value, feed_entry(row));
                    }
                }
            }
            Kind::Sha256 | Kind::Domain => {
                let key = text(&row[if kind == Kind::Sha256 { "sha256" } else { "domain" }]);
                let key = if key.is_empty() { text(&row["value"]).to_lowercase() } else { key };
                if values.contains(&key) {
                    add(&key, feed_entry(row));
                }
            }
        }
    }
    per.into_iter()
        .map(|(value, entries)| {
            let mut sources: Vec<RepSource> = entries.into_values().collect();
            sources.sort_by(|a, b| rank(&b.verdict).cmp(&rank(&a.verdict)).then(a.kind.cmp(&b.kind)).then(a.source.cmp(&b.source)));
            let level = sources.iter().map(|s| s.verdict.as_str()).max_by_key(|v| rank(v)).unwrap_or("unknown").to_string();
            let flagged = sources.iter().filter(|s| rank(&s.verdict) >= 2).count();
            (value, Rep { level, flagged, sources })
        })
        .collect()
}

pub fn badge(rep: &Rep) -> Option<Badge> {
    if rank(&rep.level) == 0 {
        return None;
    }
    let names: BTreeSet<String> = rep.sources.iter().filter(|s| rank(&s.verdict) >= 2).map(|s| s.source.clone()).collect();
    Some(Badge { level: rep.level.clone(), flagged: rep.flagged, names: names.into_iter().collect() })
}

/// Reputation of `values` (already validated): two searches, one assembly.
/// Best effort: an unreadable index answers as "nothing known".
pub async fn lookup(state: &AppState, kind: Kind, values: &[String]) -> BTreeMap<String, Rep> {
    if values.is_empty() {
        return BTreeMap::new();
    }
    let (rep_body, ioc_body) = bodies(kind, values);
    let (rep, ioc) = futures::join!(state.es.search_index(&[REPUTATION_INDEX], rep_body), state.es.search_index(&[IOC_INDEX], ioc_body));
    let rep_rows = rep.map(|r| hits(&r)).unwrap_or_else(|error| {
        tracing::debug!(%error, "reputation rows unreadable");
        vec![]
    });
    let ioc_rows = ioc.map(|r| hits(&r)).unwrap_or_else(|error| {
        tracing::debug!(%error, "indicator catalog unreadable");
        vec![]
    });
    assemble(kind, values, &rep_rows, &ioc_rows)
}

pub async fn badges(state: &AppState, kind: Kind, values: &[String]) -> BTreeMap<String, Badge> {
    lookup(state, kind, values).await.into_iter().filter_map(|(v, rep)| badge(&rep).map(|b| (v, b))).collect()
}

fn dedupe(values: impl Iterator<Item = String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    values.filter(|v| seen.insert(v.clone())).collect()
}

/// IPv4/IPv6 addresses in canonical spelling, a SHA-256 in lower case, a domain
/// in lower case; anything else is a 400.
pub fn parse_list(kind: Kind, raw: &str) -> Result<Vec<String>, String> {
    let entries: Vec<&str> = raw.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if entries.len() > MAX_VALUES {
        return Err(format!("at most {MAX_VALUES} values per kind"));
    }
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let value = match kind {
            Kind::Ip => entry.parse::<IpAddr>().map(|ip| ip.to_string()).map_err(|_| "ips: not an IP address".to_string())?,
            Kind::Sha256 => {
                let v = entry.to_lowercase();
                if v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()) { v } else { return Err("hashes: not a SHA-256".into()) }
            }
            Kind::Domain => {
                let v = entry.trim_end_matches('.').to_lowercase();
                if v.len() <= 253 && v.contains('.') && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') { v } else { return Err("domains: not a domain name".into()) }
            }
        };
        out.push(value);
    }
    Ok(dedupe(out.into_iter()))
}

#[derive(Deserialize, Default)]
pub struct ReputationQuery {
    pub ips: Option<String>,
    pub hashes: Option<String>,
    pub domains: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/reputation", summary = "Reputation of IP addresses, payload SHA-256 hashes and domains: every upstream feed and lookup service that knows them (#4339).",
    params(
        ("ips" = inline(Option<String>), Query, description = "Comma-separated IP addresses, at most 100."),
        ("hashes" = inline(Option<String>), Query, description = "Comma-separated SHA-256 hashes, at most 100."),
        ("domains" = inline(Option<String>), Query, description = "Comma-separated domain names, at most 100.")
    ),
    responses(
        (status = 200, description = "{checked_at, rows: {<indicator>: {level (malicious|suspicious|benign|unknown), flagged, sources: [{source, kind (feed|lookup), verdict, score, summary, version, looked_up_at, reference, malware, tags, pulses: [{id, name, url}], ports, cves, details}]}}}. An indicator no source knows is absent.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "A value is not an address, hash or domain, or a list is too long.", body = String),
    ), security(("serviceToken" = [])))]
pub async fn reputation(State(state): State<AppState>, Query(query): Query<ReputationQuery>) -> Result<Json<Value>, (StatusCode, String)> {
    let mut rows = serde_json::Map::new();
    for (kind, raw) in [(Kind::Ip, &query.ips), (Kind::Sha256, &query.hashes), (Kind::Domain, &query.domains)] {
        let values = parse_list(kind, raw.as_deref().unwrap_or("")).map_err(|message| (StatusCode::BAD_REQUEST, message))?;
        for (value, rep) in lookup(&state, kind, &values).await {
            rows.insert(value, serde_json::to_value(rep).unwrap_or(Value::Null));
        }
    }
    Ok(Json(json!({"checked_at": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true), "rows": rows})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(source: &str, network: &str, verdict: &str) -> Value {
        json!({"source": source, "type": "cidr", "value": network, "network": network, "verdict": verdict, "ioc_version": "2026-12-05T0500Z", "threat": "attacks"})
    }

    #[test]
    fn a_blocklist_cidr_covers_every_address_inside_it() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(contains("5.6.7.0/24", &ip("5.6.7.8")));
        assert!(!contains("5.6.7.0/24", &ip("5.6.8.8")));
        assert!(contains("5.6.7.8/32", &ip("5.6.7.8")));
        assert!(contains("5.6.7.8", &ip("5.6.7.8")));
        assert!(contains("2001:db8::/32", &ip("2001:db8:1::5")));
        assert!(!contains("2001:db8::/32", &ip("5.6.7.8")));
        assert!(!contains("nonsense", &ip("5.6.7.8")));
        assert!(contains("0.0.0.0/0", &ip("9.9.9.9")));
    }

    #[test]
    fn feeds_and_lookups_combine_per_indicator_with_the_worst_verdict() {
        let values = vec!["5.6.7.8".to_string(), "9.9.9.9".to_string()];
        let rep = vec![
            json!({"source": "otx", "indicator": "5.6.7.8", "verdict": "suspicious", "score": 20.0, "summary": "member of 2 OTX pulse(s)", "source_version": "v1", "looked_up_at": "2026-12-05T01:00:00Z",
                   "pulses": [{"id": "p1", "name": "Campaign", "url": "https://otx.example/pulse/p1"}]}),
            json!({"source": "greynoise", "indicator": "9.9.9.9", "verdict": "benign", "summary": "RIOT", "source_version": "v3"}),
            json!({"source": "abuseipdb", "indicator": "1.1.1.1", "verdict": "malicious"}),
        ];
        let ioc = vec![feed("cins-army", "5.6.7.0/24", "suspicious"), feed("feodo-tracker", "5.6.7.8/32", "malicious"), feed("cins-army", "7.7.0.0/16", "suspicious")];
        let out = assemble(Kind::Ip, &values, &rep, &ioc);
        let hit = &out["5.6.7.8"];
        assert_eq!((hit.level.as_str(), hit.flagged), ("malicious", 3));
        assert_eq!(hit.sources[0].source, "feodo-tracker", "worst verdict first");
        let otx = hit.sources.iter().find(|s| s.source == "otx").unwrap();
        assert_eq!((otx.kind.as_str(), otx.version.as_str(), otx.pulses[0].id.as_str()), ("lookup", "v1", "p1"));
        let cins = hit.sources.iter().find(|s| s.source == "cins-army").unwrap();
        assert_eq!((cins.kind.as_str(), cins.version.as_str()), ("feed", "2026-12-05T0500Z"));
        assert_eq!(out["9.9.9.9"].level, "benign");
        assert!(!out.contains_key("1.1.1.1"), "rows of indicators nobody asked about are ignored");
        let b = badge(hit).unwrap();
        assert_eq!((b.level.as_str(), b.flagged, b.names.clone()), ("malicious", 3, vec!["cins-army".to_string(), "feodo-tracker".to_string(), "otx".to_string()]));
        assert!(badge(&out["9.9.9.9"]).is_some(), "a clean verdict is still shown");
    }

    #[test]
    fn hashes_and_domains_match_their_typed_keys_and_misp_events_become_pulses() {
        let sha = "ca076102fad87da50fd422d479fd2c8f0ed5ec8466b6d4282a36c99b236b7354".to_string();
        let ioc = vec![
            json!({"source": "misp-circl", "type": "sha256", "value": sha, "sha256": sha, "verdict": "suspicious", "pulse_id": "e1", "pulse_name": "WannaCry", "pulse_url": "https://circl.example/e1.json", "ioc_version": "v9"}),
            json!({"source": "misp-circl", "type": "sha256", "value": sha, "sha256": sha, "verdict": "suspicious", "pulse_id": "e2", "pulse_name": "Other", "ioc_version": "v9"}),
            json!({"source": "malwarebazaar", "type": "sha256", "value": sha, "sha256": sha, "verdict": "malicious", "malware": "WannaCry", "ioc_version": "v3"}),
        ];
        let out = assemble(Kind::Sha256, std::slice::from_ref(&sha), &[], &ioc);
        let rep = &out[&sha];
        assert_eq!(rep.level, "malicious");
        let misp = rep.sources.iter().find(|s| s.source == "misp-circl").unwrap();
        assert_eq!(misp.pulses.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(), vec!["e1", "e2"]);
        let domains = assemble(Kind::Domain, &["evil.example.net".to_string()], &[], &[json!({"source": "openphish", "type": "domain", "value": "evil.example.net", "domain": "evil.example.net", "verdict": "malicious"})]);
        assert_eq!(domains["evil.example.net"].sources[0].source, "openphish");
    }

    #[test]
    fn unknown_only_answers_have_no_badge() {
        let rep = vec![json!({"source": "greynoise", "indicator": "5.6.7.8", "verdict": "unknown", "summary": "not observed"})];
        let out = assemble(Kind::Ip, &["5.6.7.8".to_string()], &rep, &[]);
        assert_eq!(out["5.6.7.8"].level, "unknown");
        assert!(badge(&out["5.6.7.8"]).is_none());
    }

    #[test]
    fn queries_match_the_typed_fields_and_lists_are_validated() {
        let (rep, ioc) = bodies(Kind::Ip, &["5.6.7.8".to_string()]);
        assert_eq!(rep["query"]["terms"]["indicator"][0], "5.6.7.8");
        assert_eq!(ioc["query"]["terms"]["network"][0], "5.6.7.8");
        assert!(bodies(Kind::Sha256, &["a".into()]).1["query"]["terms"].get("sha256").is_some());
        assert!(bodies(Kind::Domain, &["a.b".into()]).1["query"]["terms"].get("domain").is_some());
        assert_eq!(parse_list(Kind::Ip, "8.8.8.8, 2001:DB8::1 ,8.8.8.8").unwrap(), vec!["8.8.8.8", "2001:db8::1"]);
        assert!(parse_list(Kind::Ip, "8.8.8.8,nope").is_err());
        assert!(parse_list(Kind::Sha256, "abc").is_err());
        assert!(parse_list(Kind::Sha256, &"A".repeat(64)).unwrap()[0].chars().all(|c| c == 'a'));
        assert!(parse_list(Kind::Domain, "Evil.Example.NET.").unwrap() == vec!["evil.example.net"]);
        assert!(parse_list(Kind::Domain, "bad domain.com").is_err());
        let many = (0..=MAX_VALUES).map(|i| format!("10.0.0.{i}")).collect::<Vec<_>>().join(",");
        assert!(parse_list(Kind::Ip, &many).is_err());
    }
}
