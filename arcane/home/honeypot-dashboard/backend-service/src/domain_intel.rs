//! Domain registration facts for the web-page analysis (#4338 addendum 2):
//! created, updated and expiry dates, the domain's age, registrar,
//! registrant and status, from the registry's RDAP service.
//!
//! **A lookup only.** The request carries the registrable domain name and
//! nothing else: never a URL, a path, page content or anything a run captured
//! beyond the name. The RDAP server comes from IANA's bootstrap file
//! (`https://data.iana.org/rdap/dns.json`), kept for a day.
//!
//! **Cached and rate-limited, here, server-side.** An answer is kept for 24 h
//! (a failure for 1 h), at most `CACHE_MAX` names, oldest dropped first. At
//! most one registry request starts per `MIN_INTERVAL` and at most
//! `PER_MINUTE` a minute across all callers (the daily bootstrap fetch from
//! IANA is paced on its own, so a cold cache still answers the first lookup); a lookup over that budget answers
//! 429 instead of queueing. TLDs without an RDAP service (some ccTLDs) answer
//! with `available: false` and the reason.

use std::collections::{HashMap, VecDeque};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use axum::{extract::Query, http::StatusCode, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;

const BOOTSTRAP_URL: &str = "https://data.iana.org/rdap/dns.json";
const BOOTSTRAP_TTL: Duration = Duration::from_secs(24 * 3600);
const ANSWER_TTL: Duration = Duration::from_secs(24 * 3600);
const FAILURE_TTL: Duration = Duration::from_secs(3600);
const CACHE_MAX: usize = 2000;
const MIN_INTERVAL: Duration = Duration::from_millis(1000);
const PER_MINUTE: usize = 30;
const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 2 * 1024 * 1024;

/// Second-level public suffixes common enough to matter (the registrable
/// domain of `a.b.example.co.uk` is `example.co.uk`).
const TWO_LEVEL: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp", "or.jp",
    "com.br", "com.cn", "com.tr", "co.za", "co.in", "com.mx", "com.ar", "com.sg", "com.hk", "co.kr", "com.tw", "co.il", "com.ua", "com.pl",
];

/// IANA's bootstrap services: (TLDs, the HTTPS base URL of their RDAP server).
type Services = Vec<(Vec<String>, String)>;

struct Cached {
    at: Instant,
    ok: bool,
    value: Value,
}

#[derive(Default)]
struct Intel {
    bootstrap: Option<(Instant, Services)>,
    /// The last attempt to fetch the bootstrap file (IANA, not a registry):
    /// paced on its own, so a cold cache does not spend the lookup's slot.
    bootstrap_tried: Option<Instant>,
    cache: HashMap<String, Cached>,
    order: VecDeque<String>,
    starts: VecDeque<Instant>,
}

fn intel() -> &'static Mutex<Intel> {
    static INTEL: OnceLock<Mutex<Intel>> = OnceLock::new();
    INTEL.get_or_init(|| Mutex::new(Intel::default()))
}

/// The registrable domain of a host name, or None for anything that is not a
/// plain DNS name (IP literals, single labels, bad characters).
pub fn registrable(name: &str) -> Option<String> {
    let host = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.len() > 253 || host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |l: &&str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if labels.len() < 2 || !labels.iter().all(label_ok) || labels.last().is_some_and(|tld| tld.chars().all(|c| c.is_ascii_digit())) {
        return None;
    }
    let take = if labels.len() >= 3 && TWO_LEVEL.contains(&labels[labels.len() - 2..].join(".").as_str()) { 3 } else { 2 };
    Some(labels[labels.len() - take..].join("."))
}

/// The RDAP base URL for a domain's TLD from the bootstrap services.
fn base_for(services: &[(Vec<String>, String)], domain: &str) -> Option<String> {
    let tld = domain.rsplit('.').next()?;
    services.iter().find(|(tlds, _)| tlds.iter().any(|t| t == tld)).map(|(_, url)| url.clone())
}

fn parse_bootstrap(doc: &Value) -> Services {
    doc["services"]
        .as_array()
        .map(|services| {
            services
                .iter()
                .filter_map(|s| {
                    let tlds: Vec<String> = s[0].as_array()?.iter().filter_map(|t| t.as_str().map(str::to_ascii_lowercase)).collect();
                    let url = s[1].as_array()?.iter().filter_map(Value::as_str).find(|u| u.starts_with("https://"))?;
                    Some((tlds, if url.ends_with('/') { url.to_string() } else { format!("{url}/") }))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A vCard's formatted name or organisation.
fn vcard_name(entity: &Value) -> String {
    let props = entity["vcardArray"][1].as_array().cloned().unwrap_or_default();
    for key in ["fn", "org"] {
        if let Some(value) = props.iter().find(|p| p[0].as_str() == Some(key)).and_then(|p| p[3].as_str()) {
            if !value.trim().is_empty() {
                return value.trim().chars().take(256).collect();
            }
        }
    }
    String::new()
}

fn entities_with_role<'a>(entities: &'a Value, role: &str, out: &mut Vec<&'a Value>, depth: u8) {
    if depth > 4 {
        return;
    }
    for entity in entities.as_array().into_iter().flatten() {
        if entity["roles"].as_array().is_some_and(|roles| roles.iter().any(|r| r.as_str() == Some(role))) {
            out.push(entity);
        }
        entities_with_role(&entity["entities"], role, out, depth + 1);
    }
}

/// The facts of an RDAP domain answer.
pub fn facts(doc: &Value, domain: &str, now: chrono::DateTime<chrono::Utc>) -> Value {
    let event = |action: &str| -> String {
        doc["events"]
            .as_array()
            .and_then(|events| events.iter().find(|e| e["eventAction"].as_str() == Some(action)))
            .and_then(|e| e["eventDate"].as_str())
            .unwrap_or("")
            .chars()
            .take(40)
            .collect()
    };
    let created = event("registration");
    let age_days = chrono::DateTime::parse_from_rfc3339(&created).ok().map(|t| (now - t.with_timezone(&chrono::Utc)).num_days());
    let name_of = |role: &str| {
        let mut found = Vec::new();
        entities_with_role(&doc["entities"], role, &mut found, 0);
        found.iter().map(|e| vcard_name(e)).find(|n| !n.is_empty()).unwrap_or_default()
    };
    let registrar_id = {
        let mut found = Vec::new();
        entities_with_role(&doc["entities"], "registrar", &mut found, 0);
        found
            .iter()
            .filter_map(|e| e["publicIds"].as_array())
            .flatten()
            .find(|p| p["type"].as_str().is_some_and(|t| t.contains("IANA")))
            .and_then(|p| p["identifier"].as_str())
            .unwrap_or("")
            .to_string()
    };
    json!({
        "domain": domain,
        "handle": doc["handle"].as_str().unwrap_or(""),
        "created": created,
        "updated": event("last changed"),
        "expires": event("expiration"),
        "age_days": age_days,
        "registrar": name_of("registrar"),
        "registrar_iana_id": registrar_id,
        "registrant": name_of("registrant"),
        "status": doc["status"].as_array().map(|s| s.iter().filter_map(Value::as_str).take(16).collect::<Vec<_>>()).unwrap_or_default(),
        "nameservers": doc["nameservers"].as_array().map(|s| s.iter().filter_map(|n| n["ldhName"].as_str()).take(16).map(str::to_ascii_lowercase).collect::<Vec<_>>()).unwrap_or_default(),
        "dnssec": doc["secureDNS"]["delegationSigned"].as_bool(),
    })
}

/// One budget slot: Ok when a new upstream request may start now.
fn take_slot(intel: &mut Intel, now: Instant) -> Result<(), &'static str> {
    while intel.starts.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60)) {
        intel.starts.pop_front();
    }
    if intel.starts.back().is_some_and(|t| now.duration_since(*t) < MIN_INTERVAL) {
        return Err("lookups are paced at one a second; try again shortly");
    }
    if intel.starts.len() >= PER_MINUTE {
        return Err("the lookup budget for this minute is spent; try again in a minute");
    }
    intel.starts.push_back(now);
    Ok(())
}

fn remember(intel: &mut Intel, key: &str, ok: bool, value: Value) {
    if !intel.cache.contains_key(key) {
        intel.order.push_back(key.to_string());
    }
    intel.cache.insert(key.to_string(), Cached { at: Instant::now(), ok, value });
    while intel.order.len() > CACHE_MAX {
        if let Some(old) = intel.order.pop_front() {
            intel.cache.remove(&old);
        }
    }
}

async fn fetch_json(client: &reqwest::Client, url: &str) -> Result<Value, String> {
    let response = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/rdap+json, application/json")
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e.without_url()))?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err("the registry has no record of this domain".into());
    }
    if !status.is_success() {
        return Err(format!("the RDAP server answered {status}"));
    }
    let bytes = response.bytes().await.map_err(|e| format!("reading the answer failed: {}", e.without_url()))?;
    if bytes.len() > MAX_BODY {
        return Err("the RDAP answer is too large".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "the RDAP answer is not JSON".to_string())
}

fn client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::limited(3))
        .user_agent("APIARY-rdap/1")
        .https_only(true)
        .build()
        .map_err(|e| e.to_string())
}

#[derive(Deserialize)]
pub struct RdapQuery {
    domain: String,
}

/// The registration facts already known for a host's registrable domain,
/// without a registry lookup: the cached answer while it is fresh, else
/// `None` ("not yet enriched"). The run viewer's web pages read this
/// (apiary-dashboard#612), so listing pages never spends the lookup budget.
pub(crate) async fn known(host: &str) -> Option<Value> {
    let domain = registrable(host)?;
    let guard = intel().lock().await;
    let hit = guard.cache.get(&domain)?;
    (hit.ok && hit.at.elapsed() < ANSWER_TTL).then(|| hit.value.clone())
}

#[utoipa::path(get, path = "/api/v1/intel/rdap", summary = "Registration facts of a domain from its registry's RDAP service (#4338): created, age, registrar, registrant, status. Cached 24 h, rate-limited; only the registrable domain name is sent upstream.",
    params(("domain" = inline(String), Query, description = "A host or domain name; the registrable domain is looked up.")),
    responses(
        (status = 200, description = "{available, domain, queried, from_cache, cached_at_age_seconds, rdap_server, created, updated, expires, age_days, registrar, registrar_iana_id, registrant, status, nameservers, dnssec, reason}", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Not a domain name.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 429, description = "Over the lookup budget; nothing was sent.", body = inline(serde_json::Value), content_type = "application/json"),
    ), security(("serviceToken" = [])))]
pub async fn rdap(Query(query): Query<RdapQuery>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let domain = registrable(&query.domain).ok_or_else(|| (StatusCode::BAD_REQUEST, Json(json!({"error": "not a domain name"}))))?;
    let mut guard = intel().lock().await;
    if let Some(hit) = guard.cache.get(&domain) {
        let ttl = if hit.ok { ANSWER_TTL } else { FAILURE_TTL };
        if hit.at.elapsed() < ttl {
            let mut value = hit.value.clone();
            value["from_cache"] = json!(true);
            value["cached_at_age_seconds"] = json!(hit.at.elapsed().as_secs());
            value["queried"] = json!(query.domain.chars().take(253).collect::<String>());
            return Ok(Json(value));
        }
    }
    let client = client().map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e}))))?;
    let fresh_bootstrap = guard.bootstrap.as_ref().is_some_and(|(at, _)| at.elapsed() < BOOTSTRAP_TTL);
    if !fresh_bootstrap {
        if guard.bootstrap.is_none() && guard.bootstrap_tried.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
            return Err((StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "IANA's RDAP bootstrap file was just unreachable; try again in a minute"}))));
        }
        guard.bootstrap_tried = Some(Instant::now());
        match fetch_json(&client, BOOTSTRAP_URL).await {
            Ok(doc) => {
                let services = parse_bootstrap(&doc);
                if !services.is_empty() {
                    guard.bootstrap = Some((Instant::now(), services));
                }
            }
            Err(e) if guard.bootstrap.is_none() => {
                return Err((StatusCode::BAD_GATEWAY, Json(json!({"error": format!("IANA's RDAP bootstrap file: {e}")}))));
            }
            Err(_) => {}
        }
    }
    let services = guard.bootstrap.as_ref().map(|(_, s)| s.clone()).unwrap_or_default();
    let Some(base) = base_for(&services, &domain) else {
        let value = json!({"available": false, "domain": domain, "reason": format!("the .{} registry offers no RDAP service", domain.rsplit('.').next().unwrap_or(""))});
        remember(&mut guard, &domain, false, value.clone());
        return Ok(Json(value));
    };
    take_slot(&mut guard, Instant::now()).map_err(|m| (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": m}))))?;
    // The budget is taken; the lookup itself runs without holding the lock.
    drop(guard);
    let url = format!("{base}domain/{domain}");
    let answer = fetch_json(&client, &url).await;
    let value = match &answer {
        Ok(doc) => {
            let mut value = facts(doc, &domain, chrono::Utc::now());
            value["available"] = json!(true);
            value["rdap_server"] = json!(base);
            value
        }
        Err(reason) => json!({"available": false, "domain": domain, "rdap_server": base, "reason": reason}),
    };
    let mut guard = intel().lock().await;
    remember(&mut guard, &domain, answer.is_ok(), value.clone());
    drop(guard);
    let mut out = value;
    out["from_cache"] = json!(false);
    out["queried"] = json!(query.domain.chars().take(253).collect::<String>());
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable("www.shop.example.rocks").as_deref(), Some("example.rocks"));
        assert_eq!(registrable("A.B.Example.CO.UK.").as_deref(), Some("example.co.uk"));
        assert_eq!(registrable("example.com").as_deref(), Some("example.com"));
        for bad in ["localhost", "1.2.3.4", "::1", "a..b", "-a.com", "a_b.com", "x.123", "", "https://example.com/path"] {
            assert!(registrable(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn bootstrap_and_base() {
        let doc = json!({"services": [[["com", "net"], ["http://insecure/", "https://rdap.verisign.com/com/v1/"]], [["rocks"], ["https://rdap.identitydigital.services/rdap"]]]});
        let services = parse_bootstrap(&doc);
        assert_eq!(base_for(&services, "example.com").as_deref(), Some("https://rdap.verisign.com/com/v1/"));
        assert_eq!(base_for(&services, "example.rocks").as_deref(), Some("https://rdap.identitydigital.services/rdap/"));
        assert!(base_for(&services, "example.de").is_none());
    }

    #[test]
    fn facts_of_an_answer() {
        let doc = json!({
            "handle": "D1",
            "events": [{"eventAction": "registration", "eventDate": "2026-11-05T10:00:00Z"}, {"eventAction": "expiration", "eventDate": "2027-11-05T10:00:00Z"}],
            "status": ["client transfer prohibited"],
            "nameservers": [{"ldhName": "NS1.EXAMPLE.NET"}],
            "secureDNS": {"delegationSigned": false},
            "entities": [
                {"roles": ["registrar"], "publicIds": [{"type": "IANA Registrar ID", "identifier": "1068"}], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "NameCheap, Inc."]]],
                 "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"]]]}]},
                {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", ""], ["org", {}, "text", "Privacy service"]]]}
            ]
        });
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-05T10:00:00Z").unwrap().with_timezone(&chrono::Utc);
        let f = facts(&doc, "evil.example", now);
        assert_eq!(f["created"], "2026-11-05T10:00:00Z");
        assert_eq!(f["age_days"], 30);
        assert_eq!(f["registrar"], "NameCheap, Inc.");
        assert_eq!(f["registrar_iana_id"], "1068");
        assert_eq!(f["registrant"], "Privacy service");
        assert_eq!(f["nameservers"][0], "ns1.example.net");
        assert_eq!(f["dnssec"], false);
    }

    #[test]
    fn pacing_and_minute_budget() {
        let mut intel = Intel::default();
        let t0 = Instant::now();
        assert!(take_slot(&mut intel, t0).is_ok());
        assert!(take_slot(&mut intel, t0 + Duration::from_millis(200)).is_err());
        for i in 1..PER_MINUTE as u64 {
            assert!(take_slot(&mut intel, t0 + Duration::from_secs(i)).is_ok());
        }
        assert!(take_slot(&mut intel, t0 + Duration::from_secs(PER_MINUTE as u64 + 1)).is_err());
        assert!(take_slot(&mut intel, t0 + Duration::from_secs(120)).is_ok());
    }

    #[test]
    fn cache_is_bounded() {
        let mut intel = Intel::default();
        for i in 0..CACHE_MAX + 5 {
            remember(&mut intel, &format!("d{i}.com"), true, json!({}));
        }
        assert_eq!(intel.cache.len(), CACHE_MAX);
        assert!(!intel.cache.contains_key("d0.com"));
    }
}
