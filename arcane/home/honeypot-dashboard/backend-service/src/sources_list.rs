//! `GET /api/v1/sources/page` (apiary-dashboard#578): the Attack sources
//! page as the dashboard shows it, one page of rows at a time.
//!
//! The dashboard used to read the busiest 1000 sources whole through
//! `/api/v1/sources` (about 590 KB with the map's pins), filter them in the
//! browser on every keystroke, sum their sessions and logins there, rank the
//! map's pins into a by-country table and count them as countries, and format
//! every cell. This answers the same listing (the worker's snapshot, or the
//! live aggregation when none is recent) filtered, totalled and paged here,
//! with every value written out for the caller.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::aggregates::{self, SourceRow, SourcesPage};
use crate::contract;
use crate::dashboard::{self, DashboardQuery, MapPoint};
use crate::display::{self, TimeDisplay};
use crate::page_rollup;
use crate::trust::VerifiedActor;
use crate::AppState;

/// Rows per page unless the caller asks for another size.
pub const PAGE_SIZE: usize = 50;
/// The largest page a caller may ask for.
pub const MAX_PAGE_SIZE: usize = 200;
/// The countries the by-country table lists.
const COUNTRIES_SHOWN: usize = 8;

#[derive(Deserialize, Default, Debug)]
pub struct PageQuery {
    /// Narrows the list: part of an address, or a two-letter country code.
    #[serde(default)]
    pub q: Option<String>,
    /// 1-based page; past the last page answers the last.
    #[serde(default)]
    pub page: Option<usize>,
    #[serde(default)]
    pub size: Option<usize>,
    /// The IANA zone the browser reports, for the "browser" time-zone preference.
    #[serde(default)]
    pub tz: Option<String>,
}

/// The most addresses the snapshot keeps: the busiest ones, with the number
/// of all of them beside the list (#4951). A stored row is about 260 bytes,
/// so a full list is about 26 MB; Elasticsearch takes documents up to
/// `http.max_content_length`, 100 MB.
const MAX_SOURCES: usize = 100_000;
/// How long the worker walks the population. At about 2 s for 1000 addresses
/// this covers some 150,000; past it the previous snapshot stays.
const WALK_BUDGET: Duration = Duration::from_secs(300);
/// A snapshot the worker could not renew is still served up to this age, with
/// the age in the answer. After it the busiest addresses are read live.
const OLDEST_HOURS: i64 = 24;
/// Both under the 30 s after which the dashboard gives up on the backend.
const LIVE_BUDGET: Duration = Duration::from_secs(20);
const REQUEST_BUDGET: Duration = Duration::from_secs(25);
/// How long a parsed snapshot answers before its document is looked at again.
const RECHECK: Duration = Duration::from_secs(10);

fn org_agg() -> Value {
    json!({"terms": {"field": "source.as.organization_name", "size": 1}})
}

/// Keep each aggregation under the ES bucket limit even with 30 sensors
/// per address. The worker fingerprints this body so older top-1000
/// snapshots without organizations cannot answer a filtered request.
pub(crate) fn population_body() -> Value {
    let mut body = aggregates::sources_body(aggregates::SOURCES_CAP);
    let mut details = body["aggs"]["ips"]["aggs"].take();
    details["org"] = org_agg();
    body["aggs"].as_object_mut().unwrap().remove("unique");
    body["aggs"]["ips"] = json!({
        "composite": {"size": aggregates::SOURCES_CAP, "sources": [{"ip": {"terms": {"field": "source.ip"}}}]},
        "aggs": details
    });
    body
}

/// The worker's snapshot: every source of the window, busiest first, in
/// `rows`, next to the first batch's country totals. Only the worker walks
/// the population; it takes minutes.
/// Freeze both ends of the window and compute country totals only once.
pub(crate) async fn population(state: &AppState, started: chrono::DateTime<chrono::Utc>) -> anyhow::Result<Value> {
    walk(state, started, MAX_SOURCES, WALK_BUDGET).await
}

/// [`population`], keeping the busiest `keep` addresses. `unique` counts all.
pub(crate) async fn walk(state: &AppState, started: chrono::DateTime<chrono::Utc>, keep: usize, budget: Duration) -> anyhow::Result<Value> {
    let clock = Instant::now();
    let mut body = population_body();
    crate::es::absolute_time(&mut body, started);
    body["query"]["bool"]["filter"][0]["range"]["@timestamp"]["lte"] = json!(started.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    let mut result = Value::Null;
    let mut rows: Vec<SourceRow> = Vec::new();
    let mut unique = 0;
    let mut took = 0;
    let mut cursors = std::collections::HashSet::new();
    loop {
        let mut page = state.es.search(body.clone()).await?;
        anyhow::ensure!(page["timed_out"] == false && page["_shards"]["failed"] == 0
            && page["terminated_early"] != true, "partial source aggregation");
        took += page["took"].as_u64().unwrap_or_default();
        let ips = &mut page["aggregations"]["ips"];
        let Value::Array(buckets) = ips["buckets"].take() else { anyhow::bail!("missing source buckets") };
        let count = buckets.len() as u64;
        anyhow::ensure!(count <= aggregates::SOURCES_CAP, "oversized source batch");
        unique += count;
        for mut bucket in buckets {
            let ip = bucket["key"]["ip"].take();
            anyhow::ensure!(ip.is_string(), "missing source address");
            bucket["key"] = ip;
            rows.push(aggregates::source_row(&bucket));
        }
        if rows.len() >= keep.saturating_mul(2) {
            busiest(&mut rows, keep);
        }
        let after = ips["after_key"].take();
        if result.is_null() {
            result = page;
            body["aggs"].as_object_mut().unwrap().remove("source_events");
        }
        if count < aggregates::SOURCES_CAP {
            break;
        }
        anyhow::ensure!(clock.elapsed() < budget, "source walk stopped after {unique} addresses and {} s", clock.elapsed().as_secs());
        let cursor = &mut body["aggs"]["ips"]["composite"]["after"];
        anyhow::ensure!(after["ip"].as_str().is_some_and(|ip| cursors.insert(ip.to_owned())), "invalid source cursor");
        *cursor = after;
    }
    busiest(&mut rows, keep);
    result["aggregations"]["unique"] = json!({"value": unique});
    result["aggregations"].as_object_mut().unwrap().remove("ips");
    result["rows"] = serde_json::to_value(rows)?;
    result["took"] = json!(took);
    result["as_of"] = json!(started.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    Ok(result)
}

/// The `keep` sources with the most events, busiest first. The sort is
/// stable, so ties keep the walk's address order.
fn busiest(rows: &mut Vec<SourceRow>, keep: usize) {
    rows.sort_by_key(|row| std::cmp::Reverse(row.events));
    rows.truncate(keep);
}

/// The listing a request answers from.
pub(crate) struct Snapshot {
    pub(crate) listed: SourcesPage,
    /// The search answer around the rows: country totals, coverage, `as_of`.
    result: Value,
    made: chrono::DateTime<chrono::Utc>,
}

impl Snapshot {
    fn age_seconds(&self) -> i64 {
        (chrono::Utc::now() - self.made).num_seconds().max(0)
    }
}

/// The stored answer, read straight into rows. As a generic JSON tree a full
/// list needs several hundred MB, more than this service may use.
#[derive(Deserialize)]
struct Stored {
    rows: Vec<SourceRow>,
    #[serde(flatten)]
    result: serde_json::Map<String, Value>,
}

fn parse(made: chrono::DateTime<chrono::Utc>, answer: &str) -> serde_json::Result<Snapshot> {
    let Stored { rows, result } = serde_json::from_str(answer)?;
    let result = Value::Object(result);
    let total_unique = result["aggregations"]["unique"]["value"].as_u64().unwrap_or(rows.len() as u64);
    let truncated = total_unique > rows.len() as u64;
    Ok(Snapshot { listed: SourcesPage { total_unique, truncated, rows }, result, made })
}

/// The last parsed snapshot, for the Elasticsearch it came from, and when its
/// document was last looked at. Holding the lock while loading lets a burst
/// of requests parse a new snapshot once.
type Parsed = Option<(String, Instant, Arc<Snapshot>)>;
static PARSED: tokio::sync::Mutex<Parsed> = tokio::sync::Mutex::const_new(None);

/// The worker's last snapshot if it is no older than `oldest`.
async fn snapshot(state: &AppState, oldest: chrono::Duration) -> Option<Arc<Snapshot>> {
    let cluster = state.es.cluster().to_owned();
    let young = |snapshot: &Arc<Snapshot>| chrono::Utc::now() - snapshot.made <= oldest;
    let mut parsed = PARSED.lock().await;
    if let Some((from, checked, snapshot)) = parsed.as_ref() {
        if *from == cluster && checked.elapsed() < RECHECK && young(snapshot) {
            return Some(snapshot.clone());
        }
    }
    let made = page_rollup::stamp(state, page_rollup::SOURCES, oldest).await?;
    if let Some((from, checked, snapshot)) = parsed.as_mut() {
        if *from == cluster && snapshot.made == made {
            *checked = Instant::now();
            return Some(snapshot.clone());
        }
    }
    let loaded = match page_rollup::stored(state, page_rollup::SOURCES).await {
        Ok(Some((made, answer))) => tokio::task::spawn_blocking(move || parse(made, &answer)).await.ok()?,
        Ok(None) => return None,
        Err(error) => {
            tracing::warn!(%error, "sources: snapshot unreadable");
            return None;
        }
    };
    let loaded = match loaded {
        Ok(snapshot) => Arc::new(snapshot),
        Err(error) => {
            tracing::warn!(%error, "sources: snapshot is not a source list");
            return None;
        }
    };
    *parsed = Some((cluster, Instant::now(), loaded.clone()));
    Some(loaded)
}

/// The snapshot while the worker renews it every cycle.
pub(crate) async fn recent(state: &AppState) -> Option<Arc<Snapshot>> {
    snapshot(state, page_rollup::max_age()).await
}

/// What the page and its export list: the worker's last snapshot with its
/// age, or without one the busiest addresses read live, marked as truncated.
/// Never the walk of the whole population, which no request can wait for.
pub(crate) async fn sources(state: &AppState) -> Result<Arc<Snapshot>, (StatusCode, String)> {
    if let Some(snapshot) = snapshot(state, chrono::Duration::hours(OLDEST_HOURS)).await {
        return Ok(snapshot);
    }
    let failed = |error: String| {
        tracing::warn!(%error, "sources: search failed");
        (StatusCode::BAD_GATEWAY, "the attack sources could not be read".to_string())
    };
    let made = chrono::Utc::now();
    let mut body = aggregates::sources_body(aggregates::SOURCES_CAP);
    body["aggs"]["ips"]["aggs"]["org"] = org_agg();
    let mut result = tokio::time::timeout(LIVE_BUDGET, state.es.search(body))
        .await
        .map_err(|_| failed(format!("no answer in {} s", LIVE_BUDGET.as_secs())))?
        .map_err(|error| failed(error.to_string()))?;
    if result["timed_out"] != false || result["_shards"]["failed"] != 0 || result["terminated_early"] == true {
        return Err(failed("partial source aggregation".into()));
    }
    let listed = aggregates::sources_page(&result, 0, aggregates::SOURCES_CAP);
    result["aggregations"]["ips"].take();
    result["as_of"] = json!(made.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    Ok(Arc::new(Snapshot { listed, result, made }))
}

/// Ends a request of this page before its caller gives up on it, so that the
/// caller gets an answer and the log a line.
pub(crate) async fn in_time<T>(
    request: impl std::future::Future<Output = Result<T, (StatusCode, String)>>,
) -> Result<T, (StatusCode, String)> {
    tokio::time::timeout(REQUEST_BUDGET, request).await.unwrap_or_else(|_| {
        tracing::warn!(budget_s = REQUEST_BUDGET.as_secs(), "sources: request over budget");
        Err((StatusCode::BAD_GATEWAY, "the attack sources took too long to read".to_string()))
    })
}

pub(crate) fn filtered<'a>(listed: &'a SourcesPage, q: Option<&str>) -> (String, Vec<&'a SourceRow>) {
    let needle = q.unwrap_or_default().trim().to_lowercase();
    let rows = listed.rows.iter().filter(|row| matches(row, &needle)).collect();
    (needle, rows)
}

/// Whether a listed source matches the operator's text: part of its address
/// or provider, or exactly its country code (what the page's filter did).
fn matches(row: &SourceRow, needle: &str) -> bool {
    needle.is_empty()
        || row.ip.contains(needle)
        || row.org.as_deref().is_some_and(|org| org.to_lowercase().contains(needle))
        || row.country.to_lowercase() == needle
}

/// One source as the list shows it: the raw values, and every cell written out.
fn row(source: &SourceRow, time: &TimeDisplay) -> Value {
    json!({
        "ip": source.ip,
        // An address is digits, dots, hex and colons; the colon is the one
        // character a path segment link encodes (as encodeURIComponent does).
        "href": format!("/sources/{}", source.ip.replace(':', "%3A")),
        "country": source.country,
        "org": source.org.clone().unwrap_or_default(),
        "events": source.events,
        "events_display": display::count(source.events),
        "logins": source.logins,
        "logins_display": display::count(source.logins),
        "sessions": source.sessions,
        "sessions_display": display::count(source.sessions),
        "sensors": source.sensors,
        "sensors_display": display::count(source.sensors.len() as u64),
        "first": source.first,
        "last": source.last,
        "last_display": time.absolute(&source.last),
        "rep": source.rep,
    })
}

pub(crate) struct CountryTotals {
    ranked: Vec<(String, u64)>,
    eligible: u64,
    unknown: u64,
}

/// A terms result is usable only when every eligible event is accounted
/// for exactly once. Never treat omitted buckets as unknown locations.
pub(crate) fn country_totals(result: &Value) -> Option<CountryTotals> {
    let events = &result["aggregations"]["source_events"];
    let terms = &events["countries"];
    let buckets = terms["buckets"].as_array()?;
    if result["timed_out"] != false
        || result["_shards"]["failed"] != 0
        || result["terminated_early"] == true
        || terms["sum_other_doc_count"] != 0
        || terms["doc_count_error_upper_bound"] != 0
        || buckets.len() > aggregates::COUNTRY_CAP
    {
        return None;
    }
    let eligible = events["doc_count"].as_u64()?;
    let mut remaining = eligible;
    let mut unknown = 0u64;
    let mut counts = BTreeMap::<String, u64>::new();
    for bucket in buckets {
        let code = bucket["key"].as_str()?.to_ascii_uppercase();
        let count = bucket["doc_count"].as_u64()?;
        remaining = remaining.checked_sub(count)?;
        if code.len() == 2 && code.bytes().all(|c| c.is_ascii_uppercase()) && code != "ZZ" {
            *counts.entry(code).or_default() += count;
        } else {
            unknown += count;
        }
    }
    let mut ranked: Vec<_> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    (remaining == 0).then_some(CountryTotals { ranked, eligible, unknown })
}

struct Listing<'a> {
    snapshot: &'a Snapshot,
    matched: Vec<&'a SourceRow>,
    points: &'a [MapPoint],
    map_hours: u8,
}

fn display_age(seconds: i64) -> String {
    if seconds < 2 * 3600 {
        format!("{} minutes", seconds / 60)
    } else {
        format!("{} hours", seconds / 3600)
    }
}

/// Everything but the page's rows, which need the reputation read first.
fn summary(listing: &Listing, needle: &str, page: usize, size: usize, shown: usize) -> Value {
    let Listing { snapshot, matched, points, map_hours } = listing;
    let Snapshot { listed, result, .. } = snapshot;
    let total = matched.len();
    let pages = total.div_ceil(size).max(1);
    let start = (page - 1) * size;
    let sessions: u64 = listed.rows.iter().map(|r| r.sessions).sum();
    let logins: u64 = listed.rows.iter().map(|r| r.logins).sum();
    let totals = country_totals(result);
    let countries = totals.as_ref().map(|t| t.ranked.as_slice()).unwrap_or_default();
    let mut note = match &totals {
        Some(t) => format!("Countries cover 10 days. {} events had no known country.", display::count(t.unknown)),
        None => "Country totals for the last 10 days are unavailable because coverage is incomplete.".to_string(),
    };
    note.push_str(&format!(" The map shows up to 500 locations over {map_hours} hours."));
    if listed.truncated {
        note.push_str(&format!(
            " The busiest {} of {} sources are listed. The filter, sessions and logins cover those sources.",
            display::count(listed.rows.len() as u64),
            display::count(listed.total_unique),
        ));
    }
    let age = snapshot.age_seconds();
    if age > page_rollup::MAX_AGE_SECS as i64 {
        note.push_str(&format!(" The list is {} old and is not being refreshed.", display_age(age)));
    }
    let range_text = if shown == 0 {
        String::new()
    } else {
        format!("{}–{} of {}", display::count((start + 1) as u64), display::count((start + shown) as u64), display::count(total as u64))
    };
    json!({
        "page": page,
        "pages": pages,
        "size": size,
        "total": total,
        "offset": start,
        "range_text": range_text,
        "filters": {"q": needle},
        "stats": {
            "unique": listed.total_unique,
            "unique_display": display::count(listed.total_unique),
            "countries": totals.as_ref().map(|t| t.ranked.len()),
            "countries_display": totals.as_ref().map(|t| display::count(t.ranked.len() as u64)).unwrap_or_else(|| "Unavailable".into()),
            "sessions": sessions,
            "sessions_display": display::count(sessions),
            "logins": logins,
            "logins_display": display::count(logins),
        },
        "by_country": countries.iter().take(COUNTRIES_SHOWN).map(|(country, events)| json!({
            "country": country,
            "events": events,
            "events_display": display::count(*events),
            "href": format!("/events?country={country}"),
        })).collect::<Vec<_>>(),
        "map_points": points.iter().take(500).map(|p| json!({
            "country": p.country,
            "lat": p.lat,
            "lon": p.lon,
            "events": p.events,
            "ips": p.ips,
        })).collect::<Vec<_>>(),
        "listed_note": note,
        "truncated": listed.truncated,
        "snapshot_age_seconds": age,
        "map_window_hours": map_hours,
        "country_coverage": {
            "window_days": 10,
            "exclusions": ["internal_probe", "missing_source_ip"],
            "as_of": result["as_of"],
            "complete": totals.is_some(),
            "eligible_events": totals.as_ref().map(|t| t.eligible),
            "unknown_events": totals.as_ref().map(|t| t.unknown),
            "other_known_events": totals.as_ref().map(|t| t.ranked.iter().skip(COUNTRIES_SHOWN).map(|c| c.1).sum::<u64>()),
        },
        "empty_text": if needle.is_empty() {
            "No source was seen in the last 10 days."
        } else {
            "No source matches. Clear the filter to see every source address."
        },
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/sources/page",
    summary = "One page of the attack sources, filtered and totalled, with every value formatted for the caller (apiary-dashboard#578).",
    params(
        ("q" = inline(Option<String>), Query, description = "Part of an address or provider, or a two-letter country code."),
        ("page" = inline(Option<contract::PositiveCount>), Query, description = "1-based page; past the last page answers the last."),
        ("size" = inline(Option<contract::PositiveCount>), Query, description = "Rows per page, default 50, at most 200."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn page(
    State(state): State<AppState>,
    verified: Option<Extension<VerifiedActor>>,
    Query(q): Query<PageQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    in_time(answer(state, verified, q)).await
}

async fn answer(
    state: AppState,
    verified: Option<Extension<VerifiedActor>>,
    q: PageQuery,
) -> Result<Json<Value>, (StatusCode, String)> {
    let size = q.size.unwrap_or(PAGE_SIZE).clamp(1, MAX_PAGE_SIZE);
    let subject = verified.as_ref().map(|Extension(v)| v.subject.as_str());
    let listing = sources(&state);
    let points = dashboard::dashboard(State(state.clone()), Query(DashboardQuery { parts: Some("map_points".into()) }));
    let (snapshot, points, time) =
        tokio::join!(listing, points, crate::preferences::time_display(&state, subject, q.tz.as_deref()));
    let snapshot = snapshot?;
    let Json(map) = points?;
    let (needle, matched) = filtered(&snapshot.listed, q.q.as_deref());
    let pages = matched.len().div_ceil(size).max(1);
    let page = q.page.unwrap_or(1).clamp(1, pages);
    let start = (page - 1) * size;
    let slice: Vec<SourceRow> = matched.iter().skip(start).take(size).map(|row| (*row).clone()).collect();
    let shown = slice.len();
    let listing = Listing { snapshot: &snapshot, matched, points: &map.map_points, map_hours: map.map_window_hours };
    let mut answer = summary(&listing, &needle, page, size, shown);
    answer["map_snapshot_age_seconds"] = json!(map.map_snapshot_age_seconds);
    if let Some(age) = map.map_snapshot_age_seconds {
        answer["listed_note"] = json!(format!("{} Map snapshot age is {age} s.", answer["listed_note"].as_str().unwrap_or_default()));
    }
    // The reputation badges of this page's rows only: one read for all of them.
    let rated = aggregates::with_reputation(&state, SourcesPage { total_unique: 0, truncated: false, rows: slice }).await;
    answer["rows"] = rated.rows.iter().map(|r| row(r, &time)).collect();
    Ok(Json(answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(ip: &str, country: &str, events: u64) -> SourceRow {
        SourceRow {
            ip: ip.into(),
            country: country.into(),
            events,
            logins: 3,
            sessions: 2,
            sensors: vec!["cowrie".into(), "dionaea".into()],
            first: "2026-12-01T00:00:00Z".into(),
            last: "2026-12-11T18:28:44Z".into(),
            org: None,
            rep: None,
        }
    }

    fn snapshot_of(listed: SourcesPage, result: Value) -> Snapshot {
        Snapshot { listed, result, made: chrono::Utc::now() }
    }

    fn point(country: &str, events: u64) -> MapPoint {
        MapPoint { city: String::new(), country: country.into(), lat: 0.0, lon: 0.0, events, ips: 1, url: String::new() }
    }

    #[test]
    fn the_filter_matches_an_address_part_or_a_country_code() {
        let row = source("203.0.113.7", "NL", 1);
        assert!(matches(&row, ""));
        assert!(matches(&row, "113.7"));
        assert!(matches(&row, "nl"));
        assert!(!matches(&row, "n"));
        assert!(!matches(&row, "198.51"));
    }

    fn response(eligible: u64, buckets: Value) -> Value {
        json!({
            "timed_out": false, "terminated_early": false, "_shards": {"failed": 0},
            "aggregations": {"source_events": {
                "doc_count": eligible,
                "countries": {"buckets": buckets, "sum_other_doc_count": 0, "doc_count_error_upper_bound": 0}
            }}
        })
    }

    #[test]
    fn coverage_requires_exact_buckets_and_a_complete_search() {
        let good = response(1, json!([{"key":"DE","doc_count":1}]));
        assert!(country_totals(&good).is_some());
        assert!(country_totals(&response(0, json!([]))).is_some());
        for (path, value) in [
            ("/timed_out", json!(true)),
            ("/terminated_early", json!(true)),
            ("/_shards/failed", json!(1)),
            ("/aggregations/source_events/doc_count", json!(2)),
            ("/aggregations/source_events/countries/sum_other_doc_count", json!(1)),
            ("/aggregations/source_events/countries/doc_count_error_upper_bound", json!(-1)),
            ("/aggregations/source_events/countries/buckets/0/doc_count", json!(null)),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(country_totals(&bad).is_none(), "{path}");
        }
        let overflow = response(u64::MAX, json!([{"key":"DE","doc_count":u64::MAX},{"key":"US","doc_count":1}]));
        assert!(country_totals(&overflow).is_none());
    }

    #[test]
    fn country_counts_cover_all_events_before_ip_and_city_limits() {
        let body = aggregates::sources_body(1);
        assert_eq!(body["query"]["bool"]["filter"], json!([{"range":{"@timestamp":{"gte":"now-10d"}}}]));
        assert_eq!(body["query"]["bool"]["must_not"], json!([crate::es::internal_probe_exclusion()]));
        let population = &body["aggs"]["source_events"];
        assert_eq!(population["filter"], json!({"exists":{"field":"source.ip"}}));
        assert_eq!(population["aggs"]["countries"]["terms"]["field"], "source.geo.country_iso_code");
        assert_eq!(population["aggs"]["countries"]["terms"]["missing"], "-");
        assert_eq!(population, &aggregates::sources_body(1000)["aggs"]["source_events"]);

        // (address, country, city, age in hours). Include repeated addresses,
        // country-only data, a day-two observation and missing locations.
        let mut events: Vec<_> = (0..501).map(|i| (i % 2, if i < 500 { "NL" } else { "JP" }, Some(i), 1)).collect();
        events.extend([(0, "DE", None, 1), (1, "NL", Some(0), 36), (1, "-", None, 3)]);
        let mut reference = BTreeMap::new();
        let mut points = Vec::new();
        for (_, code, city, hours) in &events {
            *reference.entry(*code).or_insert(0_u64) += 1;
            if city.is_some() && *hours <= 24 {
                points.push(point(code, 1));
            }
        }
        let buckets: Vec<_> = reference.iter().map(|(key,n)| json!({"key":key,"doc_count":n})).collect();
        let result = response(events.len() as u64, json!(buckets));
        let rows = || vec![source("a","NL",252),source("b","NL",252)];
        let now = snapshot_of(SourcesPage { total_unique: 2, truncated: false, rows: rows() }, result);
        let listing = Listing { snapshot: &now, matched: now.listed.rows.iter().collect(), points: &points, map_hours: 24 };
        let first = summary(&listing, "", 1, 1, 1);
        let second = summary(&listing, "", 2, 1, 1);
        assert_eq!(first["map_points"].as_array().unwrap().len(), 500);
        assert_eq!(first["map_window_hours"], 24);
        assert_eq!(first["stats"]["countries"], 3);
        assert_eq!(first["by_country"], second["by_country"]);
        assert_eq!(first["country_coverage"], second["country_coverage"]);
        let coverage = &first["country_coverage"];
        assert_eq!(coverage["eligible_events"], 504);
        assert_eq!(coverage["unknown_events"], 1);
        assert_eq!(first["by_country"][0]["events"], 501);
        assert_eq!(first["by_country"][1]["country"], "DE");
        assert_eq!(first["by_country"][2]["country"], "JP");
        let known: u64 = first["by_country"].as_array().unwrap().iter().map(|r| r["events"].as_u64().unwrap()).sum();
        assert_eq!(known + coverage["unknown_events"].as_u64().unwrap(), events.len() as u64);

        let bad = snapshot_of(SourcesPage { total_unique: 2, truncated: false, rows: rows() }, response(504, json!([])));
        let partial = summary(&Listing { snapshot: &bad, ..listing }, "", 1, 1, 1);
        assert!(partial["stats"]["countries"].is_null());
        assert_eq!(partial["country_coverage"]["complete"], false);
        assert_eq!(partial["by_country"], json!([]));
    }

    #[test]
    fn the_summary_totals_the_listing_and_writes_it_out() {
        let listed = SourcesPage {
            total_unique: 48_213,
            truncated: true,
            rows: (0..120).map(|i| source(&format!("203.0.113.{i}"), "NL", 1_000 + i)).collect(),
        };
        let points = [point("NL", 1)];
        let mut now = snapshot_of(listed, response(1_234_567, json!([{"key":"NL","doc_count":1_234_567}])));
        let show = |now: &Snapshot| {
            summary(&Listing { snapshot: now, matched: now.listed.rows.iter().collect(), points: &points, map_hours: 48 }, "", 3, 50, 20)
        };
        let answer = show(&now);
        assert_eq!(answer["pages"], 3);
        assert_eq!(answer["range_text"], "101–120 of 120");
        assert_eq!(answer["offset"], 100);
        assert_eq!(answer["stats"]["unique_display"], "48,213");
        assert_eq!(answer["stats"]["sessions_display"], "240");
        assert_eq!(answer["stats"]["countries"], 1);
        assert_eq!(answer["by_country"][0]["events_display"], "1,234,567");
        assert_eq!(answer["by_country"][0]["href"], "/events?country=NL");
        let note = answer["listed_note"].as_str().unwrap();
        assert!(note.contains("The busiest 120 of 48,213 sources are listed."), "{note}");
        assert!(!note.contains(" old "), "{note}");
        assert_eq!(answer["truncated"], true);

        now.made -= chrono::Duration::minutes(95);
        let old = show(&now);
        let note = old["listed_note"].as_str().unwrap();
        assert!(note.contains("The list is 95 minutes old"), "{note}");
        assert!(old["snapshot_age_seconds"].as_i64().unwrap() >= 5700);
    }

    #[test]
    fn a_full_list_fits_one_elasticsearch_document() {
        // A long row: an IPv6 address, a long provider and eight sensors.
        let mut long = source("2001:0db8:85a3:0000:0000:8a2e:0370:7334", "NL", 1_234_567);
        long.org = Some("Some Rather Long Provider Name Holding Company".into());
        long.sensors = (0..8).map(|i| format!("conpot-guardian-{i}")).collect();
        let row = serde_json::to_string(&long).unwrap();
        // The answer is stored as a JSON string, so its quotes count twice.
        let stored = serde_json::to_string(&row).unwrap().len();
        assert!(stored * MAX_SOURCES < 80_000_000, "{stored} bytes a row");
    }

    #[test]
    fn the_busiest_sources_survive_the_cap() {
        let mut rows = vec![source("a", "NL", 1), source("b", "NL", 5), source("c", "NL", 5), source("d", "NL", 9)];
        busiest(&mut rows, 3);
        assert_eq!(rows.iter().map(|row| row.ip.as_str()).collect::<Vec<_>>(), ["d", "b", "c"]);
    }

    #[test]
    fn rows_carry_every_cell_written_out() {
        let r = row(&source("203.0.113.7", "NL", 12_345), &TimeDisplay::absolute_utc());
        assert_eq!(r["events_display"], "12,345");
        assert_eq!(r["sensors_display"], "2");
        assert_eq!(r["last_display"], "11 Dec, 18:28:44 UTC");
        assert_eq!(r["href"], "/sources/203.0.113.7");
        assert_eq!(row(&source("2001:db8::1", "", 1), &TimeDisplay::absolute_utc())["href"], "/sources/2001%3Adb8%3A%3A1");
    }
}
