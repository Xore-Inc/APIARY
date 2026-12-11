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

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::aggregates::{self, SourceRow, SourcesPage};
use crate::contract;
use crate::dashboard::{self, DashboardQuery, MapPoint};
use crate::display::{self, TimeDisplay};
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

/// The map's pins summed per country, busiest first.
fn by_country(points: &[MapPoint]) -> Vec<(String, u64)> {
    let mut sums: BTreeMap<&str, u64> = BTreeMap::new();
    for point in points.iter().filter(|p| !p.country.is_empty()) {
        *sums.entry(point.country.as_str()).or_default() += point.events;
    }
    let mut countries: Vec<(String, u64)> = sums.into_iter().map(|(c, n)| (c.to_string(), n)).collect();
    countries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    countries
}

struct Listing<'a> {
    listed: &'a SourcesPage,
    matched: Vec<&'a SourceRow>,
    points: &'a [MapPoint],
}

/// Everything but the page's rows, which need the reputation read first.
fn summary(listing: &Listing, needle: &str, page: usize, size: usize, shown: usize) -> Value {
    let Listing { listed, matched, points } = listing;
    let total = matched.len();
    let pages = total.div_ceil(size).max(1);
    let start = (page - 1) * size;
    let sessions: u64 = listed.rows.iter().map(|r| r.sessions).sum();
    let logins: u64 = listed.rows.iter().map(|r| r.logins).sum();
    let countries = by_country(points);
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
            "countries": countries.len(),
            "countries_display": display::count(countries.len() as u64),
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
        "map_points": points.iter().map(|p| json!({
            "country": p.country,
            "lat": p.lat,
            "lon": p.lon,
            "events": p.events,
            "ips": p.ips,
        })).collect::<Vec<_>>(),
        "listed_note": if listed.truncated {
            Some(format!(
                "The busiest {} of {} sources are listed; the sessions and logins are theirs.",
                display::count(listed.rows.len() as u64),
                display::count(listed.total_unique),
            ))
        } else {
            None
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
    let size = q.size.unwrap_or(PAGE_SIZE).clamp(1, MAX_PAGE_SIZE);
    let needle = q.q.as_deref().map(str::trim).unwrap_or("").to_lowercase();
    let subject = verified.as_ref().map(|Extension(v)| v.subject.as_str());
    let listing = async {
        // The same answer `/api/v1/sources` lists: the worker's snapshot at
        // the cap when a recent one exists, otherwise the live aggregation.
        let result = match crate::page_rollup::read(&state, crate::page_rollup::SOURCES).await {
            Some(snapshot) => snapshot,
            None => state.es.search(aggregates::sources_body(aggregates::SOURCES_CAP)).await.map_err(|error| {
                tracing::warn!(error = %error, "sources page: search failed");
                (StatusCode::BAD_GATEWAY, "the attack sources could not be read".to_string())
            })?,
        };
        Ok::<_, (StatusCode, String)>(aggregates::sources_page(&result, 0, aggregates::SOURCES_CAP))
    };
    let points = dashboard::dashboard(State(state.clone()), Query(DashboardQuery { parts: Some("map_points".into()) }));
    let (listed, points, time) =
        tokio::join!(listing, points, crate::preferences::time_display(&state, subject, q.tz.as_deref()));
    let listed = listed?;
    let points = points.map(|Json(d)| d.map_points)?;
    let matched: Vec<&SourceRow> = listed.rows.iter().filter(|row| matches(row, &needle)).collect();
    let pages = matched.len().div_ceil(size).max(1);
    let page = q.page.unwrap_or(1).clamp(1, pages);
    let start = (page - 1) * size;
    let slice: Vec<SourceRow> = matched.iter().skip(start).take(size).map(|row| (*row).clone()).collect();
    let shown = slice.len();
    let mut answer = summary(&Listing { listed: &listed, matched, points: &points }, &needle, page, size, shown);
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

    #[test]
    fn countries_are_summed_from_the_pins_busiest_first() {
        let points = [point("NL", 5), point("US", 7), point("NL", 4), point("", 100)];
        assert_eq!(by_country(&points), vec![("NL".to_string(), 9), ("US".to_string(), 7)]);
    }

    #[test]
    fn the_summary_totals_the_listing_and_writes_it_out() {
        let listed = SourcesPage {
            total_unique: 48_213,
            truncated: true,
            rows: (0..120).map(|i| source(&format!("203.0.113.{i}"), "NL", 1_000 + i)).collect(),
        };
        let matched: Vec<&SourceRow> = listed.rows.iter().collect();
        let points = [point("NL", 1_234_567)];
        let answer = summary(&Listing { listed: &listed, matched, points: &points }, "", 3, 50, 20);
        assert_eq!(answer["pages"], 3);
        assert_eq!(answer["range_text"], "101–120 of 120");
        assert_eq!(answer["offset"], 100);
        assert_eq!(answer["stats"]["unique_display"], "48,213");
        assert_eq!(answer["stats"]["sessions_display"], "240");
        assert_eq!(answer["stats"]["countries"], 1);
        assert_eq!(answer["by_country"][0]["events_display"], "1,234,567");
        assert_eq!(answer["by_country"][0]["href"], "/events?country=NL");
        assert!(answer["listed_note"].is_string());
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
