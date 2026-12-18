//! `GET /api/v1/payloads/page` (apiary-dashboard#578): the captured
//! payloads list as the dashboard shows it, one page at a time.
//!
//! The dashboard's Captured payloads page read the inventory in cursor
//! pages of 100 through `/api/v1/payloads`, appended older pages in the
//! browser, filtered the "Captured by" pick there (only over the rows it
//! had loaded, so a pick could show an empty page of a full store), and
//! wrote each size and time itself. This filters every pick in the query,
//! pages by number with the real total, and answers every cell written
//! out, together with the filter options and their counts over the window.

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::contract;
use crate::display::{self, TimeDisplay};
use crate::stores::{facet_aggs, facet_filter, facet_values, PayloadFilters, SOURCES_AGG_TERMS};
use crate::trust::VerifiedActor;
use crate::AppState;

const INDEX: &str = "dashboard-payload-inventory-v1";
/// Rows per page unless the caller asks for another size.
pub const PAGE_SIZE: usize = 50;
/// The largest page a caller may ask for.
pub const MAX_PAGE_SIZE: usize = 200;
/// Elasticsearch's result window: no page starts past it.
const WINDOW: usize = 10_000;
/// The hash characters a row shows before its ellipsis.
const HASH_SHOWN: usize = 24;

#[derive(Deserialize, Default, Debug)]
pub struct PageQuery {
    /// 1-based page; past the last page answers the last.
    #[serde(default)]
    pub page: Option<usize>,
    #[serde(default)]
    pub size: Option<usize>,
    /// The IANA zone the browser reports, for the "browser" time-zone preference.
    #[serde(default)]
    pub tz: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    /// Comma list of the sensors that captured it (`Sources`), any of them.
    #[serde(default)]
    pub source: Option<String>,
}

/// The query: the window, then the kind, platform and sensor picks.
fn filter(q: &PageQuery, picks: &PayloadFilters) -> Result<(Option<Value>, Value), String> {
    let window = crate::store_window::window_clause("MtimeUTC", q.since.as_deref(), q.from.as_deref(), q.to.as_deref())?;
    let mut clauses: Vec<Value> = window.clone().into_iter().collect();
    clauses.extend(facet_filter(picks)?);
    let sources = facet_values(q.source.as_deref())?;
    if !sources.is_empty() {
        clauses.push(json!({"terms": {"Sources": sources}}));
    }
    Ok((window, json!({"bool": {"filter": clauses}})))
}

fn search_body(query: Value, window: Option<Value>, from: usize, size: usize) -> Value {
    let mut census = facet_aggs(&["kinds", "platforms"]);
    census.insert("sources".into(), json!({"terms": {"field": "Sources", "size": SOURCES_AGG_TERMS}}));
    json!({
        "from": from,
        "size": size,
        "track_total_hits": true,
        "_source": ["Hash", "Sources", "Kind", "KindCode", "Platform", "Size", "Copies", "MtimeUTC"],
        "query": query,
        "sort": [{"MtimeUTC": {"order": "desc", "unmapped_type": "date"}}],
        // The options' counts are over the window, not the picks: each says
        // how many payloads of the range it would select.
        "aggs": {"census": {"filter": window.unwrap_or_else(|| json!({"match_all": {}})), "aggs": Value::Object(census)}},
    })
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

/// One payload as the list shows it: the raw values, and every cell written out.
fn row(hit: &Value, time: &TimeDisplay) -> Value {
    let source = &hit["_source"];
    let hash = text(&source["Hash"]);
    let size = source["Size"].as_u64().unwrap_or(0);
    let sources: Vec<&str> = match &source["Sources"] {
        Value::Array(values) => values.iter().filter_map(Value::as_str).collect(),
        Value::String(one) => vec![one.as_str()],
        _ => Vec::new(),
    };
    let captured = text(&source["MtimeUTC"]);
    json!({
        "hash": hash,
        "hash_short": match hash.get(..HASH_SHOWN) { Some(head) if hash.len() > HASH_SHOWN => format!("{head}…"), _ => hash.to_string() },
        "href": format!("/payloads/{hash}"),
        "kind": text(&source["Kind"]),
        "platform": text(&source["Platform"]),
        "size": size,
        "size_display": display::bytes(size),
        "sources": sources,
        "sources_display": sources.join(" "),
        "copies": source["Copies"].as_u64().unwrap_or(0),
        "captured_at": captured,
        "captured_display": time.date_time(captured),
    })
}

/// The options a filter offers: each bucket, then each picked value the
/// window does not hold (count 0), so a pick stays visible.
fn options(buckets: &Value, picked: &[String], label: impl Fn(&Value) -> String) -> Value {
    let mut out: Vec<Value> = buckets
        .as_array()
        .into_iter()
        .flatten()
        .map(|bucket| json!({"value": bucket["key"], "label": label(bucket), "count": bucket["doc_count"]}))
        .collect();
    for value in picked {
        if !out.iter().any(|option| option["value"] == value.as_str()) {
            out.push(json!({"value": value, "label": value, "count": 0}));
        }
    }
    Value::Array(out)
}

fn page_answer(result: &Value, page: usize, size: usize, time: &TimeDisplay, q: &PageQuery, picks: &PayloadFilters) -> Value {
    let total = result["hits"]["total"]["value"].as_u64().unwrap_or(0);
    let pageable = (total as usize).min(WINDOW);
    let pages = pageable.div_ceil(size).max(1);
    let rows: Vec<Value> = result["hits"]["hits"].as_array().into_iter().flatten().map(|hit| row(hit, time)).collect();
    let start = (page - 1) * size;
    let census = &result["aggregations"]["census"];
    let picked = |raw: Option<&str>| facet_values(raw).unwrap_or_default();
    let summary = if rows.is_empty() {
        String::new()
    } else {
        format!(
            "{}–{} of {} {}, newest first",
            display::count((start + 1) as u64),
            display::count((start + rows.len()) as u64),
            display::count(total),
            if total == 1 { "payload" } else { "payloads" },
        )
    };
    json!({
        "rows": rows,
        "page": page,
        "pages": pages,
        "size": size,
        "total": total,
        "pageable": pageable,
        "offset": start,
        "summary_text": summary,
        "kinds": options(&census["kinds"]["buckets"], &picked(picks.kind.as_deref()), |bucket| {
            bucket["label"]["buckets"][0]["key"].as_str().or(bucket["key"].as_str()).unwrap_or("").to_string()
        }),
        "platforms": options(&census["platforms"]["buckets"], &picked(picks.platform.as_deref()), |bucket| text(&bucket["key"]).to_string()),
        "sources": options(&census["sources"]["buckets"], &picked(q.source.as_deref()), |bucket| text(&bucket["key"]).to_string()),
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads/page",
    summary = "One page of the captured payloads, newest first, filtered and totalled here, with the filter options and every value formatted for the caller (apiary-dashboard#578).",
    params(
        ("page" = inline(Option<contract::PositiveCount>), Query, description = "1-based page; past the last page answers the last."),
        ("size" = inline(Option<contract::PositiveCount>), Query, description = "Rows per page, default 50, at most 200."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
        ("since" = inline(Option<String>), Query, description = "Window: `all`, or a duration such as `24h` or `7d`. from/to replace it. Unset, the whole inventory."),
        ("from" = inline(Option<String>), Query, description = "Window start, RFC 3339, inclusive. Replaces since."),
        ("to" = inline(Option<String>), Query, description = "Window end, RFC 3339, inclusive. Replaces since."),
        ("kind" = inline(Option<String>), Query, description = "Comma list of KindCode values to keep."),
        ("platform" = inline(Option<String>), Query, description = "Comma list of Platform values to keep."),
        ("source" = inline(Option<String>), Query, description = "Comma list of sensors; a payload any of them captured is kept."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn page(
    State(state): State<AppState>,
    verified: Option<Extension<VerifiedActor>>,
    Query(q): Query<PageQuery>,
    Query(picks): Query<PayloadFilters>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let size = q.size.unwrap_or(PAGE_SIZE).clamp(1, MAX_PAGE_SIZE);
    let (window, query) = filter(&q, &picks).map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let subject = verified.as_ref().map(|Extension(v)| v.subject.as_str());
    let search = |page: usize| {
        state.es.search_index(&[INDEX], search_body(query.clone(), window.clone(), ((page - 1) * size).min(WINDOW - size), size))
    };
    let bad = |error: anyhow::Error| {
        tracing::warn!(error = %error, "payloads page: search failed");
        (StatusCode::BAD_GATEWAY, "the payload inventory could not be read".to_string())
    };
    let mut page = q.page.unwrap_or(1).max(1);
    let (result, time) = tokio::join!(search(page), crate::preferences::time_display(&state, subject, q.tz.as_deref()));
    let mut result = result.map_err(bad)?;
    let total = result["hits"]["total"]["value"].as_u64().unwrap_or(0) as usize;
    let pages = total.min(WINDOW).div_ceil(size).max(1);
    if page > pages {
        page = pages;
        result = search(page).await.map_err(bad)?;
    }
    Ok(Json(page_answer(&result, page, size, &time, &q, &picks)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(hash: &str, size: u64) -> Value {
        json!({"_source": {
            "Hash": hash, "Sources": ["dionaea", "cowrie"], "Kind": "Windows DLL", "Platform": "Windows",
            "Size": size, "Copies": 2, "MtimeUTC": "2026-12-11T19:24:41.800285813+00:00",
        }})
    }

    #[test]
    fn rows_carry_every_cell_written_out() {
        let hash = "babe03ea818a15692f0abd0b61097bd4dec881b3e1bcd57e2f69b9eb29b08f9a";
        let r = row(&hit(hash, 5_267_459), &TimeDisplay::absolute_utc());
        assert_eq!(r["hash_short"], "babe03ea818a15692f0abd0b…");
        assert_eq!(r["href"], format!("/payloads/{hash}"));
        assert_eq!(r["size_display"], "5.0 MB");
        assert_eq!(r["sources_display"], "dionaea cowrie");
        assert_eq!(r["copies"], 2);
        assert!(r["captured_display"].as_str().is_some_and(|t| !t.is_empty()));
    }

    #[test]
    fn every_pick_is_in_the_query_and_the_counts_are_over_the_window() {
        let q = PageQuery { since: Some("7d".into()), source: Some("dionaea,cowrie".into()), ..Default::default() };
        let picks = PayloadFilters { kind: Some("pe-dll".into()), platform: None };
        let (window, query) = filter(&q, &picks).unwrap();
        let filters = query["bool"]["filter"].as_array().unwrap();
        assert_eq!(filters.len(), 3, "window, kind, sources: {query}");
        assert!(filters.iter().any(|f| f["terms"]["Sources"] == json!(["dionaea", "cowrie"])));
        let body = search_body(query, window.clone(), 0, 50);
        assert_eq!(body["aggs"]["census"]["filter"], window.unwrap());
        assert!(body["aggs"]["census"]["aggs"]["sources"].is_object());
        let bad = PageQuery { source: Some("a\"}".into()), ..Default::default() };
        assert!(filter(&bad, &PayloadFilters::default()).is_err());
    }

    #[test]
    fn the_page_says_the_real_total_and_keeps_a_pick_the_window_lacks() {
        let result = json!({
            "hits": {"total": {"value": 3782}, "hits": [hit("a", 10)]},
            "aggregations": {"census": {
                "kinds": {"buckets": [{"key": "pe-dll", "doc_count": 12, "label": {"buckets": [{"key": "Windows DLL"}]}}]},
                "platforms": {"buckets": []},
                "sources": {"buckets": [{"key": "dionaea", "doc_count": 3000}]},
            }},
        });
        let q = PageQuery { source: Some("honeytrap".into()), ..Default::default() };
        let answer = page_answer(&result, 2, 50, &TimeDisplay::absolute_utc(), &q, &PayloadFilters::default());
        assert_eq!(answer["summary_text"], "51–51 of 3,782 payloads, newest first");
        assert_eq!(answer["pages"], 76);
        assert_eq!(answer["kinds"], json!([{"value": "pe-dll", "label": "Windows DLL", "count": 12}]));
        assert_eq!(answer["sources"], json!([{"value": "dionaea", "label": "dionaea", "count": 3000}, {"value": "honeytrap", "label": "honeytrap", "count": 0}]));
    }
}
