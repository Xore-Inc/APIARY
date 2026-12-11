//! `GET /api/v1/attackers/page` (apiary-dashboard#578): the attacker
//! identities list as the dashboard shows it, one page at a time.
//!
//! The dashboard's Attacker identities page used to read the store's first
//! 100 documents whole through `/api/v1/attackers` (about 10.6 MB: every
//! identity's evidence, credentials and address list), count them in the
//! browser and call that the number of identities, and format each row
//! there. The Attack sources page prefetches it, so every visit there paid
//! for it too. This reads only the fields a row shows (the address count
//! through a script field), pages newest-busiest first, and answers with
//! the real totals and every cell written out.

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::contract;
use crate::display::{self, TimeDisplay};
use crate::trust::VerifiedActor;
use crate::AppState;

const INDEX: &str = "attackers-v1";
/// Rows per page unless the caller asks for another size.
pub const PAGE_SIZE: usize = 50;
/// The largest page a caller may ask for.
pub const MAX_PAGE_SIZE: usize = 200;
/// Elasticsearch's result window: no page starts past it.
const WINDOW: usize = 10_000;
/// The sensors a row names before it says how many more there are.
const SENSORS_SHOWN: usize = 2;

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
}

fn search_body(from: usize, size: usize) -> Value {
    json!({
        "from": from,
        "size": size,
        "track_total_hits": true,
        "_source": ["id", "events", "sensors", "last", "verdicts", "scan"],
        "script_fields": {
            "ip_count": {"script": {"source": "doc['ips.keyword'].size()"}}
        },
        "sort": [{"events": {"order": "desc", "unmapped_type": "long"}}, {"last": {"order": "desc", "unmapped_type": "date"}}],
        // Over the whole store: how many identities span more than one address.
        "aggs": {"merged": {"filter": {"script": {"script": {"source": "doc['ips.keyword'].size() > 1"}}}}},
    })
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

/// One identity as the list shows it: the raw values, and every cell written out.
fn row(hit: &Value, time: &TimeDisplay) -> Value {
    let source = &hit["_source"];
    let id = text(&source["id"]);
    let ip_count = hit["fields"]["ip_count"][0].as_u64().unwrap_or(0);
    let events = source["events"].as_u64().unwrap_or(0);
    let sensors: Vec<&str> = source["sensors"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let last = text(&source["last"]);
    let verdict = source["verdicts"].as_array().is_some_and(|v| !v.is_empty());
    let scan = match text(&source["scan"]) {
        word @ ("horizontal" | "vertical") => Some(word),
        _ => None,
    };
    json!({
        "id": id,
        "id_short": id.get(..8).unwrap_or(id),
        "ip_count": ip_count,
        "ip_count_display": display::count(ip_count),
        "events": events,
        "events_display": display::count(events),
        "sensors": sensors,
        "sensors_shown": sensors.iter().take(SENSORS_SHOWN).collect::<Vec<_>>(),
        "sensors_more": if sensors.len() > SENSORS_SHOWN { Some(format!("+{}", sensors.len() - SENSORS_SHOWN)) } else { None },
        "last": last,
        "last_display": time.absolute(last),
        "verdict": verdict,
        "scan": scan,
    })
}

fn page_answer(result: &Value, page: usize, size: usize, time: &TimeDisplay) -> Value {
    let total = result["hits"]["total"]["value"].as_u64().unwrap_or(0);
    let pageable = (total as usize).min(WINDOW);
    let pages = pageable.div_ceil(size).max(1);
    let rows: Vec<Value> = result["hits"]["hits"].as_array().into_iter().flatten().map(|hit| row(hit, time)).collect();
    let merged = result["aggregations"]["merged"]["doc_count"].as_u64().unwrap_or(0);
    let start = (page - 1) * size;
    let range_text = if rows.is_empty() {
        String::new()
    } else {
        format!("{}–{} of {}", display::count((start + 1) as u64), display::count((start + rows.len()) as u64), display::count(total))
    };
    json!({
        "rows": rows,
        "page": page,
        "pages": pages,
        "size": size,
        "total": total,
        // What a pager may reach: the result window stops at 10,000 rows.
        "pageable": pageable,
        "offset": start,
        "total_text": format!("{} {}", display::count(total), if total == 1 { "identity" } else { "identities" }),
        "merged": merged,
        "merged_text": format!("{} merged across >1 IP", display::count(merged)),
        "range_text": range_text,
        "capped_text": if total as usize > WINDOW {
            Some(format!("The busiest {} are paged; the rest are reached from their addresses.", display::count(WINDOW as u64)))
        } else {
            None
        },
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/attackers/page",
    summary = "One page of the attacker identities, busiest first, with the totals and every value formatted for the caller (apiary-dashboard#578).",
    params(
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
    let subject = verified.as_ref().map(|Extension(v)| v.subject.as_str());
    let search = |page: usize| state.es.search_index(&[INDEX], search_body(((page - 1) * size).min(WINDOW - size), size));
    let bad = |error: anyhow::Error| {
        tracing::warn!(error = %error, "attackers page: search failed");
        (StatusCode::BAD_GATEWAY, "the attacker store could not be read".to_string())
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
    Ok(Json(page_answer(&result, page, size, &time)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(id: &str, ips: u64, sensors: &[&str]) -> Value {
        json!({
            "_source": {"id": id, "events": 9_122_318, "sensors": sensors, "last": "2026-12-10T02:52:46Z"},
            "fields": {"ip_count": [ips]},
        })
    }

    #[test]
    fn rows_carry_every_cell_written_out() {
        let r = row(&hit("012c7ca390477409127bc1f67cc8f57a", 84, &["cowrie", "hellpot", "conpot"]), &TimeDisplay::absolute_utc());
        assert_eq!(r["id_short"], "012c7ca3");
        assert_eq!(r["ip_count_display"], "84");
        assert_eq!(r["events_display"], "9,122,318");
        assert_eq!(r["sensors_shown"], json!(["cowrie", "hellpot"]));
        assert_eq!(r["sensors_more"], "+1");
        assert_eq!(r["last_display"], "10 Dec, 02:52:46 UTC");
        assert_eq!((r["verdict"].as_bool(), r["scan"].is_null()), (Some(false), true));
        let two = row(&hit("a", 1, &["cowrie"]), &TimeDisplay::absolute_utc());
        assert!(two["sensors_more"].is_null());
    }

    #[test]
    fn the_page_says_the_real_totals() {
        let result = json!({
            "hits": {"total": {"value": 77_180}, "hits": [hit("a", 2, &[])]},
            "aggregations": {"merged": {"doc_count": 91}},
        });
        let answer = page_answer(&result, 3, 50, &TimeDisplay::absolute_utc());
        assert_eq!(answer["total_text"], "77,180 identities");
        assert_eq!(answer["merged_text"], "91 merged across >1 IP");
        assert_eq!(answer["pages"], 200);
        assert_eq!(answer["range_text"], "101–101 of 77,180");
        assert_eq!((answer["pageable"].as_u64(), answer["offset"].as_u64()), (Some(10_000), Some(100)));
        assert!(answer["capped_text"].is_string());
    }

    #[test]
    fn the_search_reads_only_what_a_row_shows() {
        let body = search_body(100, 50);
        assert_eq!(body["_source"], json!(["id", "events", "sensors", "last", "verdicts", "scan"]));
        assert!(body["script_fields"]["ip_count"].is_object());
        assert_eq!((body["from"].as_u64(), body["size"].as_u64()), (Some(100), Some(50)));
    }
}
