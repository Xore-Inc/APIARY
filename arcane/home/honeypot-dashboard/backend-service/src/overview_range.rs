//! #426: the overview KPI strip over the range the page chose.
//!
//! `/api/v1/overview/kpis` without a window keeps its last-24-hours answer
//! (the hourly fleet rollup, `overview.rs`). With `since`, `from` or `to` it
//! answers this module instead: the events, logins and unique sources of the
//! chosen window, the same span before it for the trend, and a histogram of
//! the window for the sparkline. These are live aggregations, because the
//! rollups hold hours, not arbitrary spans.
//!
//! Two bounds are explicit in the answer, so the page can label them:
//!   * All time has no earlier window, so there is no trend (`previous_*`
//!     are null), and the histogram uses a 7-day bucket.
//!   * `unique_ips` is a cardinality. A window longer than
//!     [`UNIQUE_IPS_CAP_DAYS`] counts only its last that-many days, and
//!     `unique_ips_from` says where its count starts.

use axum::{http::StatusCode, Json};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{es::{claimed_names_filter, logins_filter}, overview::change24h_str, AppState};

/// Longest span a unique-source count reads. A cardinality over All time is
/// a full-history aggregation; the cap is shown on the page, not hidden.
pub const UNIQUE_IPS_CAP_DAYS: i64 = 30;

#[derive(Debug, Deserialize)]
pub struct WindowQuery {
    /// `all`, or a duration such as `24h` or `7d`. `from`/`to` replace it.
    #[serde(default)]
    pub since: Option<String>,
    /// RFC 3339, inclusive.
    #[serde(default)]
    pub from: Option<String>,
    /// RFC 3339, exclusive end. Unset, the window ends now.
    #[serde(default)]
    pub to: Option<String>,
}

/// The chosen window, resolved: `start` is None for All time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: Option<DateTime<Utc>>,
    pub end: DateTime<Utc>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Bucket {
    pub at: String,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct RangeKpis {
    /// The window's start (RFC 3339), or null for All time.
    pub from: Option<String>,
    pub to: String,
    pub events: u64,
    /// The same span before the window; null for All time.
    pub previous_events: Option<u64>,
    /// Percent change of `events` against `previous_events`; empty when there is none.
    pub change: String,
    pub logins: u64,
    pub previous_logins: Option<u64>,
    /// RDP connections that name a user, not in `logins` (#5051).
    pub claimed_names: u64,
    pub previous_claimed_names: Option<u64>,
    pub unique_ips: u64,
    /// Where `unique_ips` starts counting (RFC 3339). Equal to `from` unless the window is capped.
    pub unique_ips_from: String,
    /// True when the window is longer than the unique-source cap.
    pub unique_ips_capped: bool,
    /// The histogram interval the sparkline uses, e.g. `1h`, `6h`, `1d`, `7d`.
    pub bucket: String,
    pub buckets: Vec<Bucket>,
}

/// The start and end of a window. `since` is validated by the same rules as
/// the store lists (`store_window::window_clause`), so only its shape is read here.
pub fn resolve_span(window: &WindowQuery, now: DateTime<Utc>) -> Result<Span, String> {
    crate::store_window::window_clause(
        "@timestamp",
        window.since.as_deref(),
        window.from.as_deref(),
        window.to.as_deref(),
    )?;
    let instant = |value: &Option<String>| -> Result<Option<DateTime<Utc>>, String> {
        match value.as_deref().filter(|text| !text.is_empty()) {
            None => Ok(None),
            Some(text) => DateTime::parse_from_rfc3339(text)
                .map(|at| Some(at.with_timezone(&Utc)))
                .map_err(|_| "from and to must be RFC 3339 times".to_string()),
        }
    };
    let from = instant(&window.from)?;
    let to = instant(&window.to)?;
    let end = to.unwrap_or(now);
    if let Some(from) = from {
        return Ok(Span {
            start: Some(from),
            end,
        });
    }
    match window.since.as_deref().filter(|text| !text.is_empty()) {
        Some("all") => Ok(Span { start: None, end }),
        Some(text) => Ok(Span {
            start: Some(end - duration_of(text)?),
            end,
        }),
        None => Ok(Span {
            start: Some(end - Duration::hours(24)),
            end,
        }),
    }
}

/// `30m`, `24h`, `7d`, `2w`: the duration a `since` names.
fn duration_of(text: &str) -> Result<Duration, String> {
    let unit = text.chars().last().ok_or("since is empty")?;
    let count: i64 = text[..text.len() - unit.len_utf8()]
        .parse()
        .map_err(|_| "since must be all, or a duration such as 24h or 7d".to_string())?;
    Ok(match unit {
        's' => Duration::seconds(count),
        'm' => Duration::minutes(count),
        'h' => Duration::hours(count),
        'd' => Duration::days(count),
        'w' => Duration::weeks(count),
        _ => return Err("since must be all, or a duration such as 24h or 7d".to_string()),
    })
}

/// The histogram interval for a span: at most about 100 buckets, and All
/// time (no start) gets a week, which keeps a full history readable.
pub fn bucket_for(span: Span) -> &'static str {
    let Some(start) = span.start else { return "7d" };
    let hours = (span.end - start).num_hours();
    if hours <= 48 {
        "1h"
    } else if hours <= 336 {
        "6h"
    } else if hours <= 2160 {
        "1d"
    } else {
        "7d"
    }
}

/// Where the unique-source count starts: the window's start, or the start of
/// its last [`UNIQUE_IPS_CAP_DAYS`] when the window is longer than the cap.
pub fn unique_from(span: Span) -> Option<DateTime<Utc>> {
    match span.start {
        Some(start) if span.end - start > Duration::days(UNIQUE_IPS_CAP_DAYS) => {
            Some(span.end - Duration::days(UNIQUE_IPS_CAP_DAYS))
        }
        other => other,
    }
}

fn range_clause(start: Option<DateTime<Utc>>, end: DateTime<Utc>) -> Value {
    let mut bounds = serde_json::Map::new();
    if let Some(start) = start {
        bounds.insert(
            "gte".into(),
            json!(start.to_rfc3339_opts(SecondsFormat::Secs, true)),
        );
    }
    bounds.insert(
        "lt".into(),
        json!(end.to_rfc3339_opts(SecondsFormat::Secs, true)),
    );
    json!({"range": {"@timestamp": Value::Object(bounds)}})
}

/// One search over one span: the event count, the login count and, when
/// asked, the histogram and the unique-source count over its own span.
async fn count_span(state: &AppState, span: Span, histogram: bool) -> anyhow::Result<Value> {
    let mut aggs = json!({
        "logins": {"filter": {"bool": {"filter": [logins_filter(), range_clause(span.start, span.end)]}}},
        "claimed_names": {"filter": {"bool": {"filter": [claimed_names_filter(), range_clause(span.start, span.end)]}}}
    });
    if histogram {
        aggs["unique_ips"] = json!({
            "filter": range_clause(unique_from(span), span.end),
            "aggs": {"ips": {"cardinality": {"field": "source.ip"}}}
        });
        let mut timeline = json!({"date_histogram": {"field": "@timestamp", "fixed_interval": bucket_for(span), "min_doc_count": 0}});
        if let Some(start) = span.start {
            timeline["date_histogram"]["extended_bounds"] = json!({
                "min": start.to_rfc3339_opts(SecondsFormat::Secs, true),
                "max": span.end.to_rfc3339_opts(SecondsFormat::Secs, true),
            });
        }
        aggs["timeline"] = timeline;
    }
    let body = json!({
        "size": 0,
        "track_total_hits": true,
        "query": range_clause(span.start, span.end),
        "aggs": aggs,
    });
    state.es.search_agg(body).await
}

fn agg_count(result: &Value, agg: &str) -> u64 {
    result["aggregations"][agg]["doc_count"].as_u64().unwrap_or(0)
}

fn count(result: &Value) -> u64 {
    result["hits"]["total"]["value"].as_u64().unwrap_or(0)
}

/// The KPI strip over `span`, with the previous span for the trend.
pub async fn kpis_over(state: &AppState, span: Span) -> anyhow::Result<RangeKpis> {
    let current = count_span(state, span, true).await?;
    let previous = match span.start {
        Some(start) => {
            let before = Span {
                start: Some(start - (span.end - start)),
                end: start,
            };
            Some(count_span(state, before, false).await?)
        }
        None => None,
    };
    let events = count(&current);
    let logins = agg_count(&current, "logins");
    let previous_events = previous.as_ref().map(count);
    let previous_logins = previous.as_ref().map(|p| agg_count(p, "logins"));
    let previous_claimed_names = previous.as_ref().map(|p| agg_count(p, "claimed_names"));
    let capped = unique_from(span);
    let stamp =
        |at: Option<DateTime<Utc>>| at.map(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true));
    let buckets = current["aggregations"]["timeline"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|bucket| Bucket {
            at: bucket["key_as_string"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            count: bucket["doc_count"].as_u64().unwrap_or(0),
        })
        .collect();
    Ok(RangeKpis {
        from: stamp(span.start),
        to: stamp(Some(span.end)).unwrap_or_default(),
        events,
        previous_events,
        change: previous_events
            .map(|prev| change24h_str(prev, events))
            .unwrap_or_default(),
        logins,
        previous_logins,
        claimed_names: agg_count(&current, "claimed_names"),
        previous_claimed_names,
        unique_ips: current["aggregations"]["unique_ips"]["ips"]["value"]
            .as_u64()
            .unwrap_or(0),
        unique_ips_from: stamp(capped).unwrap_or_else(|| "all time".to_string()),
        unique_ips_capped: matches!((span.start, capped), (Some(start), Some(from)) if from > start),
        bucket: bucket_for(span).to_string(),
        buckets,
    })
}

/// Handler for the window branch of `/api/v1/overview/kpis`.
pub async fn range_kpis(
    state: &AppState,
    window: &WindowQuery,
) -> Result<Json<RangeKpis>, (StatusCode, String)> {
    let span =
        resolve_span(window, Utc::now()).map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let kpis = kpis_over(state, span)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(kpis))
}

/// Whether a KPI request names a window at all: none keeps the 24-hour answer.
pub fn has_window(window: &WindowQuery) -> bool {
    window.since.is_some() || window.from.is_some() || window.to.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(hour: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 30, hour, 0, 0).unwrap()
    }

    fn query(since: Option<&str>, from: Option<&str>, to: Option<&str>) -> WindowQuery {
        WindowQuery {
            since: since.map(Into::into),
            from: from.map(Into::into),
            to: to.map(Into::into),
        }
    }

    #[test]
    fn no_window_is_the_last_24_hours() {
        let span = resolve_span(&query(None, None, None), at(12)).unwrap();
        assert_eq!(
            span,
            Span {
                start: Some(at(12) - Duration::hours(24)),
                end: at(12)
            }
        );
    }

    #[test]
    fn all_time_has_no_start() {
        let span = resolve_span(&query(Some("all"), None, None), at(12)).unwrap();
        assert_eq!(
            span,
            Span {
                start: None,
                end: at(12)
            }
        );
    }

    #[test]
    fn a_duration_counts_back_from_now() {
        let span = resolve_span(&query(Some("7d"), None, None), at(12)).unwrap();
        assert_eq!(span.start, Some(at(12) - Duration::days(7)));
    }

    #[test]
    fn a_custom_span_replaces_since() {
        let span = resolve_span(
            &query(
                Some("7d"),
                Some("2026-11-01T00:00:00Z"),
                Some("2026-11-08T00:00:00Z"),
            ),
            at(12),
        )
        .unwrap();
        assert_eq!(
            span.start,
            Some(Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap())
        );
        assert_eq!(
            span.end,
            Utc.with_ymd_and_hms(2026, 11, 8, 0, 0, 0).unwrap()
        );
    }

    #[test]
    fn a_refused_since_is_refused_here_too() {
        assert!(resolve_span(&query(Some("yesterday"), None, None), at(12)).is_err());
        assert!(resolve_span(&query(None, Some("not-a-time"), None), at(12)).is_err());
    }

    #[test]
    fn buckets_keep_the_histogram_readable() {
        let span = |hours: i64| Span {
            start: Some(at(0) - Duration::hours(hours)),
            end: at(0),
        };
        assert_eq!(bucket_for(span(24)), "1h");
        assert_eq!(bucket_for(span(168)), "6h");
        assert_eq!(bucket_for(span(720)), "1d");
        assert_eq!(bucket_for(span(24 * 400)), "7d");
        assert_eq!(
            bucket_for(Span {
                start: None,
                end: at(0)
            }),
            "7d"
        );
    }

    #[test]
    fn a_span_longer_than_the_cap_counts_unique_sources_over_its_last_days() {
        let long = Span {
            start: Some(at(0) - Duration::days(90)),
            end: at(0),
        };
        assert_eq!(unique_from(long), Some(at(0) - Duration::days(30)));
        let short = Span {
            start: Some(at(0) - Duration::days(7)),
            end: at(0),
        };
        assert_eq!(unique_from(short), short.start);
        assert_eq!(
            unique_from(Span {
                start: None,
                end: at(0)
            }),
            None
        );
    }

    #[test]
    fn a_range_clause_is_open_at_the_end_and_unbounded_for_all_time() {
        let bounded = range_clause(Some(at(0)), at(6));
        assert_eq!(
            bounded["range"]["@timestamp"]["gte"],
            json!("2026-11-30T00:00:00Z")
        );
        assert_eq!(
            bounded["range"]["@timestamp"]["lt"],
            json!("2026-11-30T06:00:00Z")
        );
        let all = range_clause(None, at(6));
        assert!(all["range"]["@timestamp"].get("gte").is_none());
    }
}
