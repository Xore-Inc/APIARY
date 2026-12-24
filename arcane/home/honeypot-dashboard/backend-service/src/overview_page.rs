//! `GET /api/v1/overview/page` (apiary-dashboard#578): the overview's live
//! view as the dashboard shows it, one region per call.
//!
//! The dashboard's overview read ten endpoints in two waves through three
//! server functions, merged their answers in the browser's server half
//! (tiles, the payload count, the windowed tiles, the recent events), read
//! the whole deep-dive composite (about twenty reads, 260 KB) only for the
//! heatmap and the map pins, filtered the sensor catalog and the heatmap
//! rows by the operator's selection, summed every heatmap row, and wrote
//! every number, change and time itself. Each region now asks this route
//! once with its `part` and renders what it gets:
//!
//! - `head`: the KPI tiles (in order, written out, with their change, caption
//!   and link), the page description, the windowed-range note, the 24-hour
//!   protocol timeline and the recent events with every cell written out;
//! - `activity`: the hourly heatmap of the selected sensors, the sensors on
//!   offer with their 24-hour totals;
//! - `origins`: the map's pins;
//! - `vectors`: the attack-vectors panel: the sensors that reported in the
//!   range, the selection, and the ports and protocols of the selection
//!   counted together, each row with its share per sensor and its links.
//!
//! A leg whose own read fails is `null` (the region says "not available"),
//! never zero: the other legs still answer. The selection (`sensors`) is
//! absent for every offered sensor, empty for none, else a comma list; only
//! names the region offers are kept.

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::display::{self, TimeDisplay};
use crate::overview_range::WindowQuery;
use crate::trust::VerifiedActor;
use crate::AppState;

/// Rows the recent-events table shows.
const RECENT_EVENTS: u64 = 18;
/// Sensors the attack-vectors read refuses (detail.rs `attack_vectors`):
/// they ship to their own index families.
const NO_VECTORS: [&str; 2] = ["suricata", "portbridge"];

#[derive(Deserialize, Default, Debug)]
pub struct PageQuery {
    /// Which region: `head`, `activity`, `origins` or `vectors`.
    pub part: String,
    /// The IANA zone the browser reports, for the "browser" time-zone preference.
    #[serde(default)]
    pub tz: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    /// The region's sensor selection: absent is every offered sensor, empty
    /// is none, else a comma list.
    #[serde(default)]
    pub sensors: Option<String>,
}

impl PageQuery {
    fn window(&self) -> WindowQuery {
        WindowQuery { since: self.since.clone(), from: self.from.clone(), to: self.to.clone() }
    }
    fn custom_range(&self) -> bool {
        self.from.is_some() || self.to.is_some()
    }

    /// A range other than the default last 24 hours.
    fn windowed(&self) -> bool {
        self.custom_range() || self.since.as_deref().is_some_and(|s| !s.is_empty() && s != "24h")
    }
}

// ---- formatting ------------------------------------------------------------

/// `12.3K`, `4.5M`, `999`: the tiles' short number (Intl compact, en-US, one decimal).
pub fn compact(value: u64) -> String {
    const STEPS: [(f64, &str); 4] = [(1e3, "K"), (1e6, "M"), (1e9, "B"), (1e12, "T")];
    let v = value as f64;
    let Some(mut at) = STEPS.iter().rposition(|(size, _)| v >= *size) else { return value.to_string() };
    let round = |at: usize| (v / STEPS[at].0 * 10.0).round() / 10.0;
    // 999,960 rounds to 1000K: Intl says 1M.
    if round(at) >= 1000.0 && at + 1 < STEPS.len() {
        at += 1;
    }
    let scaled = round(at);
    let text = if scaled.fract() == 0.0 { format!("{}", scaled as u64) } else { format!("{scaled:.1}") };
    format!("{text}{}", STEPS[at].1)
}

/// The change against the previous figure: `+12.5%`, `new`, `0%`, or none
/// when the two read the same.
fn change(value: u64, previous: u64) -> Value {
    let (v, p) = (value as f64, previous as f64);
    let flat = if previous == 0 { value == 0 } else { ((v - p) / p).abs() < 0.0005 };
    if flat {
        return json!({"direction": "flat", "text": "no change"});
    }
    let text = if previous == 0 {
        "new".to_string()
    } else {
        let pct = (v - p) / p * 100.0;
        format!("{}{:.1}%", if pct >= 0.0 { "+" } else { "" }, pct)
    };
    json!({"direction": if value > previous { "up" } else { "down" }, "text": text})
}

/// One KPI tile, written out. `value` None is a leg that did not answer.
fn tile(id: &str, label: &str, href: &str, value: Option<u64>, previous: Option<u64>, trend: Vec<u64>, caption: Option<&str>) -> Value {
    json!({
        "id": id,
        "label": label,
        "href": href,
        "value": value,
        "value_display": value.map(compact),
        "aria_label": value.map(|v| format!("{label}: {}", display::count(v))),
        "change": match (value, previous) { (Some(v), Some(p)) => change(v, p), _ => Value::Null },
        "caption": caption,
        "trend": trend,
    })
}

/// The range as the picker names it: a preset's label, or a custom span's two ends.
fn range_label(q: &PageQuery, time: &TimeDisplay) -> String {
    if q.custom_range() {
        let end = |v: &Option<String>| v.as_deref().map(|t| time.absolute(t)).unwrap_or_else(|| "now".into());
        return format!("{} to {}", end(&q.from), end(&q.to));
    }
    match q.since.as_deref().unwrap_or("24h") {
        "1h" => "Last hour",
        "6h" => "Last 6 hours",
        "7d" => "Last 7 days",
        "30d" => "Last 30 days",
        "all" => "All time",
        _ => "Last 24 hours",
    }
    .into()
}

/// The selection a region's `sensors` param names, in the offered order.
fn selected(raw: Option<&str>, offered: &[String]) -> Vec<String> {
    match raw {
        None => offered.to_vec(),
        Some(list) => {
            let wanted: Vec<&str> = list.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
            offered.iter().filter(|s| wanted.contains(&s.as_str())).cloned().collect()
        }
    }
}

fn to_value<T: serde::Serialize>(answer: Result<Json<T>, (StatusCode, String)>, leg: &str) -> Option<Value> {
    match answer {
        Ok(Json(body)) => serde_json::to_value(body).ok(),
        Err((status, message)) => {
            tracing::warn!(leg, %status, error = %message, "overview page: a leg did not answer");
            None
        }
    }
}

fn u(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

// ---- head --------------------------------------------------------------------

/// The six tiles from the 24-hour KPIs, the windowed KPIs (a range other
/// than the default) and the payload count.
fn tiles(kpis: Option<&Value>, span: Option<&Value>, payloads: Option<u64>, range: Option<&str>) -> Vec<Value> {
    let k = kpis;
    let get = |key: &str| k.map(|k| u(&k[key]));
    let hourly = k.map(|k| k["hourly"].as_array().into_iter().flatten().map(u).collect()).unwrap_or_default();
    let mut events = tile("events", "Events", "/events", get("last24h"), get("previous24h"), hourly, Some("Last 24h vs. previous 24h"));
    let mut sources = tile("sources", "Unique sources", "/ips", get("unique_ips_24h"), get("unique_ips_previous24h"), vec![], Some("Last 24h vs. previous 24h"));
    let mut sessions = tile("sessions", "Sessions", "/recordings", get("sessions_24h"), get("sessions_previous24h"), vec![], Some("Last 24h vs. previous 24h"));
    let mut logins = tile("logins", "Successful logins", "/events?kind=login-success", get("logins_24h"), get("logins_previous24h"), vec![], Some("Last 24h vs. previous 24h"));
    let mut names = tile("claimed-names", "Claimed names", "/events?sensor=rdp-honeypot", get("claimed_names_24h"), get("claimed_names_previous24h"), vec![], Some("RDP, last 24h vs. previous 24h"));
    let payloads = tile("payloads", "Payloads captured", "/payloads", payloads, None, vec![], Some("All time"));
    if let (Some(span), Some(caption)) = (span, range) {
        let trend = span["buckets"].as_array().into_iter().flatten().map(|b| u(&b["count"])).collect();
        events = tile("events", "Events", "/events", Some(u(&span["events"])), span["previous_events"].as_u64(), trend, Some(caption));
        let capped = span["unique_ips_capped"].as_bool().unwrap_or(false);
        sources = tile("sources", "Unique sources", "/ips", Some(u(&span["unique_ips"])), None, vec![], Some(if capped { "Last 30 days (capped)" } else { caption }));
        logins = tile("logins", "Successful logins", "/events?kind=login-success", Some(u(&span["logins"])), span["previous_logins"].as_u64(), vec![], Some(caption));
        let names_caption = format!("RDP: {caption}");
        names = tile("claimed-names", "Claimed names", "/events?sensor=rdp-honeypot", Some(u(&span["claimed_names"])), span["previous_claimed_names"].as_u64(), vec![], Some(&names_caption));
        sessions["caption"] = json!("Last 24 hours");
    } else if span.is_none() && range.is_some() {
        // The window's own read failed: its four tiles are not available,
        // never the 24-hour figures under the range's caption.
        for t in [&mut events, &mut sources, &mut logins, &mut names] {
            for key in ["value", "value_display", "aria_label", "change"] {
                t[key] = Value::Null;
            }
            t["caption"] = json!(range);
        }
        sessions["caption"] = json!("Last 24 hours");
    }
    vec![events, sources, sessions, logins, names, payloads]
}

/// `hourly_by_protocol` as the protocol timeline draws it, oldest first.
fn timeline(kpis: &Value) -> Value {
    match kpis["hourly_by_protocol"].as_array() {
        None => Value::Null,
        Some(hours) => Value::Array(
            hours.iter().map(|h| json!({"time": h["hour"], "total": h["total"], "byProtocol": h["counts"]})).collect(),
        ),
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

/// One recent event, every cell written out.
fn event_row(row: &Value, time: &TimeDisplay) -> Value {
    let ics = text(&row["pivots"]["ics_severity"]);
    let severity = row["severity"].as_str().or(match ics {
        "critical" | "high" => Some(ics),
        _ => None,
    });
    let ip = text(&row["src_ip"]);
    let port = text(&row["port"]).parse::<u64>().unwrap_or(0);
    let proto = text(&row["proto"]);
    let detail = text(&row["detail"]);
    let country = text(&row["country"]);
    json!({
        "id": row["id"],
        "time": row["time"],
        "time_display": time.clock(text(&row["time"])),
        "severity": severity,
        "sensor": row["sensor"],
        "src_ip": if ip.is_empty() { Value::Null } else { json!(ip) },
        "country_display": if country.is_empty() { "—" } else { country },
        "port_display": if proto.is_empty() { port.to_string() } else { format!("{port}/{proto}") },
        "summary_display": if detail.is_empty() { "—" } else { detail },
    })
}

async fn head(state: &AppState, q: &PageQuery, subject: Option<&str>) -> Value {
    let windowed = q.windowed();
    let events_query: crate::events::EventsQuery =
        serde_json::from_value(json!({"offset": 0, "size": RECENT_EVENTS})).expect("a fixed events query parses");
    let store_query: crate::stores::StoreQuery = serde_json::from_value(json!({"offset": 0, "size": 1})).expect("a fixed store query parses");
    let (kpis, span, payloads, recent, time) = tokio::join!(
        crate::overview::kpis_24h(state.clone()),
        async {
            if windowed {
                Some(crate::overview_range::range_kpis(state, &q.window()).await)
            } else {
                None
            }
        },
        crate::stores::payloads(State(state.clone()), Query(store_query), Query(Default::default())),
        crate::events::list(State(state.clone()), Query(events_query)),
        crate::preferences::time_display(state, subject, q.tz.as_deref()),
    );
    let kpis = to_value(kpis, "kpis");
    let span = span.and_then(|answer| to_value(answer, "range kpis"));
    let payloads = to_value(payloads, "payloads").map(|p| u(&p["total"]));
    let recent = to_value(recent, "events");
    let label = range_label(q, &time);
    let now = Utc::now();
    json!({
        "description": format!("{label} · generated {}", time.date_time_at(&now.to_rfc3339(), now)),
        "windowed_note": if windowed {
            Some("The tiles follow the range. The timeline, the sessions tile and the lists below read the last 24 hours.")
        } else {
            None
        },
        "tiles": tiles(kpis.as_ref(), span.as_ref(), payloads, windowed.then_some(label.as_str())),
        "timeline": kpis.as_ref().map(timeline).unwrap_or(Value::Null),
        "recent": recent.map(|page| {
            Value::Array(page["rows"].as_array().into_iter().flatten().map(|row| event_row(row, &time)).collect())
        }),
        "zone": time.zone_label(),
    })
}

// ---- activity and origins ----------------------------------------------------

fn dashboard_query(parts: &str) -> crate::dashboard::DashboardQuery {
    crate::dashboard::DashboardQuery { parts: Some(parts.into()) }
}

/// The heatmap of the selected sensors, and what the picker offers.
fn activity_answer(dashboard: Option<&Value>, raw: Option<&str>, now: DateTime<Utc>) -> Value {
    let Some(rows) = dashboard.and_then(|d| d["heatmap"].as_array()) else {
        return json!({"rows": null, "offered": [], "selected": [], "options": [], "start": null, "empty_text": null});
    };
    let offered: Vec<String> = rows.iter().map(|r| text(&r["sensor"]).to_string()).collect();
    let picked = selected(raw, &offered);
    let cells = |row: &Value| -> Vec<u64> { row["cells"].as_array().into_iter().flatten().map(|c| u(&c["count"])).collect() };
    // The picker's options, each with its 24-hour total.
    let options: Vec<Value> = rows
        .iter()
        .map(|row| json!({"value": row["sensor"], "count": cells(row).iter().sum::<u64>()}))
        .collect();
    let shown: Vec<Value> = rows
        .iter()
        .filter(|row| picked.iter().any(|s| s == text(&row["sensor"])))
        .map(|row| json!({"sensor": row["sensor"], "cells": cells(row)}))
        .collect();
    json!({
        "rows": shown,
        "offered": offered,
        "selected": picked,
        "options": options,
        "start": (now - Duration::hours(24)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "empty_text": (picked.is_empty() && !offered.is_empty()).then_some("Select one or more sensors to see their hourly activity."),
    })
}

fn origins_answer(dashboard: Option<&Value>) -> Value {
    let points = dashboard.and_then(|d| d["map_points"].as_array()).map(|points| {
        points
            .iter()
            .map(|p| json!({"country": p["country"], "lat": p["lat"], "lon": p["lon"], "events": p["events"], "ips": p["ips"]}))
            .collect::<Vec<_>>()
    });
    json!({"points": points})
}

// ---- vectors -----------------------------------------------------------------

/// A part of a whole: `100%` only when it is all of it, `>99.9%` and `<0.1%`
/// at the edges, else one decimal.
fn share(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "—".into();
    }
    if part == whole {
        return "100%".into();
    }
    let pct = part as f64 / whole as f64 * 100.0;
    if pct > 99.9 {
        ">99.9%".into()
    } else if pct > 0.0 && pct < 0.1 {
        "<0.1%".into()
    } else {
        format!("{pct:.1}%")
    }
}

/// The event explorer's address for one value over the selection and range.
fn vector_href(param: &str, value: &str, sensors: &[String], q: &PageQuery) -> String {
    let mut href = format!("/events?sensor={}&{param}={}", sensors.iter().map(|s| enc(s)).collect::<Vec<_>>().join(","), enc(value));
    if let Some(range) = range_param(q) {
        href.push_str(&format!("&range={}", enc(&range)));
    }
    href
}

/// A query value as the browser's URLSearchParams writes it: letters,
/// digits and `*-._` as they are, a space as `+`, every other byte `%XX`.
fn enc(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => out.push(byte as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// The page's `range` param for the window this answer read.
fn range_param(q: &PageQuery) -> Option<String> {
    match (&q.from, &q.to) {
        (Some(from), Some(to)) => Some(format!("{from}..{to}")),
        _ => q.since.clone().filter(|s| !s.is_empty()),
    }
}

fn vector_rows(rows: &Value, param: &str, selected: &[String], q: &PageQuery) -> Value {
    Value::Array(
        rows.as_array()
            .into_iter()
            .flatten()
            .map(|row| {
                let label = text(&row["key"]).to_string();
                let count = u(&row["count"]);
                let by: Vec<(String, u64)> = row["by_sensor"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|s| (text(&s["sensor"]).to_string(), u(&s["count"])))
                    .collect();
                let contributors = match by.split_first() {
                    None => "—".to_string(),
                    Some(((sensor, _), [])) => sensor.clone(),
                    Some(((sensor, top), rest)) => format!("{sensor} {} · {} more", share(*top, count), rest.len()),
                };
                json!({
                    "id": label,
                    "label": label,
                    "count": count,
                    "count_display": display::count(count),
                    "href": vector_href(param, &label, selected, q),
                    "contributors_display": contributors,
                    "by_sensor": by.iter().map(|(sensor, n)| json!({
                        "id": sensor,
                        "sensor": sensor,
                        "count": n,
                        "count_display": display::count(*n),
                        "share_display": share(*n, count),
                        "href": vector_href(param, &label, std::slice::from_ref(sensor), q),
                    })).collect::<Vec<_>>(),
                })
            })
            .collect(),
    )
}

/// The sensors that reported in the range, newest first: what the picker offers.
fn vector_sensors(catalog: &Value, since: Option<DateTime<Utc>>) -> Vec<String> {
    let mut rows: Vec<(&str, &str)> = catalog["sensors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| {
            let name = text(&row["sensor"]);
            let last = text(&row["last_seen"]);
            !NO_VECTORS.contains(&name)
                && u(&row["events"]) > 0
                && since.is_none_or(|start| DateTime::parse_from_rfc3339(last).is_ok_and(|t| t.with_timezone(&Utc) >= start))
        })
        .map(|row| (text(&row["sensor"]), text(&row["last_seen"])))
        .collect();
    rows.sort_by(|a, b| b.1.cmp(a.1));
    rows.into_iter().map(|(name, _)| name.to_string()).collect()
}

/// Where the range starts: None for All time.
fn range_start(q: &PageQuery, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    if let Some(from) = &q.from {
        return DateTime::parse_from_rfc3339(from).ok().map(|t| t.with_timezone(&Utc));
    }
    let hours = match q.since.as_deref().unwrap_or("24h") {
        "all" => return None,
        "1h" => 1,
        "6h" => 6,
        "7d" => 168,
        "30d" => 720,
        _ => 24,
    };
    Some(now - Duration::hours(hours))
}

async fn vectors(state: &AppState, q: &PageQuery, subject: Option<&str>) -> Value {
    // Presets have fixed labels. Only custom ranges format timestamps.
    let (data, time) = tokio::join!(
        async {
            let catalog = to_value(crate::sensors::catalog(State(state.clone())).await, "sensor catalog")?;
            let offered = vector_sensors(&catalog, range_start(q, Utc::now()));
            let picked = selected(q.sensors.as_deref(), &offered);
            let answer = if picked.is_empty() {
                None
            } else {
                let query = crate::detail::VectorsQuery { sensor: picked.join(","), since: q.since.clone(), from: q.from.clone(), to: q.to.clone() };
                to_value(crate::detail::attack_vectors(State(state.clone()), Query(query)).await, "attack vectors")
            };
            Some((offered, picked, answer))
        },
        async {
            if q.custom_range() {
                crate::preferences::time_display(state, subject, q.tz.as_deref()).await
            } else {
                TimeDisplay::default()
            }
        },
    );
    let Some((offered, picked, answer)) = data else {
        return json!({"sensors": null, "selected": [], "vectors": null});
    };
    let label = range_label(q, &time);
    // A preset reads in the sentence ("the last 24 hours"); a custom span keeps its dates as written.
    let window = if q.custom_range() { label.clone() } else { label.to_lowercase() };
    let empty_text = if offered.is_empty() {
        Some(format!("No sensor reported in the {window}."))
    } else if picked.is_empty() {
        Some("Select one or more sensors to count their ports and protocols together.".to_string())
    } else {
        None
    };
    if picked.is_empty() {
        return json!({"sensors": offered, "selected": picked, "vectors": null, "empty_text": empty_text});
    }
    let of = if picked.len() == 1 { picked[0].clone() } else { format!("{} sensors", display::count(picked.len() as u64)) };
    let vectors = answer.map(|wire| {
        let total = u(&wire["total"]);
        json!({
            "total": total,
            "summary_text": format!("{} events from {of}, {window}. Open a row for each sensor's count.", display::count(total)),
            "of": of,
            "ports": vector_rows(&wire["ports"], "port", &picked, q),
            "protocols": vector_rows(&wire["protocols"], "proto", &picked, q),
        })
    });
    json!({"sensors": offered, "selected": picked, "vectors": vectors, "empty_text": empty_text})
}

#[utoipa::path(
    get,
    path = "/api/v1/overview/page",
    summary = "One region of the overview's live view, composed, filtered and written out here (apiary-dashboard#578): head (tiles, description, protocol timeline, recent events), activity (heatmap of the selected sensors), origins (map pins) or vectors (attack vectors of the selected sensors).",
    params(
        ("part" = String, Query, description = "The region: head, activity, origins or vectors."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
        ("since" = inline(Option<String>), Query, description = "Window: `all`, or a duration such as `24h` or `7d`. from/to replace it. Unset, the last 24 hours."),
        ("from" = inline(Option<String>), Query, description = "Window start, RFC 3339, inclusive. Replaces since."),
        ("to" = inline(Option<String>), Query, description = "Window end, RFC 3339. Replaces since."),
        ("sensors" = inline(Option<String>), Query, description = "activity and vectors: the selection; absent is every offered sensor, empty is none, else a comma list."),
    ),
    responses(
        (status = 200, description = "Success. A leg whose own read failed is null.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn page(
    State(state): State<AppState>,
    verified: Option<Extension<VerifiedActor>>,
    Query(q): Query<PageQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if q.sensors.as_deref().is_some_and(|s| s.len() > 4096 || s.chars().any(|c| !(c.is_ascii_alphanumeric() || "-_.,".contains(c)))) {
        return Err((StatusCode::BAD_REQUEST, "sensors: a comma list of sensor names".into()));
    }
    crate::store_window::window_clause("@timestamp", q.since.as_deref(), q.from.as_deref(), q.to.as_deref())
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let subject = verified.as_ref().map(|Extension(v)| v.subject.as_str());
    let answer = match q.part.as_str() {
        "head" => head(&state, &q, subject).await,
        "activity" => {
            let dashboard = to_value(crate::dashboard::dashboard(State(state.clone()), Query(dashboard_query("heatmap"))).await, "heatmap");
            activity_answer(dashboard.as_ref(), q.sensors.as_deref(), Utc::now())
        }
        "origins" => {
            let dashboard = to_value(crate::dashboard::dashboard(State(state.clone()), Query(dashboard_query("map_points"))).await, "map points");
            origins_answer(dashboard.as_ref())
        }
        "vectors" => vectors(&state, &q, subject).await,
        _ => return Err((StatusCode::BAD_REQUEST, "part: one of head, activity, origins, vectors".into())),
    };
    Ok(Json(answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_numbers_read_like_intl() {
        assert_eq!(compact(0), "0");
        assert_eq!(compact(999), "999");
        assert_eq!(compact(1000), "1K");
        assert_eq!(compact(12_345), "12.3K");
        assert_eq!(compact(999_960), "1M");
        assert_eq!(compact(4_560_000), "4.6M");
        assert_eq!(compact(2_000_000_000), "2B");
    }

    #[test]
    fn changes_say_direction_and_percent() {
        assert_eq!(change(110, 100), json!({"direction": "up", "text": "+10.0%"}));
        assert_eq!(change(90, 100), json!({"direction": "down", "text": "-10.0%"}));
        assert_eq!(change(5, 0), json!({"direction": "up", "text": "new"}));
        assert_eq!(change(0, 0)["direction"], "flat");
        assert_eq!(change(100_000, 100_001)["direction"], "flat");
    }

    fn kpis() -> Value {
        json!({
            "last24h": 1200, "previous24h": 1000, "hourly": [1, 2, 3],
            "unique_ips_24h": 50, "unique_ips_previous24h": 50,
            "sessions_24h": 7, "sessions_previous24h": 0,
            "logins_24h": 3, "logins_previous24h": 6, "claimed_names_24h": 40, "claimed_names_previous24h": 20,
            "hourly_by_protocol": [{"hour": "2026-12-11T00:00:00Z", "total": 3, "counts": {"ssh": 2, "other": 1}}],
        })
    }

    #[test]
    fn the_tiles_come_in_order_written_out() {
        let t = tiles(Some(&kpis()), None, Some(3782), None);
        let ids: Vec<&str> = t.iter().map(|t| t["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["events", "sources", "sessions", "logins", "claimed-names", "payloads"]);
        assert_eq!(t[0]["value_display"], "1.2K");
        assert_eq!(t[0]["aria_label"], "Events: 1,200");
        assert_eq!(t[0]["change"]["text"], "+20.0%");
        assert_eq!(t[0]["trend"], json!([1, 2, 3]));
        assert_eq!(t[1]["change"]["text"], "no change");
        assert_eq!(t[2]["change"]["text"], "new");
        assert_eq!(t[4]["value"], 40);
        assert_eq!(t[4]["change"]["text"], "+100.0%");
        assert_eq!(t[5]["value_display"], "3.8K");
        assert_eq!(t[5]["change"], Value::Null);
        assert_eq!(t[5]["caption"], "All time");
        assert_eq!(t[5]["href"], "/payloads");
    }

    #[test]
    fn a_leg_that_failed_is_not_available_never_zero() {
        let t = tiles(None, None, None, None);
        assert!(t.iter().all(|t| t["value"].is_null() && t["value_display"].is_null()));
        // A range whose own read failed: its tiles are unavailable under its caption.
        let t = tiles(Some(&kpis()), None, Some(1), Some("Last 7 days"));
        assert!(t[0]["value"].is_null());
        assert_eq!(t[0]["caption"], "Last 7 days");
        assert_eq!(t[2]["value"], 7);
        assert_eq!(t[2]["caption"], "Last 24 hours");
    }

    #[test]
    fn a_range_moves_four_tiles() {
        let span = json!({"events": 9000, "previous_events": 9000, "buckets": [{"count": 4}], "unique_ips": 80, "unique_ips_capped": true, "logins": 2, "previous_logins": null, "claimed_names": 30, "previous_claimed_names": 60});
        let t = tiles(Some(&kpis()), Some(&span), Some(1), Some("Last 7 days"));
        assert_eq!(t[0]["value"], 9000);
        assert_eq!(t[0]["caption"], "Last 7 days");
        assert_eq!(t[0]["trend"], json!([4]));
        assert_eq!(t[1]["caption"], "Last 30 days (capped)");
        assert_eq!(t[3]["change"], Value::Null);
        assert_eq!((&t[4]["value"], &t[4]["caption"]), (&json!(30), &json!("RDP: Last 7 days")));
        assert_eq!(t[4]["change"]["text"], "-50.0%");
        assert_eq!(t[2]["caption"], "Last 24 hours");
    }

    #[test]
    fn the_timeline_keeps_the_chart_shape() {
        assert_eq!(timeline(&kpis())[0], json!({"time": "2026-12-11T00:00:00Z", "total": 3, "byProtocol": {"ssh": 2, "other": 1}}));
        assert_eq!(timeline(&json!({})), Value::Null);
    }

    #[test]
    fn recent_events_carry_their_cells() {
        let row = json!({"id": "e1", "time": "2026-12-11T08:05:09Z", "sensor": "cowrie", "src_ip": "", "country": "", "port": "22", "proto": "ssh", "detail": "", "pivots": {"ics_severity": "high"}});
        let r = event_row(&row, &TimeDisplay::absolute_utc());
        assert_eq!(r["time_display"], "08:05");
        assert_eq!(r["severity"], "high");
        assert_eq!(r["src_ip"], Value::Null);
        assert_eq!(r["port_display"], "22/ssh");
        assert_eq!(r["summary_display"], "—");
        assert_eq!(r["country_display"], "—");
    }

    #[test]
    fn the_heatmap_follows_the_selection_and_sums_each_row() {
        let d = json!({"heatmap": [
            {"sensor": "cowrie", "cells": [{"count": 2}, {"count": 3}]},
            {"sensor": "dionaea", "cells": [{"count": 1}]},
        ]});
        let now = Utc::now();
        let all = activity_answer(Some(&d), None, now);
        assert_eq!(all["offered"], json!(["cowrie", "dionaea"]));
        assert_eq!(all["rows"].as_array().unwrap().len(), 2);
        assert_eq!(all["options"][0], json!({"value": "cowrie", "count": 5}));
        let one = activity_answer(Some(&d), Some("dionaea,nope"), now);
        assert_eq!(one["selected"], json!(["dionaea"]));
        assert_eq!(one["rows"], json!([{"sensor": "dionaea", "cells": [1]}]));
        let none = activity_answer(Some(&d), Some(""), now);
        assert_eq!(none["rows"], json!([]));
        assert!(none["empty_text"].is_string());
        assert!(activity_answer(None, None, now)["rows"].is_null());
    }

    #[test]
    fn the_vector_picker_offers_recent_sensors_newest_first() {
        let catalog = json!({"sensors": [
            {"sensor": "cowrie", "events": 5, "last_seen": "2026-12-11T10:00:00Z"},
            {"sensor": "suricata", "events": 9, "last_seen": "2026-12-11T12:00:00Z"},
            {"sensor": "dionaea", "events": 3, "last_seen": "2026-12-11T11:00:00Z"},
            {"sensor": "old", "events": 1, "last_seen": "2026-11-01T00:00:00Z"},
            {"sensor": "silent", "events": 0, "last_seen": "2026-12-11T11:30:00Z"},
        ]});
        let start = DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z").unwrap().with_timezone(&Utc);
        assert_eq!(vector_sensors(&catalog, Some(start)), ["dionaea", "cowrie"]);
        assert_eq!(vector_sensors(&catalog, None), ["dionaea", "cowrie", "old"]);
    }

    #[test]
    fn vector_rows_say_their_share_and_links() {
        let q = PageQuery { since: Some("7d".into()), ..Default::default() };
        let rows = json!([{"key": "22", "count": 1000, "by_sensor": [{"sensor": "cowrie", "count": 999}, {"sensor": "dionaea", "count": 1}]}]);
        let picked = vec!["cowrie".to_string(), "dionaea".to_string()];
        let r = &vector_rows(&rows, "port", &picked, &q)[0];
        assert_eq!(r["count_display"], "1,000");
        assert_eq!(r["contributors_display"], "cowrie 99.9% · 1 more");
        assert_eq!(r["href"], "/events?sensor=cowrie,dionaea&port=22&range=7d");
        assert_eq!(r["by_sensor"][1]["share_display"], "0.1%");
        assert_eq!(r["by_sensor"][1]["href"], "/events?sensor=dionaea&port=22&range=7d");
        assert_eq!(share(1, 2000), "<0.1%");
        assert_eq!(share(1999, 2000), ">99.9%");
    }

    #[test]
    fn ranges_read_as_the_picker_names_them() {
        let t = TimeDisplay::absolute_utc();
        assert_eq!(range_label(&PageQuery::default(), &t), "Last 24 hours");
        assert_eq!(range_label(&PageQuery { since: Some("all".into()), ..Default::default() }, &t), "All time");
        let custom = PageQuery { from: Some("2026-12-01T00:00:00Z".into()), to: Some("2026-12-02T00:00:00Z".into()), ..Default::default() };
        assert_eq!(range_label(&custom, &t), "01 Dec, 00:00:00 UTC to 02 Dec, 00:00:00 UTC");
        assert!(custom.windowed());
        assert!(!PageQuery { since: Some("24h".into()), ..Default::default() }.windowed());
    }
}
