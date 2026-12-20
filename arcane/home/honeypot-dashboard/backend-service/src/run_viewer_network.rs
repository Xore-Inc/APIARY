//! `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/network/{tab}`
//! (apiary-dashboard#612, step 3): the run viewer's bottom panel, Network
//! section. One table per tab, written out as a display region:
//!
//! - `http`: the TLS-intercepting gateway's flows (`netgw.mitm.flows`, the
//!   mitm route) when the run has them, else the HTTP requests the IDS
//!   alerted on (one row per flow). Other runs keep no HTTP rows (dash#612
//!   capture need 2).
//! - `connections`: the guest's connections (`network_summary.connections`)
//!   with candidate images observed at the same endpoint, when available.
//! - `dns`: the names the guest resolved (`network_summary.dns_queries`).
//!   A name that is a canarytoken's hostname says whether and when that
//!   token fired (APIARY#4522), from the token store and the fire indices.
//! - `threats`: the IDS alerts: time from payload start, severity, class,
//!   signature, connection and protocol.
//!
//! `q` keeps the rows whose any cell contains it (any case); `important=true`
//! keeps the important ones: alerts of severity 1–2 (high, medium) and the
//! rows they touch (a connection to an alerted address, a name an alert
//! names). 100 rows a page. The answer also lists the run's capture files
//! (PCAP, the TLS key log) with their download links, or why there is none.

use std::collections::{BTreeSet, HashMap, HashSet};

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, TimeZone, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::display::count;
use crate::display_regions::{Column, Pager, Region, Row, Table};
use crate::run_records::encode;
use crate::run_viewer::{error, list, offset_text, payload_start, text, Failure};
use crate::trust::VerifiedActor;
use crate::AppState;

/// Rows a page.
pub const PAGE_SIZE: usize = 100;

/// The tabs of the Network section.
pub const TABS: [&str; 4] = ["http", "connections", "dns", "threats"];

#[derive(Deserialize, Default, Debug)]
pub struct NetworkQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub important: Option<bool>,
    #[serde(default)]
    pub page: Option<usize>,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/network/{tab}",
    summary = "The run viewer's Network section (apiary-dashboard#612, step 3): one tab's table (HTTP requests, connections, DNS requests, with whether and when a canarytoken hostname's token fired, or the IDS's network threats) written out as a display region, filtered by text and importance and paged, with the run's capture files (PCAP, TLS key log) and their links.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("tab" = inline(String), Path, description = "`http`, `connections`, `dns` or `threats`."),
        ("q" = inline(Option<String>), Query, description = "Keeps the rows that contain it in any cell (any case)."),
        ("important" = inline(Option<bool>), Query, description = "`true`: only alerts of severity high or medium and the rows they touch."),
        ("page" = inline(Option<usize>), Query, description = "Page number, from 1; 100 rows a page."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{tab, label, count, count_text, source, region: {id, title, description, empty, tables: [{id, caption, columns, rows, note, empty}], pager: {param, page, pages, size, total, range_text}}, captures: [{id, label, href, enabled, reason, size}]}`. Every row carries `important` beside its cells.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, no sandbox analyzer of that id in it, or no such tab.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn network(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id, tab)): Path<(String, String, String)>,
    Query(q): Query<NetworkQuery>,
) -> Result<Json<Value>, Failure> {
    if !TABS.contains(&tab.as_str()) {
        return Err(error(StatusCode::NOT_FOUND, format!("no network tab {tab}")));
    }
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (_run, child, record) = crate::run_viewer::load(&state, &headers, verified, &id, &analyzer_id).await?;
    let artifacts = if child.job.is_empty() {
        Vec::new()
    } else {
        crate::artifacts::sandbox_rows(&state.es, &child.job).await.map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
    };
    let empty = Value::Null;
    let notice = match (child.job.is_empty(), record.is_some()) {
        (true, _) => "This analyzer has not started a sandbox job yet.",
        (false, false) => "The sandbox has not stored this job's record yet: it is written when the job ends.",
        (false, true) => "",
    };
    let sandbox = record.as_ref().unwrap_or(&empty);
    let canaries = if tab == "dns" { canary_notes(&state, sandbox).await } else { HashMap::new() };
    Ok(Json(answer_with(&tab, sandbox, &q, &child.job, &artifacts, notice, &canaries)))
}

/// APIARY#4522: what the canarytoken stores say about one resolved name.
pub(crate) struct CanaryNote {
    text: String,
    fired: bool,
}

/// The token id a canarytoken hostname starts with (`<token>.<domain>`):
/// upstream's ids are 16-40 lowercase letters and digits with a digit.
fn token_label(name: &str) -> Option<String> {
    let (label, rest) = name.split_once('.')?;
    let label = label.to_ascii_lowercase();
    let shaped = (16..=40).contains(&label.len())
        && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && label.bytes().any(|b| b.is_ascii_digit());
    (shaped && !rest.is_empty()).then_some(label)
}

/// The resolved names that are canarytoken hostnames, each with whether and
/// when its token fired (benchmark fires in `canary-selftest-v1-*`, real ones
/// in `honeypot-v2-*`). A store that cannot be read leaves the column out
/// rather than failing the tab.
async fn canary_notes(state: &AppState, sandbox: &Value) -> HashMap<String, CanaryNote> {
    let mut by_label: HashMap<String, Vec<String>> = HashMap::new();
    for name in list(&sandbox["network_summary"], "dns_queries").iter().filter_map(Value::as_str) {
        if let Some(label) = token_label(name) {
            by_label.entry(label).or_default().push(name.to_ascii_lowercase());
        }
    }
    if by_label.is_empty() {
        return HashMap::new();
    }
    let labels: Vec<&String> = by_label.keys().collect();
    let tokens = state
        .es
        .search_index(
            &["dashboard-canarytokens-v1"],
            json!({"size": labels.len(), "_source": ["id", "self_test", "token_type"], "query": {"terms": {"id": labels}}}),
        )
        .await;
    let fires = state
        .es
        .search_index(
            &[crate::canarytokens::SELF_TEST_INDEX_PATTERN, "honeypot-v2-*"],
            json!({
                "size": 0,
                "query": {"bool": {"filter": [{"terms": {"honeypot.token": labels}}]}},
                "aggs": {"token": {"terms": {"field": "honeypot.token", "size": labels.len()}, "aggs": {"first": {"min": {"field": "@timestamp"}}}}},
            }),
        )
        .await;
    let (tokens, fires) = match (tokens, fires) {
        (Ok(tokens), Ok(fires)) => (tokens, fires),
        (Err(err), _) | (_, Err(err)) => {
            tracing::warn!(error = %err, "run viewer: the canarytoken stores could not be read; the DNS tab goes without its canarytoken column");
            return HashMap::new();
        }
    };
    let known: HashMap<String, &Value> = tokens["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|hit| (text(&hit["_source"], "id").to_ascii_lowercase(), &hit["_source"]))
        .collect();
    let fired: HashMap<String, (u64, String)> = fires["aggregations"]["token"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|bucket| {
            let first = bucket["first"]["value_as_string"].as_str().unwrap_or_default().to_string();
            (text(bucket, "key").to_ascii_lowercase(), (bucket["doc_count"].as_u64().unwrap_or(0), first))
        })
        .collect();
    let mut notes = HashMap::new();
    for (label, names) in by_label {
        let token = known.get(&label);
        let fire = fired.get(&label);
        if token.is_none() && fire.is_none() {
            continue;
        }
        let kind = match token {
            Some(record) if record["self_test"].as_bool() == Some(true) => format!("Benchmark {} token", text(record, "token_type")),
            Some(record) => format!("Canarytoken ({})", text(record, "token_type")),
            None => "Canarytoken".to_string(),
        };
        let text = match fire {
            Some((n, first)) => format!("{kind}: fired {}, first at {first}", count_times(*n)),
            None => format!("{kind}: no fire recorded"),
        };
        for name in names {
            notes.insert(name, CanaryNote { text: text.clone(), fired: fire.is_some() });
        }
    }
    notes
}

fn count_times(n: u64) -> String {
    if n == 1 { "once".to_string() } else { format!("{n} times") }
}

/// One row before it is written into the table.
pub(crate) struct Line {
    pub cells: Vec<(&'static str, String)>,
    pub important: bool,
}

/// What a tab holds for one record: its columns, rows, where they come from
/// and what the table says when it has none.
struct Sheet {
    label: &'static str,
    columns: Vec<Column>,
    lines: Vec<Line>,
    source: &'static str,
    description: String,
    empty: &'static str,
}

fn epoch_iso(seconds: f64) -> String {
    Utc.timestamp_millis_opt((seconds * 1000.0) as i64).single().map(|at: DateTime<Utc>| at.to_rfc3339()).unwrap_or_default()
}

/// Alerts of severity 1–2 (high, medium).
fn serious(alert: &Value) -> bool {
    alert["alert"]["severity"].as_u64().is_some_and(|s| s <= 2)
}

fn severity_label(severity: u64) -> &'static str {
    match severity {
        1 => "High",
        2 => "Medium",
        3 => "Low",
        _ => "Info",
    }
}

/// The addresses and names the serious alerts touch.
fn alerted(sandbox: &Value) -> (HashSet<String>, HashSet<String>) {
    let mut addresses = HashSet::new();
    let mut names = HashSet::new();
    for alert in list(&sandbox["ids"], "alerts").iter().filter(|a| serious(a)) {
        for side in ["dest_ip", "src_ip"] {
            let ip = text(alert, side);
            if !ip.is_empty() {
                addresses.insert(ip.to_string());
            }
        }
        for name in [text(&alert["http"], "hostname"), text(&alert["tls"], "sni")] {
            if !name.is_empty() {
                names.insert(name.to_ascii_lowercase());
            }
        }
        for query in list(&alert["dns"], "query") {
            let name = text(query, "rrname");
            if !name.is_empty() {
                names.insert(name.to_ascii_lowercase());
            }
        }
        let name = text(&alert["dns"], "rrname");
        if !name.is_empty() {
            names.insert(name.to_ascii_lowercase());
        }
    }
    (addresses, names)
}

fn host_of(address: &str) -> &str {
    address.rsplit_once(':').map(|(host, _)| host.trim_matches(['[', ']'])).unwrap_or(address)
}

/// The gateway's HTTP flows the HTTP tab lists (the mitm route), in order.
pub(crate) fn mitm_http_flows(sandbox: &Value) -> Vec<&Value> {
    list(&sandbox["netgw"]["mitm"], "flows").iter().filter(|f| text(f, "kind") == "http").collect()
}

/// The IDS alerts with an HTTP record the HTTP tab lists without the mitm
/// route, one per flow, in order.
pub(crate) fn ids_http_alerts(sandbox: &Value) -> Vec<&Value> {
    let mut seen = HashSet::new();
    list(&sandbox["ids"], "alerts").iter().filter(|alert| alert["http"].is_object()).filter(|alert| seen.insert(alert["flow_id"].as_u64().unwrap_or(0))).collect()
}

/// The IDS alerts in the Network threats tab's order (by time).
pub(crate) fn sorted_alerts(sandbox: &Value) -> Vec<&Value> {
    let mut alerts: Vec<&Value> = list(&sandbox["ids"], "alerts").iter().collect();
    alerts.sort_by(|a, b| text(a, "timestamp").cmp(text(b, "timestamp")));
    alerts
}

pub(crate) fn severity_text(severity: u64) -> &'static str {
    severity_label(severity)
}

fn http(sandbox: &Value, t0: Option<DateTime<Utc>>) -> Sheet {
    let (addresses, names) = alerted(sandbox);
    let columns = vec![
        Column::narrow("time", "Time"),
        Column::narrow("method", "Method"),
        Column::code("url", "URL"),
        Column::number("status", "Status"),
        Column::text("content_type", "Content type"),
        Column::code("server", "Server"),
    ];
    let flows = mitm_http_flows(sandbox);
    if !flows.is_empty() {
        let lines = flows
            .iter()
            .map(|flow| {
                let at = flow["ts_start"].as_f64().map(epoch_iso).unwrap_or_default();
                let status = flow["status"].as_u64().unwrap_or(0);
                let important = names.contains(&text(flow, "host").to_ascii_lowercase()) || addresses.contains(host_of(text(flow, "server_addr")));
                Line {
                    cells: vec![
                        ("time", offset_text(t0, &at)),
                        ("method", text(flow, "method").to_string()),
                        ("url", text(flow, "url").to_string()),
                        ("status", if status == 0 { text(flow, "error").to_string() } else { status.to_string() }),
                        ("content_type", text(flow, "content_type").to_string()),
                        ("server", text(flow, "server_addr").to_string()),
                    ],
                    important,
                }
            })
            .collect();
        let total = sandbox["netgw"]["mitm"]["flow_count"].as_u64().unwrap_or(flows.len() as u64);
        let description = if total as usize > flows.len() {
            format!("Every HTTP(S) request the gateway decrypted; the record keeps the first {} of {}.", count(flows.len() as u64), count(total))
        } else {
            "Every HTTP(S) request the gateway decrypted (the TLS-intercepting route).".to_string()
        };
        return Sheet { label: "HTTP requests", columns, lines, source: "mitm", description, empty: "" };
    }
    let lines = ids_http_alerts(sandbox)
        .into_iter()
        .map(|alert| {
            let h = &alert["http"];
            Line {
                cells: vec![
                    ("time", offset_text(t0, text(alert, "timestamp"))),
                    ("method", text(h, "http_method").to_string()),
                    ("url", format!("{}{}", text(h, "hostname"), text(h, "url"))),
                    ("status", h["status"].as_u64().map(|s| s.to_string()).unwrap_or_default()),
                    ("content_type", text(h, "http_content_type").to_string()),
                    ("server", format!("{}:{}", text(alert, "dest_ip"), alert["dest_port"].as_u64().unwrap_or(0))),
                ],
                important: serious(alert),
            }
        })
        .collect();
    Sheet {
        label: "HTTP requests",
        columns,
        lines,
        source: "ids",
        description: "The HTTP requests the IDS alerted on, one per connection. All requests are kept only for runs on the TLS-intercepting route (dash#612 capture need 2).".into(),
        empty: "The IDS alerted on no HTTP request, and this run's route keeps no request log.",
    }
}

/// The guest records image names, not process identities. A matching
/// protocol and destination can associate an image with an endpoint only,
/// even when there is just one name and the capture has just one stream.
#[derive(Default)]
pub(crate) struct EndpointImages<'a> {
    by_endpoint: HashMap<(String, &'a str), BTreeSet<&'a str>>,
}

impl<'a> EndpointImages<'a> {
    pub(crate) fn from_record(sandbox: &'a Value) -> Self {
        let mut images = Self::default();
        for line in list(&sandbox["network_summary"], "events").iter().filter_map(Value::as_str) {
            // Read from the right because an image name can contain spaces.
            let mut parts = line.rsplitn(3, ' ');
            if let (Some(dst), Some(proto), Some(image)) = (parts.next(), parts.next(), parts.next()) {
                let image = image.trim();
                if !image.is_empty() && !proto.is_empty() && !dst.is_empty() {
                    images.by_endpoint.entry((proto.to_ascii_lowercase(), dst)).or_default().insert(image);
                }
            }
        }
        images
    }

    pub(crate) fn describe(&self, conn: &Value) -> String {
        let key = (text(conn, "proto").to_ascii_lowercase(), text(conn, "dst"));
        let Some(names) = self.by_endpoint.get(&key) else {
            return "Unavailable".into();
        };
        let label = if names.len() == 1 { "Endpoint only" } else { "Multiple endpoint candidates" };
        format!("{label}: {}", names.iter().copied().collect::<Vec<_>>().join(", "))
    }
}

fn connections(sandbox: &Value) -> Sheet {
    let (addresses, _) = alerted(sandbox);
    let images = EndpointImages::from_record(sandbox);
    let lines = list(&sandbox["network_summary"], "connections")
        .iter()
        .map(|c| {
            let dst = text(c, "dst");
            let proto = text(c, "proto");
            Line {
                cells: vec![
                    ("proto", proto.to_ascii_uppercase()),
                    ("dst", dst.to_string()),
                    ("packets", count(c["packets"].as_u64().unwrap_or(0))),
                    ("process", images.describe(c)),
                ],
                important: addresses.contains(host_of(dst)),
            }
        })
        .collect();
    Sheet {
        label: "Connections",
        columns: vec![
            Column::narrow("proto", "Protocol"),
            Column::code("dst", "Destination"),
            Column::number("packets", "Packets"),
            Column::code("process", "Process attribution"),
        ],
        lines,
        source: "network_summary",
        description: "The guest reported these images for each protocol and destination. The capture has no process ID linking a connection to an image. Several processes may share one name.".into(),
        empty: "The guest made no connection the capture recorded.",
    }
}

fn dns(sandbox: &Value, canaries: &HashMap<String, CanaryNote>) -> Sheet {
    let (_, names) = alerted(sandbox);
    let lines = list(&sandbox["network_summary"], "dns_queries")
        .iter()
        .filter_map(Value::as_str)
        .map(|name| {
            let lower = name.to_ascii_lowercase();
            let mut cells = vec![("name", name.to_string())];
            let note = canaries.get(&lower);
            if !canaries.is_empty() {
                cells.push(("canarytoken", note.map(|n| n.text.clone()).unwrap_or_default()));
            }
            Line { cells, important: names.contains(&lower) || note.is_some_and(|n| n.fired) }
        })
        .collect();
    let mut columns = vec![Column::code("name", "Name")];
    let mut description = "The names the guest resolved. Answers and times are not captured per query yet (dash#612 capture need 1).".to_string();
    if !canaries.is_empty() {
        columns.push(Column::text("canarytoken", "Canarytoken"));
        description.push_str(" A canarytoken's hostname says whether and when its token fired, at any time (APIARY#4522).");
    }
    Sheet {
        label: "DNS requests",
        columns,
        lines,
        source: "network_summary",
        description,
        empty: "The guest resolved no name.",
    }
}

fn threats(sandbox: &Value, t0: Option<DateTime<Utc>>) -> Sheet {
    let ids = &sandbox["ids"];
    let alerts = sorted_alerts(sandbox);
    let lines = alerts
        .iter()
        .map(|alert| {
            let severity = alert["alert"]["severity"].as_u64().unwrap_or(4);
            let proto = if text(alert, "app_proto").is_empty() || text(alert, "app_proto") == "failed" {
                text(alert, "proto").to_string()
            } else {
                format!("{} / {}", text(alert, "proto"), text(alert, "app_proto"))
            };
            Line {
                cells: vec![
                    ("time", offset_text(t0, text(alert, "timestamp"))),
                    ("severity", severity_label(severity).to_string()),
                    ("class", text(&alert["alert"], "category").to_string()),
                    ("signature", text(&alert["alert"], "signature").to_string()),
                    (
                        "connection",
                        format!(
                            "{}:{} → {}:{}",
                            text(alert, "src_ip"),
                            alert["src_port"].as_u64().unwrap_or(0),
                            text(alert, "dest_ip"),
                            alert["dest_port"].as_u64().unwrap_or(0)
                        ),
                    ),
                    ("proto", proto),
                ],
                important: severity <= 2,
            }
        })
        .collect();
    let total = ids["alerts_total"].as_u64().unwrap_or(alerts.len() as u64);
    let engine = text(ids, "engine");
    let ruleset = text(&ids["ruleset"], "name");
    let mut description = if engine.is_empty() { "The IDS alerts for this run.".to_string() } else { format!("The {engine} alerts for this run.") };
    if !ruleset.is_empty() {
        description.push_str(&format!(" Ruleset: {ruleset}."));
    }
    if total as usize > alerts.len() {
        description.push_str(&format!(" The record keeps {} of {} alerts.", count(alerts.len() as u64), count(total)));
    }
    Sheet {
        label: "Network threats",
        columns: vec![
            Column::narrow("time", "Time"),
            Column::narrow("severity", "Severity"),
            Column::text("class", "Class"),
            Column::text("signature", "Signature"),
            Column::code("connection", "Connection"),
            Column::narrow("proto", "Protocol"),
        ],
        lines,
        source: "ids",
        description,
        empty: if text(ids, "status").is_empty() { "The IDS did not run for this job." } else { "The IDS raised no alert for this run." },
    }
}

fn sheet(tab: &str, sandbox: &Value, canaries: &HashMap<String, CanaryNote>) -> Sheet {
    let t0 = payload_start(sandbox);
    match tab {
        "http" => http(sandbox, t0),
        "connections" => connections(sandbox),
        "dns" => dns(sandbox, canaries),
        _ => threats(sandbox, t0),
    }
}

/// How many rows a tab has, for the shell's counts (`run_viewer`), so the
/// tab title and the table agree.
pub fn tab_count(tab: &str, sandbox: &Value) -> usize {
    match tab {
        "http" => {
            let flows = list(&sandbox["netgw"]["mitm"], "flows").len();
            if flows > 0 {
                sandbox["netgw"]["mitm"]["flow_count"].as_u64().map(|n| n as usize).unwrap_or(flows)
            } else {
                http(sandbox, None).lines.len()
            }
        }
        "threats" => sandbox["ids"]["alerts_total"].as_u64().map(|n| n as usize).unwrap_or_else(|| list(&sandbox["ids"], "alerts").len()),
        "connections" => list(&sandbox["network_summary"], "connections").len(),
        other => sheet(other, sandbox, &HashMap::new()).lines.len(),
    }
}

/// The run's capture files: the PCAPs and the TLS key log, with their
/// links, and the per-process PCAP that is not captured yet.
fn captures(job: &str, artifacts: &[Value]) -> Vec<Value> {
    let find = |kind: &str| artifacts.iter().find(|row| text(row, "kind") == kind);
    let link = |id: &str, label: &str, kind: &str, missing: &str| match find(kind) {
        Some(row) => json!({
            "id": id,
            "label": label,
            "href": format!("/api/artifact/sandbox/{}/{}", encode(job), encode(text(row, "filename"))),
            "enabled": true,
            "reason": "",
            "size": row["size_bytes"].as_u64().map(crate::display::bytes).unwrap_or_default(),
        }),
        None => json!({"id": id, "label": label, "href": null, "enabled": false, "reason": missing, "size": ""}),
    };
    vec![
        link("host_pcap", "PCAP: full capture (host side)", "host_pcap", "The run exported no host-side capture."),
        link("guest_pcap", "PCAP: guest interface", "guest_pcap", "The run exported no guest-interface capture."),
        json!({"id": "process_pcap", "label": "PCAP: the run's processes only", "href": null, "enabled": false, "reason": "Needs connections with their PID (dash#612 capture need 1).", "size": ""}),
        link("ssl_keys", "TLS key log", "ssl_keys", "No TLS key was written in this run: it did not intercept TLS, and the sample's TLS (Windows' own schannel does not honour SSLKEYLOGFILE) logged none."),
    ]
}

/// A table of `lines` as a display region, filtered by `q` (any cell
/// contains it, any case) and `important`, and paged (`PAGE_SIZE` rows).
/// Each row carries `important` beside its cells. The Files and Debug
/// sections (`run_viewer_records`) answer in the same shape.
#[allow(clippy::too_many_arguments)]
pub(crate) fn paged_region(
    region_id: &'static str,
    table_id: &str,
    label: &str,
    description: String,
    columns: Vec<Column>,
    lines: Vec<Line>,
    empty: &str,
    q: &NetworkQuery,
    notice: &str,
) -> Region {
    let needle = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_lowercase);
    let only_important = q.important.unwrap_or(false);
    let all = lines.len();
    // Each row keeps its place in the whole table: its id and its `detail`
    // cell (the row a detail dialog asks for, step 3) stay the same under a
    // filter.
    let kept: Vec<(usize, Line)> = lines
        .into_iter()
        .enumerate()
        .filter(|(_, line)| !only_important || line.important)
        .filter(|(_, line)| needle.as_ref().is_none_or(|n| line.cells.iter().any(|(_, cell)| cell.to_lowercase().contains(n))))
        .collect();
    let total = kept.len();
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page = q.page.unwrap_or(1).clamp(1, pages);
    let rows: Vec<Row> = kept
        .into_iter()
        .skip((page - 1) * PAGE_SIZE)
        .take(PAGE_SIZE)
        .map(|(i, line)| {
            let mut row = Row::new(format!("{table_id}-{i}"), line.cells);
            row.cells.insert("important".into(), Value::String(if line.important { "yes".into() } else { String::new() }));
            row.cells.insert("detail".into(), Value::String(i.to_string()));
            row
        })
        .collect();
    let filtering = needle.is_some() || only_important;
    let first = (page - 1) * PAGE_SIZE + 1;
    let range_text = if total == 0 {
        String::new()
    } else {
        format!("{first}–{} of {} rows", (first + rows.len()).saturating_sub(1), count(total as u64))
    };
    let table_empty = if filtering && all > 0 { "No row matches the filter." } else { empty };
    let mut region = Region::new(region_id, label).description(description);
    if !notice.is_empty() {
        region.empty = notice.to_string();
    }
    region.tables.push(Table::new(table_id, "", columns, rows).empty(table_empty));
    region.pager = Some(Pager { param: "page", page, pages, size: PAGE_SIZE, total, range_text });
    region
}

/// The answer for one record. Pure.
#[cfg(test)]
fn answer(tab: &str, sandbox: &Value, q: &NetworkQuery, job: &str, artifacts: &[Value], notice: &str) -> Value {
    answer_with(tab, sandbox, q, job, artifacts, notice, &HashMap::new())
}

fn answer_with(
    tab: &str,
    sandbox: &Value,
    q: &NetworkQuery,
    job: &str,
    artifacts: &[Value],
    notice: &str,
    canaries: &HashMap<String, CanaryNote>,
) -> Value {
    let Sheet { label, columns, lines, source, description, empty } = sheet(tab, sandbox, canaries);
    let region = paged_region("network", tab, label, description, columns, lines, empty, q, notice);
    let n = tab_count(tab, sandbox);
    json!({
        "tab": tab,
        "label": label,
        "count": n,
        "count_text": count(n as u64),
        "source": source,
        "region": region,
        "captures": captures(job, artifacts),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Value {
        json!({
            "started_at": "2026-12-11T02:54:00Z",
            "process_tree": [{"pid": 1, "origin": "sample", "started_at": "2026-12-11T02:54:20Z"}],
            "network_summary": {
                "connections": [{"dst": "10.10.10.1:443", "packets": 1104, "proto": "tcp"}, {"dst": "203.0.113.9:80", "packets": 12, "proto": "tcp"}],
                "events": ["MpDefenderCoreService.exe tcp 10.10.10.1:443"],
                "dns_queries": ["www.msftconnecttest.com", "evil.example"]
            },
            "ids": {"status": "ok", "engine": "suricata", "alerts_total": 3, "alerts": [
                {"timestamp": "2026-12-11T02:54:21.500000+0000", "flow_id": 7, "src_ip": "10.10.10.2", "src_port": 49669, "dest_ip": "203.0.113.9", "dest_port": 80, "proto": "TCP", "app_proto": "http",
                 "alert": {"severity": 2, "category": "Potentially Bad Traffic", "signature": "ET POLICY bad"},
                 "http": {"hostname": "evil.example", "url": "/x", "http_method": "GET", "status": 200, "http_content_type": "text/html"}},
                {"timestamp": "2026-12-11T02:54:19+0000", "flow_id": 7, "src_ip": "10.10.10.2", "src_port": 49669, "dest_ip": "203.0.113.9", "dest_port": 80, "proto": "TCP", "app_proto": "http",
                 "alert": {"severity": 3, "category": "Misc activity", "signature": "ET INFO seen"},
                 "http": {"hostname": "evil.example", "url": "/x", "http_method": "GET", "status": 200}}
            ]}
        })
    }

    #[test]
    fn a_canarytoken_hostname_is_named_by_its_token_id() {
        assert_eq!(token_label("chyn3soupq4024rmw8pdfbqm9.canary.example").as_deref(), Some("chyn3soupq4024rmw8pdfbqm9"));
        assert_eq!(token_label("CHYN3SOUPQ4024RMW8PDFBQM9.canary.example").as_deref(), Some("chyn3soupq4024rmw8pdfbqm9"));
        assert!(token_label("www.msftconnecttest.com").is_none());
        assert!(token_label("chyn3soupq4024rmw8pdfbqm9").is_none());
        assert!(token_label("averylonglabelwithoutdigits.example").is_none());
    }

    #[test]
    fn a_fired_canarytoken_name_says_so_and_is_important() {
        let mut r = record();
        r["network_summary"]["dns_queries"] = json!(["www.msftconnecttest.com", "chyn3soupq4024rmw8pdfbqm9.canary.example"]);
        let mut canaries = HashMap::new();
        canaries.insert(
            "chyn3soupq4024rmw8pdfbqm9.canary.example".to_string(),
            CanaryNote { text: "Benchmark ms_word token: fired once, first at 2026-12-14T05:20:37.000Z".into(), fired: true },
        );
        let a = answer_with("dns", &r, &q(None, Some(true), None), "", &[], "", &canaries);
        let rows = a["region"]["tables"][0]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0]["cells"].to_string().contains("fired once"));
        let columns = a["region"]["tables"][0]["columns"].to_string();
        assert!(columns.contains("Canarytoken"));
        let plain = answer("dns", &r, &q(None, None, None), "", &[], "");
        assert!(!plain["region"]["tables"][0]["columns"].to_string().contains("Canarytoken"));
    }

    fn q(text: Option<&str>, important: Option<bool>, page: Option<usize>) -> NetworkQuery {
        NetworkQuery { q: text.map(str::to_string), important, page }
    }

    fn cells(answer: &Value, column: &str) -> Vec<String> {
        answer["region"]["tables"][0]["rows"].as_array().unwrap().iter().map(|r| r["cells"][column].as_str().unwrap().to_string()).collect()
    }

    #[test]
    fn threats_are_written_out_in_time_order_with_offsets() {
        let a = answer("threats", &record(), &q(None, None, None), "job-1", &[], "");
        assert_eq!(cells(&a, "time"), ["BEFORE", "+1,500 ms"]);
        assert_eq!(cells(&a, "severity"), ["Low", "Medium"]);
        assert_eq!(cells(&a, "connection")[1], "10.10.10.2:49669 → 203.0.113.9:80");
        assert_eq!(cells(&a, "proto")[1], "TCP / http");
        assert_eq!(cells(&a, "important"), ["", "yes"]);
        assert_eq!(a["count"], 3);
        assert_eq!(a["region"]["pager"]["range_text"], "1–2 of 2 rows");
        assert!(a["region"]["description"].as_str().unwrap().contains("keeps 2 of 3"));
        let important = answer("threats", &record(), &q(None, Some(true), None), "job-1", &[], "");
        assert_eq!(cells(&important, "signature"), ["ET POLICY bad"]);
    }

    #[test]
    fn endpoint_candidates_are_order_independent_and_filters_keep_the_original_row() {
        let mut r = record();
        r["network_summary"]["events"] = json!([
            "Reader App.exe tcp 203.0.113.9:80",
            "Editor.exe TCP 203.0.113.9:80",
            "Reader App.exe tcp 203.0.113.9:80",
            "other.exe udp 203.0.113.9:80",
            "other.exe tcp 203.0.113.9:8080"
        ]);
        let expected = "Multiple endpoint candidates: Editor.exe, Reader App.exe";
        let all = answer("connections", &r, &q(None, None, None), "", &[], "");
        assert_eq!(cells(&all, "process"), ["Unavailable", expected]);
        assert_eq!(all["count"], 2);
        r["network_summary"]["events"].as_array_mut().unwrap().reverse();
        assert_eq!(answer("connections", &r, &q(None, None, None), "", &[], ""), all);
        for term in ["reader app", "EDITOR"] {
            let found = answer("connections", &r, &q(Some(term), Some(true), None), "", &[], "");
            assert_eq!(found["region"]["pager"]["total"], 1);
            assert_eq!(cells(&found, "detail"), ["1"]);
            assert_eq!(cells(&found, "process"), [expected]);
            assert_eq!(cells(&found, "packets"), ["12"]);
        }
    }

    #[test]
    fn a_repeated_image_is_not_an_exact_process_even_with_a_process_tree() {
        let mut r = record();
        r["process_tree"] = json!([{"pid":1,"image":"Reader.exe"},{"pid":2,"image":"Reader.exe"}]);
        r["network_summary"]["events"] = json!([
            "Reader.exe tcp 10.10.10.1:443", "Reader.exe tcp 10.10.10.1:443",
            " tcp 203.0.113.9:80", null, "incomplete"
        ]);
        let read = |s: &Value| answer("connections", s, &q(None, None, None), "", &[], "");
        assert_eq!(cells(&read(&r), "process"), ["Endpoint only: Reader.exe", "Unavailable"]);
        r["network_summary"].as_object_mut().unwrap().remove("events");
        assert_eq!(cells(&read(&r), "process"), ["Unavailable", "Unavailable"]);
    }

    #[test]
    fn connections_show_the_endpoint_image_and_flag_alerted_addresses() {
        let a = answer("connections", &record(), &q(None, None, None), "", &[], "");
        assert_eq!(cells(&a, "process"), ["Endpoint only: MpDefenderCoreService.exe", "Unavailable"]);
        assert_eq!(cells(&a, "proto"), ["TCP", "TCP"]);
        assert_eq!(cells(&a, "packets"), ["1,104", "12"]);
        assert_eq!(cells(&a, "important"), ["", "yes"]);
        let found = answer("connections", &record(), &q(Some("DEFENDER"), None, None), "", &[], "");
        assert_eq!(cells(&found, "dst"), ["10.10.10.1:443"]);
        let none = answer("connections", &record(), &q(Some("nothing"), None, None), "", &[], "");
        assert_eq!(none["region"]["tables"][0]["empty"], "No row matches the filter.");
    }

    #[test]
    fn dns_flags_the_names_an_alert_names() {
        let a = answer("dns", &record(), &q(None, Some(true), None), "", &[], "");
        assert_eq!(cells(&a, "name"), ["evil.example"]);
        assert_eq!(a["count"], 2);
    }

    #[test]
    fn http_uses_the_gateway_flows_else_the_alerted_requests() {
        let a = answer("http", &record(), &q(None, None, None), "", &[], "");
        assert_eq!(a["source"], "ids");
        assert_eq!(cells(&a, "url"), ["evil.example/x"]);
        assert_eq!(a["count"], 1);
        let mut mitm = record();
        mitm["netgw"] = json!({"mitm": {"flow_count": 5, "flows": [
            {"kind": "http", "ts_start": 1796957662.0, "method": "GET", "url": "https://evil.example/a", "host": "evil.example", "status": 0, "error": "connection reset", "server_addr": "203.0.113.9:443", "content_type": ""},
            {"kind": "tls_failed_client", "ts_start": 1796957663.0}
        ]}});
        let b = answer("http", &mitm, &q(None, None, None), "", &[], "");
        assert_eq!(b["source"], "mitm");
        assert_eq!(cells(&b, "status"), ["connection reset"]);
        assert_eq!(cells(&b, "important"), ["yes"]);
        assert_eq!(b["count"], 5);
        assert!(b["region"]["description"].as_str().unwrap().contains("first 1 of 5"));
    }

    #[test]
    fn captures_link_the_exported_files_and_say_what_is_missing() {
        let artifacts = vec![json!({"filename": "job 1.host.pcap", "kind": "host_pcap", "size_bytes": 2048})];
        let a = answer("dns", &record(), &q(None, None, None), "job 1", &artifacts, "");
        let captures = a["captures"].as_array().unwrap();
        assert_eq!(captures[0]["href"], "/api/artifact/sandbox/job%201/job%201.host.pcap");
        assert_eq!(captures[0]["size"], "2.0 KB");
        assert_eq!(captures[1]["enabled"], false);
        assert_eq!(captures[2]["enabled"], false);
        assert_eq!(captures[3]["reason"], "No TLS key was written in this run: it did not intercept TLS, and the sample's TLS (Windows' own schannel does not honour SSLKEYLOGFILE) logged none.");
    }

    #[test]
    fn pages_cut_at_one_hundred_rows() {
        let mut r = record();
        r["network_summary"]["dns_queries"] = json!((0..250).map(|i| format!("n{i}.example")).collect::<Vec<_>>());
        let a = answer("dns", &r, &q(None, None, Some(3)), "", &[], "");
        assert_eq!(a["region"]["pager"]["page"], 3);
        assert_eq!(a["region"]["pager"]["pages"], 3);
        assert_eq!(a["region"]["pager"]["range_text"], "201–250 of 250 rows");
        assert_eq!(cells(&a, "name")[0], "n200.example");
    }
}
