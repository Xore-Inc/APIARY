//! `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/network/{tab}/{row}`
//! (apiary-dashboard#612, steps 3a, 3b and 3d): the detail dialog of one
//! row of the run viewer's Network section, every value written out.
//!
//! - `threats/{row}`, **Threat details**: the IDS alert with its class badge,
//!   signature, `src ⇄ dst`, time from payload start, SID and rev, protocols,
//!   the separate addresses and ports, the flow's packet and byte counts, the
//!   rule's metadata, the rule text (not exported yet, capture need 31), and
//!   the connection whose stream it opens.
//! - `http/{row}`, **Request details**: the request (URL, protocol, method,
//!   every header, body) and the response (status, every header, body) of a
//!   flow the TLS-intercepting gateway kept, or the fields the IDS logged for
//!   an alerted request on other routes.
//! - `connections/{row}`, **Network stream**: the connection's kept bytes
//!   (`<job>.stream-<conn>.jsonl`) as Send/Recv chunks, each as a hex dump
//!   (offset, hex, ASCII) and as text, paged by chunk; with several kept
//!   streams to the same destination, "N of M". The TLS fingerprints are not
//!   computed yet; Linux runs keep no streams yet (APIARY#4568).
//!
//! `row` is the row's `detail` cell (its place in the whole, unfiltered
//! table).

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use base64::Engine;
use chrono::{DateTime, TimeZone, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::display::{bytes, count};
use crate::run_viewer::{error, list, offset_text, payload_start, text, Failure};
use crate::run_viewer_network::{ids_http_alerts, mitm_http_flows, severity_text, sorted_alerts, EndpointImages};
use crate::trust::VerifiedActor;
use crate::AppState;

/// Chunks a page of the Network stream dialog.
pub const CHUNKS_PER_PAGE: usize = 10;
/// Bytes of one chunk written out as hex and text; the rest is counted.
pub const CHUNK_BYTES: usize = 4096;
/// Bytes of a body preview.
pub const BODY_BYTES: usize = 4096;

#[derive(Deserialize, Default, Debug)]
pub struct RowQuery {
    /// Which of the kept streams to the connection's destination (from 1).
    #[serde(default)]
    pub stream: Option<usize>,
    /// The chunk page (from 1); `all=true` shows every chunk.
    #[serde(default)]
    pub page: Option<usize>,
    #[serde(default)]
    pub all: Option<bool>,
}

fn fact(label: &str, value: impl Into<String>, code: bool) -> Value {
    json!({"label": label, "value": value.into(), "code": code})
}

fn epoch_iso(seconds: f64) -> String {
    Utc.timestamp_millis_opt((seconds * 1000.0) as i64).single().map(|at: DateTime<Utc>| at.to_rfc3339()).unwrap_or_default()
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default()
}

/// A body as the dialog shows it: text when it is printable UTF-8, else a
/// hex dump; at most `BODY_BYTES`.
fn body_view(raw: &[u8], size: u64, truncated: bool) -> Value {
    if raw.is_empty() && size == 0 {
        return json!({"state": "none", "render": "text", "text": "", "lines": [], "size_text": "", "note": "No body."});
    }
    let shown = &raw[..raw.len().min(BODY_BYTES)];
    let cut = truncated || raw.len() > shown.len() || (size as usize) > shown.len();
    let note = if cut { format!("The first {} of {}.", bytes(shown.len() as u64), bytes(size.max(raw.len() as u64))) } else { String::new() };
    match std::str::from_utf8(shown) {
        Ok(s) if s.chars().all(|c| !c.is_control() || c.is_whitespace()) => {
            json!({"state": "ok", "render": "text", "text": s, "lines": [], "size_text": bytes(size.max(raw.len() as u64)), "note": note})
        }
        _ => json!({"state": "ok", "render": "hex", "text": printable(shown), "lines": hex_lines(shown), "size_text": bytes(size.max(raw.len() as u64)), "note": note}),
    }
}

/// `offset  hex  ascii`, 16 bytes a line.
fn hex_lines(raw: &[u8]) -> Vec<Value> {
    raw.chunks(16)
        .enumerate()
        .map(|(i, line)| {
            let hex: Vec<String> = line.iter().map(|b| format!("{b:02x}")).collect();
            json!({"offset": format!("{:08x}", i * 16), "hex": hex.join(" "), "ascii": printable(line)})
        })
        .collect()
}

/// The bytes as text, every non-printable byte a dot (line breaks kept).
fn printable(raw: &[u8]) -> String {
    raw.iter().map(|&b| if b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect()
}

fn b64(value: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(value.as_bytes()).unwrap_or_default()
}

fn tone(severity: u64) -> &'static str {
    match severity {
        1 => "danger",
        2 => "warning",
        3 => "info",
        _ => "neutral",
    }
}

/// The Network tab's connection row whose destination is `dst` (`ip:port`).
fn connection_row(sandbox: &Value, proto: &str, dst: &str) -> Option<usize> {
    list(&sandbox["network_summary"], "connections").iter().position(|c| text(c, "dst") == dst && text(c, "proto").eq_ignore_ascii_case(proto))
}

// ---------------------------------------------------------------------------
// Threat details (3d).

pub(crate) fn threat_answer(sandbox: &Value, row: usize) -> Option<Value> {
    let t0 = payload_start(sandbox);
    let alerts = sorted_alerts(sandbox);
    let alert = *alerts.get(row)?;
    let a = &alert["alert"];
    let severity = a["severity"].as_u64().unwrap_or(4);
    let src = format!("{}:{}", text(alert, "src_ip"), alert["src_port"].as_u64().unwrap_or(0));
    let dst = format!("{}:{}", text(alert, "dest_ip"), alert["dest_port"].as_u64().unwrap_or(0));
    let flow = &alert["flow"];
    let n = |key: &str| flow[key].as_u64().map(count).unwrap_or_else(|| "Not captured".into());
    let mut facts = vec![
        fact("Src ⇄ Dst", format!("{src} ⇄ {dst}"), true),
        fact("Time", offset_text(t0, text(alert, "timestamp")), false),
        fact("SID", a["signature_id"].as_u64().map(|v| v.to_string()).unwrap_or_default(), true),
        fact("Rev", a["rev"].as_u64().map(|v| v.to_string()).unwrap_or_default(), true),
        fact("Severity", severity_text(severity), false),
        fact("Transport", text(alert, "proto"), false),
        fact("App protocol", if text(alert, "app_proto").is_empty() { "—" } else { text(alert, "app_proto") }, false),
        fact("Source IP", text(alert, "src_ip"), true),
        fact("Source port", alert["src_port"].as_u64().map(|v| v.to_string()).unwrap_or_default(), true),
        fact("Destination IP", text(alert, "dest_ip"), true),
        fact("Destination port", alert["dest_port"].as_u64().map(|v| v.to_string()).unwrap_or_default(), true),
        fact("Packets to server", n("pkts_toserver"), false),
        fact("Packets to client", n("pkts_toclient"), false),
        fact("Bytes to server", flow["bytes_toserver"].as_u64().map(bytes).unwrap_or_else(|| "Not captured".into()), false),
        fact("Bytes to client", flow["bytes_toclient"].as_u64().map(bytes).unwrap_or_else(|| "Not captured".into()), false),
    ];
    if !text(alert, "community_id").is_empty() {
        facts.push(fact("Community ID", text(alert, "community_id"), true));
    }
    let h = &alert["http"];
    if h.is_object() {
        facts.push(fact("HTTP", format!("{} {}{}", text(h, "http_method"), text(h, "hostname"), text(h, "url")), true));
    }
    let metadata: Vec<Value> = a["metadata"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, values)| {
            let joined = match values {
                Value::Array(items) => items.iter().map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())).collect::<Vec<_>>().join(", "),
                other => other.as_str().map(str::to_string).unwrap_or_else(|| other.to_string()),
            };
            fact(&key.replace('_', " "), joined, false)
        })
        .collect();
    let proto = text(alert, "proto");
    let stream_row = connection_row(sandbox, proto, &dst).or_else(|| connection_row(sandbox, proto, &src));
    Some(json!({
        "kind": "threat",
        "title": text(a, "signature"),
        "subtitle": "Network threat",
        "source": {"label": "The data provided by Suricata IDS", "href": "https://suricata.io/"},
        "badge": {"label": text(a, "category"), "tone": tone(severity)},
        "severity_label": severity_text(severity),
        "facts": facts,
        "metadata": metadata,
        "metadata_empty": "The rule carries no metadata.",
        "rule": {"state": "not_captured", "text": "The rule text is not exported with the run's IDS results yet (dash#612 capture need 31)."},
        "stream": match stream_row {
            Some(row) => json!({"row": row, "label": "Open the stream", "reason": ""}),
            None => json!({"row": null, "label": "Open the stream", "reason": "The capture recorded no connection to this address."}),
        },
        "raw": pretty(alert),
    }))
}

// ---------------------------------------------------------------------------
// Request details (3b).

fn headers(pairs: &Value) -> Vec<Value> {
    pairs
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|pair| {
            let pair = pair.as_array()?;
            Some(json!({"name": pair.first()?.as_str()?, "value": pair.get(1)?.as_str().unwrap_or("")}))
        })
        .collect()
}

fn flow_body(body: &Value) -> Value {
    let raw = b64(text(body, "preview_b64"));
    let size = body["decoded_size"].as_u64().or(body["size"].as_u64()).unwrap_or(raw.len() as u64);
    let mut view = body_view(&raw, size, body["truncated"].as_bool().unwrap_or(false));
    if !text(body, "sha256").is_empty() {
        view["sha256"] = json!(text(body, "sha256"));
    }
    view
}

pub(crate) fn request_answer(sandbox: &Value, row: usize) -> Option<Value> {
    let t0 = payload_start(sandbox);
    let flows = mitm_http_flows(sandbox);
    if !flows.is_empty() {
        let flow = *flows.get(row)?;
        let at = flow["ts_start"].as_f64().map(epoch_iso).unwrap_or_default();
        let status = flow["status"].as_u64().unwrap_or(0);
        let mut request = vec![
            fact("URL", text(flow, "url"), true),
            fact("Protocol", text(flow, "http_version"), false),
            fact("Method", text(flow, "method"), true),
            fact("Time", offset_text(t0, &at), false),
            fact("Client", text(flow, "client"), true),
            fact("Server", text(flow, "server_addr"), true),
        ];
        if !text(flow, "tls_version").is_empty() {
            request.push(fact("TLS", format!("{} {}", text(flow, "tls_version"), text(flow, "cipher")).trim().to_string(), false));
        }
        if !text(flow, "sni").is_empty() {
            request.push(fact("SNI", text(flow, "sni"), true));
        }
        let response = vec![
            fact("Status", if status == 0 { text(flow, "error").to_string() } else { format!("{status} {}", text(flow, "reason")).trim().to_string() }, false),
            fact("Content type", text(flow, "content_type"), false),
        ];
        return Some(json!({
            "kind": "request",
            "title": format!("{} {}", text(flow, "method"), text(flow, "url")),
            "source": "mitm",
            "note": "",
            "sections": [
                {"id": "request", "label": "Request", "facts": request, "headers": headers(&flow["request_headers"]), "headers_note": "", "body": flow_body(&flow["request_body"])},
                {"id": "response", "label": "Response", "facts": response, "headers": headers(&flow["response_headers"]), "headers_note": "", "body": flow_body(&flow["response_body"])},
            ],
            "raw": pretty(flow),
        }));
    }
    let alerts = ids_http_alerts(sandbox);
    let alert = *alerts.get(row)?;
    let h = &alert["http"];
    let url = format!("{}{}", text(h, "hostname"), text(h, "url"));
    let not_kept = "Only the fields the IDS logs are kept on this run's route; every header and the full bodies need the TLS-intercepting route (dash#612 capture need 2).";
    let mut request = vec![
        fact("URL", url.clone(), true),
        fact("Protocol", text(h, "protocol"), false),
        fact("Method", text(h, "http_method"), true),
        fact("Time", offset_text(t0, text(alert, "timestamp")), false),
        fact("Client", format!("{}:{}", text(alert, "src_ip"), alert["src_port"].as_u64().unwrap_or(0)), true),
        fact("Server", format!("{}:{}", text(alert, "dest_ip"), alert["dest_port"].as_u64().unwrap_or(0)), true),
    ];
    let mut request_headers = Vec::new();
    if !text(h, "hostname").is_empty() {
        request_headers.push(json!({"name": "Host", "value": text(h, "hostname")}));
    }
    if !text(h, "http_user_agent").is_empty() {
        request_headers.push(json!({"name": "User-Agent", "value": text(h, "http_user_agent")}));
    }
    if !text(h, "http_refer").is_empty() {
        request.push(fact("Referer", text(h, "http_refer"), true));
    }
    let mut response_headers = Vec::new();
    if !text(h, "http_content_type").is_empty() {
        response_headers.push(json!({"name": "Content-Type", "value": text(h, "http_content_type")}));
    }
    if let Some(length) = h["length"].as_u64() {
        response_headers.push(json!({"name": "Content-Length", "value": length.to_string()}));
    }
    let body = b64(text(h, "http_response_body"));
    let response_body = if body.is_empty() {
        json!({"state": "not_captured", "render": "text", "text": "", "lines": [], "size_text": "", "note": "The IDS logged no response body for this request."})
    } else {
        body_view(&body, h["length"].as_u64().unwrap_or(body.len() as u64), false)
    };
    Some(json!({
        "kind": "request",
        "title": format!("{} {url}", text(h, "http_method")),
        "source": "ids",
        "note": not_kept,
        "sections": [
            {"id": "request", "label": "Request", "facts": request, "headers": request_headers, "headers_note": not_kept, "body": {"state": "not_captured", "render": "text", "text": "", "lines": [], "size_text": "", "note": "Request bodies are kept on the TLS-intercepting route only."}},
            {"id": "response", "label": "Response", "facts": [fact("Status", h["status"].as_u64().map(|s| s.to_string()).unwrap_or_default(), false)], "headers": response_headers, "headers_note": not_kept, "body": response_body},
        ],
        "raw": pretty(alert),
    }))
}

// ---------------------------------------------------------------------------
// Network stream (3a).

/// The streams kept to one destination, parsed, in time order.
fn streams_to<'a>(files: &'a [Value], proto: &str, dst: &str) -> Vec<&'a Value> {
    let mut out: Vec<&Value> = files.iter().filter(|s| text(s, "server") == dst && text(s, "proto").eq_ignore_ascii_case(proto)).collect();
    out.sort_by(|a, b| a["first"].as_f64().unwrap_or(0.0).total_cmp(&b["first"].as_f64().unwrap_or(0.0)));
    out
}

pub(crate) fn stream_answer(sandbox: &Value, analyzer_id: &str, row: usize, files: &[Value], q: &RowQuery) -> Option<Value> {
    let t0 = payload_start(sandbox);
    let conn = list(&sandbox["network_summary"], "connections").get(row)?;
    let dst = text(conn, "dst");
    let proto = text(conn, "proto");
    let streams = streams_to(files, proto, dst);
    let attribution = EndpointImages::from_record(sandbox).describe(conn);
    let header = json!({
        "remote": dst,
        "proto": proto.to_ascii_uppercase(),
        "text": "Raw data flow between two hosts",
    });
    let fingerprints = json!({"state": "not_captured", "text": "JA3, JA3S, JARM and JA4 are not computed for the run's connections yet.", "items": []});
    let Some(index) = q.stream.unwrap_or(1).checked_sub(1).filter(|i| *i < streams.len()) else {
        let reason = if analyzer_id == crate::run_options::LINUX_ROUTE {
            "Linux sandbox runs keep no connection streams yet: the Windows sandbox records them (APIARY#4568)."
        } else if proto.eq_ignore_ascii_case("udp") {
            "The run keeps the bytes of TCP connections only."
        } else {
            "The run kept no bytes of this connection: it carried no payload, or it was over the recording limits (300 connections, 1 MiB per direction)."
        };
        return Some(json!({
            "kind": "stream", "state": "not_captured", "reason": format!("{reason} Process attribution: {attribution}."),
            "header": header, "fingerprints": fingerprints, "facts": [
                fact("Packets", count(conn["packets"].as_u64().unwrap_or(0)), false),
                fact("Process attribution", attribution, true),
            ],
            "streams": streams.len(), "index": 0, "position_text": "", "prev": null, "next": null,
            "chunks": {"items": [], "page": 1, "pages": 1, "size": CHUNKS_PER_PAGE, "total": 0, "total_text": "", "all": false},
        }));
    };
    let stream = streams[index];
    let first = stream["first"].as_f64().map(epoch_iso).unwrap_or_default();
    let last = stream["last"].as_f64().map(epoch_iso).unwrap_or_default();
    let facts = vec![
        fact("Remote", dst, true),
        fact("Process attribution", attribution, true),
        fact("VM", text(stream, "client"), true),
        fact("Domain", if text(stream, "sni").is_empty() { "—" } else { text(stream, "sni") }, true),
        fact("First packet", offset_text(t0, &first), false),
        fact("Last packet", offset_text(t0, &last), false),
        fact("Sent", format!("{} in {} packets", bytes(stream["bytes_out"].as_u64().unwrap_or(0)), count(stream["pkts_out"].as_u64().unwrap_or(0))), false),
        fact("Received", format!("{} in {} packets", bytes(stream["bytes_in"].as_u64().unwrap_or(0)), count(stream["pkts_in"].as_u64().unwrap_or(0))), false),
        fact("State", text(stream, "state"), false),
    ];
    let messages = list(stream, "messages");
    let all = q.all.unwrap_or(false);
    let per_page = if all { messages.len().max(1) } else { CHUNKS_PER_PAGE };
    let pages = messages.len().div_ceil(per_page).max(1);
    let page = if all { 1 } else { q.page.unwrap_or(1).clamp(1, pages) };
    let items: Vec<Value> = messages
        .iter()
        .enumerate()
        .skip((page - 1) * per_page)
        .take(per_page)
        .map(|(i, m)| {
            let raw = b64(text(m, "data"));
            let shown = &raw[..raw.len().min(CHUNK_BYTES)];
            let size = m["size"].as_u64().unwrap_or(raw.len() as u64);
            let out = text(m, "dir") == "out";
            json!({
                "index": i + 1,
                "direction": if out { "send" } else { "recv" },
                "label": if out { "Send ↑" } else { "Recv ↓" },
                "size_text": bytes(size),
                "offset_text": m["t"].as_f64().map(|t| offset_text(t0, &epoch_iso(t))).unwrap_or_default(),
                "lines": hex_lines(shown),
                "text": printable(shown),
                "more_text": if raw.len() > shown.len() { format!("{} more not shown", bytes((raw.len() - shown.len()) as u64)) } else { String::new() },
            })
        })
        .collect();
    let mut note = String::new();
    if stream["truncated"].as_bool().unwrap_or(false) {
        note = format!("The recording keeps the first {} of each direction.", bytes(stream["cap"].as_u64().unwrap_or(1 << 20)));
    }
    Some(json!({
        "kind": "stream", "state": "ok", "reason": "", "note": note,
        "header": header, "fingerprints": fingerprints, "facts": facts,
        "streams": streams.len(), "index": index + 1,
        "position_text": format!("{} of {}", index + 1, streams.len()),
        "prev": if index > 0 { json!(index) } else { Value::Null },
        "next": if index + 1 < streams.len() { json!(index + 2) } else { Value::Null },
        "chunks": {"items": items, "page": page, "pages": pages, "size": per_page, "total": messages.len(), "total_text": format!("{} chunks", count(messages.len() as u64)), "all": all},
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/network/{tab}/{row}",
    summary = "The run viewer's row detail dialogs (apiary-dashboard#612, steps 3a, 3b, 3d): Network stream (a connection's kept bytes as Send/Recv chunks, hex and text, paged), Request details (request and response with every header and the body preview) or Threat details (the IDS alert joined to its flow, its rule metadata and the connection to open), every value written out.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("tab" = inline(String), Path, description = "`connections`, `http` or `threats`."),
        ("row" = inline(usize), Path, description = "The row's `detail` cell: its place in the whole table."),
        ("stream" = inline(Option<usize>), Query, description = "connections: which kept stream to the destination, from 1."),
        ("page" = inline(Option<usize>), Query, description = "connections: the chunk page, from 1; 10 chunks a page."),
        ("all" = inline(Option<bool>), Query, description = "connections: `true` shows every chunk."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: threats `{kind: threat, title, subtitle, source: {label, href}, badge: {label, tone}, severity_label, facts, metadata, metadata_empty, rule: {state, text}, stream: {row, label, reason}, raw}`; http `{kind: request, title, source, note, sections: [{id, label, facts, headers: [{name, value}], headers_note, body: {state, render, text, lines: [{offset, hex, ascii}], size_text, note}}], raw}`; connections `{kind: stream, state, reason, note, header: {remote, proto, text}, fingerprints: {state, text, items}, facts, streams, index, position_text, prev, next, chunks: {items: [{index, direction, label, size_text, offset_text, lines, text, more_text}], page, pages, size, total, total_text, all}}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, analyzer, tab with dialogs, or row.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read, or the stream files could not be read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn row(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id, tab, row)): Path<(String, String, String, usize)>,
    Query(q): Query<RowQuery>,
) -> Result<Json<Value>, Failure> {
    if !["connections", "http", "threats"].contains(&tab.as_str()) {
        return Err(error(StatusCode::NOT_FOUND, format!("the {tab} tab has no row dialog")));
    }
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (run, child, record) = crate::run_viewer::load(&state, &headers, verified, &id, &analyzer_id).await?;
    let empty = Value::Null;
    let sandbox = record.as_ref().unwrap_or(&empty);
    let answer = match tab.as_str() {
        "threats" => threat_answer(sandbox, row),
        "http" => request_answer(sandbox, row),
        _ => {
            let child = crate::live_view::replay_child(&run, &child).await;
            let files = crate::live_view::stream_files(&child).await.map_err(|err| error(StatusCode::BAD_GATEWAY, err))?;
            let parsed: Vec<Value> = files.iter().filter_map(|(_, body)| serde_json::from_slice(body).ok()).collect();
            stream_answer(sandbox, &analyzer_id, row, &parsed, &q)
        }
    };
    answer.map(Json).ok_or_else(|| error(StatusCode::NOT_FOUND, format!("no row {row} in the {tab} table")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Value {
        json!({
            "process_tree": [{"pid": 1, "origin": "sample", "started_at": "2026-12-11T02:55:00Z", "image": "a.exe"}],
            "network_summary": {"connections": [{"dst": "10.0.0.9:80", "packets": 12, "proto": "tcp"}, {"dst": "8.8.8.8:53", "packets": 2, "proto": "udp"}]},
            "ids": {"alerts": [
                {"timestamp": "2026-12-11T02:55:03Z", "src_ip": "10.10.10.2", "src_port": 50000, "dest_ip": "10.0.0.9", "dest_port": 80, "proto": "TCP", "app_proto": "http", "flow_id": 7,
                 "alert": {"signature": "ET POLICY test", "signature_id": 2000001, "rev": 3, "severity": 2, "category": "Potential Corporate Privacy Violation", "metadata": {"attack_target": ["Client_Endpoint"]}},
                 "flow": {"pkts_toserver": 5, "pkts_toclient": 4, "bytes_toserver": 600, "bytes_toclient": 1200},
                 "http": {"hostname": "example.test", "url": "/a", "http_method": "GET", "protocol": "HTTP/1.1", "status": 200, "http_user_agent": "UA", "http_content_type": "text/html", "http_response_body": "PGh0bWw+"}},
                {"timestamp": "2026-12-11T02:55:01Z", "src_ip": "10.10.10.2", "src_port": 50001, "dest_ip": "1.2.3.4", "dest_port": 443, "proto": "TCP", "app_proto": "tls", "alert": {"signature": "early", "severity": 3, "category": "Misc"}}
            ]}
        })
    }

    #[test]
    fn threat_details_join_the_alert_to_its_flow_and_connection() {
        let r = record();
        let early = threat_answer(&r, 0).unwrap();
        assert_eq!(early["title"], "early");
        assert_eq!(early["stream"]["row"], Value::Null);
        let t = threat_answer(&r, 1).unwrap();
        assert_eq!(t["badge"], json!({"label": "Potential Corporate Privacy Violation", "tone": "warning"}));
        let facts: Vec<(String, String)> = t["facts"].as_array().unwrap().iter().map(|f| (f["label"].as_str().unwrap().into(), f["value"].as_str().unwrap().into())).collect();
        assert!(facts.contains(&("Src ⇄ Dst".into(), "10.10.10.2:50000 ⇄ 10.0.0.9:80".into())));
        assert!(facts.contains(&("Time".into(), "+3,000 ms".into())));
        assert!(facts.contains(&("SID".into(), "2000001".into())));
        assert!(facts.contains(&("Packets to client".into(), "4".into())));
        assert_eq!(t["metadata"][0]["value"], "Client_Endpoint");
        assert_eq!(t["stream"]["row"], 0);
        assert!(threat_answer(&r, 2).is_none());
    }

    #[test]
    fn request_details_from_the_ids_say_what_is_not_kept() {
        let d = request_answer(&record(), 0).unwrap();
        assert_eq!(d["title"], "GET example.test/a");
        assert_eq!(d["source"], "ids");
        assert_eq!(d["sections"][0]["headers"][1], json!({"name": "User-Agent", "value": "UA"}));
        assert_eq!(d["sections"][1]["body"]["text"], "<html>");
        assert_eq!(d["sections"][0]["body"]["state"], "not_captured");
    }

    #[test]
    fn request_details_from_the_gateway_carry_every_header_and_the_body() {
        let mut r = record();
        r["netgw"] = json!({"mitm": {"flows": [{"kind": "http", "method": "GET", "url": "http://h.test/x", "http_version": "HTTP/1.1", "status": 200, "reason": "OK", "ts_start": 1796957703.0,
            "request_headers": [["Host", "h.test"], ["Accept", "*/*"]], "response_headers": [["Content-Type", "application/octet-stream"]],
            "request_body": {"size": 0, "preview_b64": ""}, "response_body": {"size": 4, "decoded_size": 4, "preview_b64": "AAECAw==", "truncated": false, "sha256": "ab"}}]}});
        let d = request_answer(&r, 0).unwrap();
        assert_eq!(d["source"], "mitm");
        assert_eq!(d["sections"][0]["headers"].as_array().unwrap().len(), 2);
        assert_eq!(d["sections"][0]["body"]["state"], "none");
        assert_eq!(d["sections"][1]["body"]["render"], "hex");
        assert_eq!(d["sections"][1]["body"]["lines"][0]["hex"], "00 01 02 03");
        assert_eq!(d["sections"][1]["facts"][0]["value"], "200 OK");
    }

    #[test]
    fn a_stream_does_not_turn_endpoint_candidates_into_an_owner() {
        let mut r = record();
        r["network_summary"]["events"] = json!(["B.exe tcp 10.0.0.9:80", "A.exe tcp 10.0.0.9:80"]);
        let stream = json!({"proto":"tcp","server":"10.0.0.9:80","first":1.0});
        for files in [vec![], vec![stream]] {
            let d = stream_answer(&r, "windows-sandbox", 0, &files, &RowQuery::default()).unwrap();
            assert!(list(&d, "facts").iter().any(|f| f["label"] == "Process attribution"
                && f["value"] == "Multiple endpoint candidates: A.exe, B.exe"));
        }
    }

    #[test]
    fn an_alert_does_not_link_to_another_transport_on_the_same_port() {
        let mut r = record();
        r["network_summary"]["connections"][0]["proto"] = json!("udp");
        assert_eq!(threat_answer(&r, 1).unwrap()["stream"]["row"], Value::Null);
    }

    #[test]
    fn a_stream_is_paged_by_chunk_with_hex_and_text() {
        let r = record();
        let messages: Vec<Value> = (0..12).map(|i| json!({"dir": if i % 2 == 0 { "out" } else { "in" }, "t": 1796957701.0 + i as f64, "size": 3, "data": "R0VU"})).collect();
        let files = vec![json!({"conn": "tcp-00000000000001", "proto": "tcp", "client": "10.10.10.2:50000", "server": "10.0.0.9:80", "first": 1796957701.0, "last": 1796957712.0, "bytes_out": 18, "bytes_in": 18, "pkts_out": 6, "pkts_in": 6, "sni": "", "state": "closed", "messages": messages})];
        let s = stream_answer(&r, "windows-sandbox", 0, &files, &RowQuery::default()).unwrap();
        assert_eq!(s["state"], "ok");
        assert_eq!(s["position_text"], "1 of 1");
        assert_eq!(s["chunks"]["pages"], 2);
        assert_eq!(s["chunks"]["items"].as_array().unwrap().len(), 10);
        assert_eq!(s["chunks"]["items"][0]["label"], "Send ↑");
        assert_eq!(s["chunks"]["items"][0]["text"], "GET");
        assert_eq!(s["chunks"]["items"][0]["lines"][0]["hex"], "47 45 54");
        assert_eq!(s["chunks"]["items"][1]["offset_text"], "+2,000 ms");
        let all = stream_answer(&r, "windows-sandbox", 0, &files, &RowQuery { all: Some(true), ..Default::default() }).unwrap();
        assert_eq!(all["chunks"]["items"].as_array().unwrap().len(), 12);
        let udp = stream_answer(&r, "windows-sandbox", 1, &files, &RowQuery::default()).unwrap();
        assert_eq!(udp["state"], "not_captured");
        assert!(udp["reason"].as_str().unwrap().contains("TCP connections only"));
        let linux = stream_answer(&r, "linux-sandbox", 0, &[], &RowQuery::default()).unwrap();
        assert!(linux["reason"].as_str().unwrap().contains("APIARY#4568"));
        assert!(stream_answer(&r, "windows-sandbox", 9, &files, &RowQuery::default()).is_none());
    }
}
