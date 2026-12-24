//! Server-side bulk exports, ported from investigate.go's CSV exports and
//! elastic.go's history()'s attachment mode: the full filtered scope, not
//! whatever happens to be paginated into the browser (#513's own reasoning
//! in investigate.go — an export exists precisely for the rows that don't
//! fit on screen).
//!
//! Two deliberate departures from Go, both because this port already made
//! them elsewhere before this file existed and an export should match the
//! page it exports, not silently reintroduce a scope the page itself
//! doesn't show (Go's own #513 rule, applied to the port's own state):
//!   - commands.csv exports the same `events?kind=command` view
//!     commands.tsx renders (raw per-event rows), not Go's
//!     (sensor,command)-grouped aggregate with counts/first/last.
//!   - events.csv omits Go's "provider" column (a classification this tier
//!     has no confirmed source field for) — every other column present.

use crate::contract;
use axum::{
    extract::{Query, State},
    http::{header, StatusCode},
    response::IntoResponse,
};
use serde_json::{json, Value};

use crate::events::{filters_for, row_from_source, suricata_noise_exclusion, EventsQuery};
use crate::AppState;

/// Well above anything the UI paginates (100-row store pages, 25-row list
/// pages) but still a real ES query bound — Go's own exports iterate an
/// in-memory event slice with no cap at all, which this tier has no
/// equivalent of; this is the practical stand-in.
const EXPORT_MAX_ROWS: u64 = 10_000;

/// Neutralizes a leading =, +, -, or @ (CSV/spreadsheet-formula injection:
/// a cell starting with one of those is evaluated as a formula by Excel/
/// Sheets/LibreOffice, letting attacker-controlled honeypot text execute
/// arbitrary spreadsheet formulas or DDE commands on the analyst's
/// machine). Prefixing a single quote is the standard mitigation — every
/// spreadsheet app treats a leading quote as "this is text". Ports
/// investigate.go's sanitizeCSVField exactly.
fn sanitize_csv_field(value: &str) -> String {
    match value.chars().next() {
        Some('=' | '+' | '-' | '@') => format!("'{value}"),
        _ => value.to_string(),
    }
}

fn csv_row(fields: &[String]) -> String {
    fields
        .iter()
        .map(|field| {
            let field = sanitize_csv_field(field);
            if field.contains(['"', ',', '\n', '\r']) {
                format!("\"{}\"", field.replace('"', "\"\""))
            } else {
                field
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// `behavior.max_export_rows`'s default when the operator never set it
/// (config.rs validates 100..=100000 on write).
const DEFAULT_EXPORT_ROWS: u64 = 5_000;

/// How many rows a CSV export carries: the operator's `behavior.max_export_rows`
/// (the dashboard configuration), never above `EXPORT_MAX_ROWS`.
///
/// dash#630: the dashboard used to read the configuration itself and cut the
/// body, with a second request that carried no caller and was refused under
/// strict identity, so every export failed. The cap is the backend's now. A
/// configuration that cannot be read falls back to the documented default
/// rather than failing the export.
async fn export_cap(state: &AppState) -> usize {
    let configured = match crate::config::load_config(state).await {
        Ok(doc) => doc.and_then(|doc| configured_export_rows(&doc)),
        Err(error) => {
            tracing::warn!(%error, "export: dashboard configuration unreadable, using the default row cap");
            None
        }
    };
    configured.unwrap_or(DEFAULT_EXPORT_ROWS).clamp(1, EXPORT_MAX_ROWS) as usize
}

fn configured_export_rows(doc: &Value) -> Option<u64> {
    doc["payload"]["behavior"]["max_export_rows"].as_u64().filter(|rows| *rows > 0)
}

/// The first `cap` rows.
fn capped(rows: &[Vec<String>], cap: usize) -> &[Vec<String>] {
    &rows[..rows.len().min(cap)]
}

fn csv_body(header_row: &[&str], rows: &[Vec<String>]) -> String {
    let header: Vec<String> = header_row.iter().map(|value| value.to_string()).collect();
    let mut body = csv_row(&header);
    body.push_str("\r\n");
    for row in rows {
        body.push_str(&csv_row(row));
        body.push_str("\r\n");
    }
    body
}

fn csv_response(filename: &'static str, body: String) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\"")),
        ],
        body,
    )
}

// A lower bound above the cap proves omission. Equality only proves
// completeness when the search itself finished and the total is exact.
fn export_state(result: &Value, rows: usize, cap: usize) -> &'static str {
    if result["timed_out"] != false || result["_shards"]["failed"] != 0
        || result["terminated_early"] == true || !result["hits"]["hits"].is_array()
    {
        return "unknown";
    }
    let total = &result["hits"]["total"];
    match (total["relation"].as_str(), total["value"].as_u64()) {
        (Some("eq"), Some(n)) if n == rows as u64 => "complete",
        (Some("eq" | "gte"), Some(n)) if rows == cap && n > cap as u64 => "limited",
        _ => "unknown",
    }
}

fn event_response(result: &Value, rows: &[Vec<String>], cap: usize) -> axum::response::Response {
    let exported = capped(rows, cap);
    let status = export_state(result, exported.len(), cap);
    export_response("honeypot-events.csv", csv_body(EVENTS_CSV_COLUMNS, exported), exported.len(), cap, status)
}

fn export_response(filename: &'static str, body: String, rows: usize, cap: usize, status: &'static str) -> axum::response::Response {
    let mut response = csv_response(filename, body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("private, no-store"));
    headers.insert("x-export-state", header::HeaderValue::from_static(status));
    headers.insert("x-export-rows", rows.into());
    headers.insert("x-export-limit", cap.into());
    response
}

fn bad_gateway(error: anyhow::Error) -> (StatusCode, String) {
    (StatusCode::BAD_GATEWAY, error.to_string())
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or("").to_string()
}

fn number(value: &Value) -> String {
    value.as_i64().map(|n| n.to_string()).unwrap_or_default()
}

fn joined(value: &Value) -> String {
    value.as_array().into_iter().flatten().filter_map(|item| item.as_str()).collect::<Vec<_>>().join(" ")
}

#[utoipa::path(
    get,
    path = "/api/v1/export/events.csv",
    summary = "The event explorer as CSV, same filters as /events.",
    params(
        ("offset" = inline(Option<contract::NonNegativeInt>), Query, description = "Result window start."),
        ("size" = inline(Option<contract::PageSize>), Query, description = "Page size, clamped to 100 by the handler."),
        ("ip" = inline(Option<String>), Query, description = "Single source address."),
        ("ips" = inline(Option<String>), Query, description = "Comma-separated source addresses."),
        ("sensor" = inline(Option<String>), Query, description = "Sensor name (honeypot.dionaea, suricata, ...)."),
        ("country" = inline(Option<String>), Query, description = "ISO country code."),
        ("city" = inline(Option<String>), Query, description = "City name, as bucketed on the overview map."),
        ("port" = inline(Option<String>), Query, description = "Destination port."),
        ("proto" = inline(Option<String>), Query, description = "Transport protocol."),
        ("kind" = inline(Option<String>), Query, description = "honeypot.event kind (command, login, ...)."),
        ("shasum" = inline(Option<String>), Query, description = "Captured-payload hash."),
        ("community_id" = inline(Option<String>), Query, description = "One flow across every sensor that saw it."),
        ("q" = inline(Option<String>), Query, description = "Free-text query_string. A viewer's text finds whole words and values; parts of words need administrator rights."),
        ("since" = inline(Option<String>), Query, description = "Go-style relative window (24h, 7d)."),
        ("persona" = inline(Option<String>), Query, description = "Decoy persona id."),
        ("site" = inline(Option<String>), Query, description = "Decoy site id."),
        ("asset" = inline(Option<String>), Query, description = "Decoy asset id."),
        ("fingerprint" = inline(Option<String>), Query, description = "Client fingerprint, matched across every field sensors record one in."),
        ("cmd" = inline(Option<String>), Query, description = "Exact command text."),
        ("cred" = inline(Option<String>), Query, description = "\"user / pass\" pair."),
        ("path" = inline(Option<String>), Query, description = "Request path."),
        ("session" = inline(Option<String>), Query, description = "Session id."),
        ("asn" = inline(Option<String>), Query, description = "Source AS number."),
        ("org" = inline(Option<String>), Query, description = "Source network organization."),
        ("provider" = inline(Option<String>), Query, description = "Provider class."),
        ("sig" = inline(Option<String>), Query, description = "IDS alert signature."),
        ("cat" = inline(Option<String>), Query, description = "Detection category (Suricata alert category or honeypot.category)."),
    ),
    responses(
        (status = 200, description = "CSV of the matching events.", body = inline(serde_json::Value), content_type = "text/csv"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 403, description = "A viewer: the search text names a field only an administrator reads, or asks for a part of a word (`*`, `?`, a regular expression, a fuzzy word, a comparison of texts); the text says which.", body = String, content_type = "text/plain"),
        (status = 503, description = "A viewer: the search took longer than 10 seconds, or too many viewers' searches are running; the text says which.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// GET /api/v1/export/events.csv
pub async fn events_csv(
    State(state): State<AppState>,
    Query(q): Query<EventsQuery>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    crate::events::check_time_window(&q).map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    let cap = export_cap(&state).await;
    let filters = filters_for(&state, &q).await?;
    let body = json!({
        "size": cap,
        "track_total_hits": cap + 1,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": filters, "must_not": suricata_noise_exclusion()}}
    });
    let result = state.es.search(body).await.map_err(bad_gateway)?;
    let rows: Vec<Vec<String>> = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|hit| events_csv_row(&row_from_source(&hit["_source"])))
        .collect();
    Ok(event_response(&result, &rows, cap))
}

/// The `honeypot-events.csv` header.
///
/// A named list rather than an inline array so a column can be added in one
/// place, and so the width invariant below is a comparison of two named
/// things instead of a count somebody eyeballed.
const EVENTS_CSV_COLUMNS: &[&str] = &[
    "time",
    "sensor",
    "source_ip",
    "country",
    "city",
    "asn",
    "organization",
    "protocol",
    "port",
    "username",
    "password",
    "credential_status",
    "auth_outcome",
    "command",
    "path",
    "alert",
    "session",
    "payload_hash",
    "detail",
];

/// One CSV row, in `EVENTS_CSV_COLUMNS` order.
fn events_csv_row(row: &crate::events::EventRow) -> Vec<String> {
    let hp = &row.record["honeypot"];
    vec![
        row.time.clone(),
        row.sensor.clone(),
        row.src_ip.clone(),
        row.country.clone(),
        text(&row.record["source"]["geo"]["city_name"]),
        // #3704: the ingest writes `source.as.asn` / `organization_name`,
        // not the ECS `number` / `organization.name` spelling.
        number(&row.record["source"]["as"]["asn"]),
        text(&row.record["source"]["as"]["organization_name"]),
        row.proto.clone(),
        row.port.clone(),
        text(&hp["username"]),
        // #3213: `row.record` is already scrubbed by `row_from_source` (the
        // boundary runs there), so this read cannot return a secret for the
        // two decoys in scope -- including for the documents indexed before
        // the sensors were fixed. The column itself is kept: the sensors
        // outside this issue still populate it, and dropping the column would
        // be a breaking change to a download other people's tooling reads.
        text(&hp["password"]),
        // ...and the two axes that replace it, so a CSV of this decoy's events
        // still answers "was there a credential, could we read it, and was the
        // auth real" without the secret.
        text(&hp["credential_status"]),
        text(&hp["auth_outcome"]),
        text(&hp["command"]),
        text(&hp["path"]),
        text(&row.record["suricata"]["eve"]["alert"]["signature"]),
        row.session.clone(),
        text(&hp["shasum"]),
        row.detail.clone(),
    ]
}

#[utoipa::path(
    get,
    path = "/api/v1/export/commands.csv",
    summary = "Matching commands as CSV.",
    params(
        ("offset" = inline(Option<contract::NonNegativeInt>), Query, description = "Result window start."),
        ("size" = inline(Option<contract::PageSize>), Query, description = "Page size, clamped to 100 by the handler."),
        ("ip" = inline(Option<String>), Query, description = "Single source address."),
        ("ips" = inline(Option<String>), Query, description = "Comma-separated source addresses."),
        ("sensor" = inline(Option<String>), Query, description = "Sensor name (honeypot.dionaea, suricata, ...)."),
        ("country" = inline(Option<String>), Query, description = "ISO country code."),
        ("city" = inline(Option<String>), Query, description = "City name, as bucketed on the overview map."),
        ("port" = inline(Option<String>), Query, description = "Destination port."),
        ("proto" = inline(Option<String>), Query, description = "Transport protocol."),
        ("kind" = inline(Option<String>), Query, description = "honeypot.event kind (command, login, ...)."),
        ("shasum" = inline(Option<String>), Query, description = "Captured-payload hash."),
        ("community_id" = inline(Option<String>), Query, description = "One flow across every sensor that saw it."),
        ("q" = inline(Option<String>), Query, description = "Free-text query_string. A viewer's text finds whole words and values; parts of words need administrator rights."),
        ("since" = inline(Option<String>), Query, description = "Go-style relative window (24h, 7d)."),
        ("persona" = inline(Option<String>), Query, description = "Decoy persona id."),
        ("site" = inline(Option<String>), Query, description = "Decoy site id."),
        ("asset" = inline(Option<String>), Query, description = "Decoy asset id."),
        ("fingerprint" = inline(Option<String>), Query, description = "Client fingerprint, matched across every field sensors record one in."),
        ("cmd" = inline(Option<String>), Query, description = "Exact command text."),
        ("cred" = inline(Option<String>), Query, description = "\"user / pass\" pair."),
        ("path" = inline(Option<String>), Query, description = "Request path."),
        ("session" = inline(Option<String>), Query, description = "Session id."),
        ("asn" = inline(Option<String>), Query, description = "Source AS number."),
        ("org" = inline(Option<String>), Query, description = "Source network organization."),
        ("provider" = inline(Option<String>), Query, description = "Provider class."),
        ("sig" = inline(Option<String>), Query, description = "IDS alert signature."),
        ("cat" = inline(Option<String>), Query, description = "Detection category (Suricata alert category or honeypot.category)."),
    ),
    responses(
        (status = 200, description = "CSV of matching commands.", body = inline(serde_json::Value), content_type = "text/csv"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 403, description = "A viewer: the search text names a field only an administrator reads, or asks for a part of a word (`*`, `?`, a regular expression, a fuzzy word, a comparison of texts); the text says which.", body = String, content_type = "text/plain"),
        (status = 503, description = "A viewer: the search took longer than 10 seconds, or too many viewers' searches are running; the text says which.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// GET /api/v1/export/commands.csv — see module doc: exports the same
/// `events?kind=command` scope commands.tsx itself renders.
pub async fn commands_csv(
    State(state): State<AppState>,
    Query(mut q): Query<EventsQuery>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    q.kind = Some("command".to_string());
    let cap = export_cap(&state).await;
    let filters = filters_for(&state, &q).await?;
    let body = json!({
        "size": cap,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": filters, "must_not": suricata_noise_exclusion()}}
    });
    let result = state.es.search(body).await.map_err(bad_gateway)?;
    let rows: Vec<Vec<String>> = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|hit| {
            let row = row_from_source(&hit["_source"]);
            let hp = &row.record["honeypot"];
            let command = ["input", "command", "data", "message"]
                .into_iter()
                .find_map(|field| hp[field].as_str().filter(|value| !value.is_empty()))
                .map(str::to_string)
                .unwrap_or(row.detail);
            vec![row.time, row.sensor, row.src_ip, command, row.session]
        })
        .collect();
    Ok(csv_response("honeypot-commands.csv", csv_body(&["time", "sensor", "source_ip", "command", "session"], capped(&rows, cap))))
}

#[utoipa::path(
    get,
    path = "/api/v1/export/ips.csv",
    summary = "Filtered attack sources, busiest first. The configured max_export_rows defaults to 5000 and is bounded to 1–10000.",
    params(
        ("offset" = inline(Option<contract::NonNegativeInt>), Query, description = "Legacy parameter, ignored. Exports start at the first match."),
        ("size" = inline(Option<contract::PositiveInt>), Query, description = "Legacy parameter, ignored. The configured export limit applies."),
        ("q" = inline(Option<String>), Query, description = "Same as /sources/page: address or provider fragment, or exact country code."),
    ),
    responses(
        (status = 200, description = "CSV of source addresses. X-Export-Limit gives the effective cap, X-Export-Rows the row count and X-Export-State is complete or limited.", body = inline(serde_json::Value), content_type = "text/csv"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn ips_csv(
    State(state): State<AppState>,
    Query(query): Query<SourceExport>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    crate::sources_list::in_time(async {
        let snapshot = crate::sources_list::sources(&state).await?;
        let cap = export_cap(&state).await;
        Ok(source_response(&snapshot.listed, query.q.as_deref(), cap))
    })
    .await
}

#[derive(serde::Deserialize)]
pub struct SourceExport {
    q: Option<String>,
}

pub(crate) fn source_response(listed: &crate::aggregates::SourcesPage, q: Option<&str>, cap: usize) -> axum::response::Response {
    let (_, matched) = crate::sources_list::filtered(listed, q);
    // A truncated list may lack matches, whatever the export's own cap.
    let status = if matched.len() > cap || listed.truncated { "limited" } else { "complete" };
    let rows: Vec<Vec<String>> = matched.iter().take(cap)
        .map(|row| {
            vec![
                row.ip.clone(),
                row.country.clone(),
                row.events.to_string(),
                row.logins.to_string(),
                row.sessions.to_string(),
                row.sensors.join(" "),
                row.first.clone(),
                row.last.clone(),
            ]
        })
        .collect();
    let body = csv_body(
        &["ip", "country", "events", "logins", "sessions", "sensors", "first", "last"], &rows,
    );
    export_response("honeypot-attack-sources.csv", body, rows.len(), cap, status)
}

#[utoipa::path(
    get,
    path = "/api/v1/export/campaigns.csv",
    summary = "Campaigns as CSV.",
    params(
        ("offset" = inline(Option<contract::NonNegativeInt>), Query, description = "Result window start."),
        ("size" = inline(Option<contract::PositiveInt>), Query, description = "Page size."),
    ),
    responses(
        (status = 200, description = "CSV of campaigns.", body = inline(serde_json::Value), content_type = "text/csv"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// GET /api/v1/export/campaigns.csv
pub async fn campaigns_csv(State(state): State<AppState>) -> Result<impl IntoResponse, (StatusCode, String)> {
    let cap = export_cap(&state).await;
    let result = state
        .es
        .search_index(&["campaigns-v1"], json!({"size": cap, "sort": [{"score": {"order": "desc"}}]}))
        .await
        .map_err(bad_gateway)?;
    let rows: Vec<Vec<String>> = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|hit| {
            let src = &hit["_source"];
            vec![
                number(&src["score"]),
                text(&src["cidr"]),
                number(&src["events"]),
                number(&src["unique_ips"]),
                joined(&src["sensors"]),
                joined(&src["ports"]),
                number(&src["creds"]),
                number(&src["payloads"]),
                number(&src["alerts"]),
                joined(&src["providers"]),
                number(&src["fingerprints"]),
                text(&src["explanation"]),
                text(&src["first"]),
                text(&src["last"]),
            ]
        })
        .collect();
    Ok(csv_response(
        "honeypot-campaigns.csv",
        csv_body(
            &[
                "score",
                "network",
                "events",
                "unique_ips",
                "sensors",
                "ports",
                "creds",
                "payloads",
                "alerts",
                "providers",
                "fingerprints",
                "why_correlated",
                "first",
                "last",
            ],
            capped(&rows, cap),
        ),
    ))
}

#[derive(serde::Deserialize)]
pub struct ClustersExportQuery {
    #[serde(default)]
    kind: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/export/clusters.csv",
    summary = "Attacker clusters as CSV, by cluster kind.",
    params(
        ("kind" = inline(Option<contract::ClusterKind>), Query, description = "Cluster kind to export."),
    ),
    responses(
        (status = 200, description = "CSV of attacker clusters.", body = inline(serde_json::Value), content_type = "text/csv"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// GET /api/v1/export/clusters.csv — same ?kind= post-aggregation
/// narrowing the /clusters page itself applies client-side, applied here
/// server-side over the full result set.
pub async fn clusters_csv(
    State(state): State<AppState>,
    Query(query): Query<ClustersExportQuery>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let kind_filter = query.kind;
    let cap = export_cap(&state).await;
    let result = state
        .es
        .search_index(&["attacker-clusters-v1"], json!({"size": EXPORT_MAX_ROWS, "sort": [{"events": {"order": "desc"}}]}))
        .await
        .map_err(bad_gateway)?;
    let rows: Vec<Vec<String>> = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|hit| kind_filter.is_empty() || text(&hit["_source"]["kind"]) == kind_filter)
        .map(|hit| {
            let src = &hit["_source"];
            vec![text(&src["kind"]), text(&src["value"]), number(&src["sources"]), number(&src["events"]), joined(&src["sensors"])]
        })
        .collect();
    Ok(csv_response("honeypot-clusters.csv", csv_body(&["kind", "value", "sources", "events", "sensors"], capped(&rows, cap))))
}

#[utoipa::path(
    get,
    path = "/api/v1/export/history.json",
    summary = "The behaviour-search slice as JSON.",
    params(
        ("offset" = inline(Option<contract::NonNegativeInt>), Query, description = "Result window start."),
        ("size" = inline(Option<contract::PageSize>), Query, description = "Page size, clamped to 100 by the handler."),
        ("ip" = inline(Option<String>), Query, description = "Single source address."),
        ("ips" = inline(Option<String>), Query, description = "Comma-separated source addresses."),
        ("sensor" = inline(Option<String>), Query, description = "Sensor name (honeypot.dionaea, suricata, ...)."),
        ("country" = inline(Option<String>), Query, description = "ISO country code."),
        ("city" = inline(Option<String>), Query, description = "City name, as bucketed on the overview map."),
        ("port" = inline(Option<String>), Query, description = "Destination port."),
        ("proto" = inline(Option<String>), Query, description = "Transport protocol."),
        ("kind" = inline(Option<String>), Query, description = "honeypot.event kind (command, login, ...)."),
        ("shasum" = inline(Option<String>), Query, description = "Captured-payload hash."),
        ("community_id" = inline(Option<String>), Query, description = "One flow across every sensor that saw it."),
        ("q" = inline(Option<String>), Query, description = "Free-text query_string. A viewer's text finds whole words and values; parts of words need administrator rights."),
        ("since" = inline(Option<String>), Query, description = "Go-style relative window (24h, 7d)."),
        ("persona" = inline(Option<String>), Query, description = "Decoy persona id."),
        ("site" = inline(Option<String>), Query, description = "Decoy site id."),
        ("asset" = inline(Option<String>), Query, description = "Decoy asset id."),
        ("fingerprint" = inline(Option<String>), Query, description = "Client fingerprint, matched across every field sensors record one in."),
        ("cmd" = inline(Option<String>), Query, description = "Exact command text."),
        ("cred" = inline(Option<String>), Query, description = "\"user / pass\" pair."),
        ("path" = inline(Option<String>), Query, description = "Request path."),
        ("session" = inline(Option<String>), Query, description = "Session id."),
        ("asn" = inline(Option<String>), Query, description = "Source AS number."),
        ("org" = inline(Option<String>), Query, description = "Source network organization."),
        ("provider" = inline(Option<String>), Query, description = "Provider class."),
        ("sig" = inline(Option<String>), Query, description = "IDS alert signature."),
        ("cat" = inline(Option<String>), Query, description = "Detection category (Suricata alert category or honeypot.category)."),
    ),
    responses(
        (status = 200, description = "Behaviour-search rows as JSON.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 403, description = "A viewer: the search text names a field only an administrator reads, or asks for a part of a word (`*`, `?`, a regular expression, a fuzzy word, a comparison of texts); the text says which.", body = String, content_type = "text/plain"),
        (status = 503, description = "A viewer: the search took longer than 10 seconds, or too many viewers' searches are running; the text says which.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// GET /api/v1/export/history.json — the same honeypot-v2-*/suricata-v2-*
/// query events::list serves, just forced to the export cap and marked as
/// a download. Mirrors elastic.go's history(attachment=true).
pub async fn history_json(
    State(state): State<AppState>,
    Query(mut q): Query<EventsQuery>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    q.size = 500;
    let filters = filters_for(&state, &q).await?;
    let body = json!({
        "size": 500,
        // Events of the same time come in the same order every time.
        "sort": [{"@timestamp": {"order": "desc"}}, {"event.id": {"order": "asc", "unmapped_type": "keyword"}}, {"_doc": {"order": "asc"}}],
        "query": {"bool": {"filter": filters, "must_not": suricata_noise_exclusion()}}
    });
    let mut result = state.es.search(body).await.map_err(bad_gateway)?;
    scrub_history_hits(&mut result);
    if crate::credential_view::accounts_only() {
        // The events, without how the search went.
        result = json!({"hits": result["hits"]});
    }
    Ok((
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"honeypot-history.json\"".to_string()),
        ],
        result.to_string(),
    ))
}

/// Runs every hit's `_source` through the credential boundary before the
/// JSON leaves the server (#3975, 947900803). The CSV export has always been
/// scrubbed; this download returned the raw search result, so a stored
/// password reached the file. Out-of-scope sensors are left as they are.
fn scrub_history_hits(result: &mut Value) {
    let Some(hits) = result["hits"]["hits"].as_array_mut() else {
        return;
    };
    for hit in hits {
        let sensor = hit["_source"]["event"]["sensor"].as_str().unwrap_or_default().to_string();
        if let Some(clean) = crate::secrets_boundary::scrub_source(&sensor, &hit["_source"]) {
            hit["_source"] = clean;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_export_coverage_uses_total_relation_and_current_cap() {
        let response = |total, relation: &str| json!({
            "timed_out":false, "_shards":{"failed":0},
            "hits":{"total":{"value":total,"relation":relation},"hits":[]}
        });
        for (total, count, relation, expected) in [
            (1,1,"eq","complete"), (2,2,"eq","complete"), (3,2,"eq","limited"),
            (3,2,"gte","limited"), (2,2,"gte","unknown"), (3,1,"eq","unknown")
        ] {
            assert_eq!(export_state(&response(total,relation), count,2), expected);
        }
        let mut partial = response(2,"eq");
        partial["timed_out"] = json!(true);
        assert_eq!(export_state(&partial,2,2),"unknown");
        partial["timed_out"] = json!(false);
        partial["_shards"]["failed"] = json!(1);
        assert_eq!(export_state(&partial,2,2),"unknown");
        let row = events_csv_row(&row_from_source(&stored_login()));
        let rows = vec![row.clone(), row];
        for (limit,state) in [(1,"limited"),(2,"complete")] {
            let file = event_response(&response(2,"eq"),&rows,limit);
            assert_eq!(file.headers()["x-export-state"],state);
            assert_eq!(file.headers()["x-export-rows"],limit.to_string());
            assert_eq!(file.headers()["x-export-limit"],limit.to_string());
            assert_eq!(file.headers()[header::CACHE_CONTROL],"private, no-store");
        }
    }

    #[test]
    fn the_export_cap_is_the_configured_rows_within_the_ceiling() {
        // dash#630: the backend applies the operator's cap itself.
        assert_eq!(configured_export_rows(&json!({"payload": {"behavior": {"max_export_rows": 250}}})), Some(250));
        assert_eq!(configured_export_rows(&json!({"payload": {"behavior": {}}})), None);
        assert_eq!(configured_export_rows(&json!({"payload": {"behavior": {"max_export_rows": 0}}})), None);
        assert_eq!(configured_export_rows(&json!({"revision": 0, "payload": {}})), None);
        let rows: Vec<Vec<String>> = (0..5).map(|n| vec![n.to_string()]).collect();
        assert_eq!(capped(&rows, 2).len(), 2);
        assert_eq!(capped(&rows, 50).len(), 5);
        assert_eq!(csv_body(&["n"], capped(&rows, 2)), "n\r\n0\r\n1\r\n");
    }
    use crate::events::row_from_source;
    use serde_json::json;

    // #3213: a CSV is the least supervised read surface in the product. It
    // leaves the browser, lands in someone's spreadsheet, and is read by
    // whatever script the next person writes against it -- so the two facts
    // this file now has to keep true are (a) no captured value leaves in the
    // cells, and (b) the header and the cells still agree on the width.
    // `csv_body` itself cannot check the second: it joins whatever it is
    // given, so a column added to the header and forgotten in the row, or
    // the reverse, produces a file that opens and is silently wrong.

    const SECRET: &str = "correct-horse-battery-staple-9f2c";

    #[test]
    fn history_download_hits_are_scrubbed_before_they_leave() {
        let mut result = json!({"hits": {"hits": [
            {"_source": {"event": {"sensor": "http-honeypot"}, "honeypot": {"password": "SECRETVALUE", "body": "password=SECRETVALUE"}}},
            {"_source": {"event": {"sensor": "cowrie"}, "honeypot": {"password": "toor"}}}
        ]}});
        scrub_history_hits(&mut result);
        let text = result.to_string();
        assert!(!text.contains("SECRETVALUE"), "{text}");
        assert_eq!(result["hits"]["hits"][1]["_source"]["honeypot"]["password"], json!("toor"));
    }

    fn stored_login() -> Value {
        json!({
            "@timestamp": "2026-09-01T00:00:00Z",
            "event": {"sensor": "http-honeypot"},
            "honeypot": {
                "sensor": "http-honeypot",
                "src_ip": "203.0.113.9",
                "method": "POST",
                "path": "/wp-login.php",
                "body": format!("log=admin&pwd={SECRET}&wp-submit=Log+In"),
                "query": format!("redirect_to=/wp-admin&password={SECRET}"),
                "username": "admin",
                "password": SECRET,
                "credential_status": "extracted",
                "auth_outcome": "simulated"
            }
        })
    }

    fn rendered_csv() -> String {
        let row = row_from_source(&stored_login());
        csv_body(EVENTS_CSV_COLUMNS, &[events_csv_row(&row)])
    }

    #[test]
    fn a_stored_password_never_reaches_a_downloaded_cell() {
        let out = rendered_csv();
        assert!(!out.contains(SECRET), "a stored password reached the CSV: {out}");
    }

    #[test]
    fn the_column_width_holds_because_nobody_counted() {
        // The invariant this test exists to protect: `EVENTS_CSV_COLUMNS`
        // and `events_csv_row` are two hand-maintained lists, and #3213
        // added two entries to each. There is no type that ties them
        // together, so the pairing is asserted instead.
        let row = row_from_source(&stored_login());
        let cells = events_csv_row(&row);
        assert_eq!(
            cells.len(),
            EVENTS_CSV_COLUMNS.len(),
            "events.csv would have a header of {} columns and rows of {}",
            EVENTS_CSV_COLUMNS.len(),
            cells.len()
        );
    }

    #[test]
    fn the_two_new_axes_sit_next_to_the_account_and_not_next_to_the_value() {
        // Position is the whole mechanism here — a CSV has no field names, so
        // "credential_status" only describes the cell under it. This also
        // documents the deliberate order: account, value, was-there-one,
        // could-we-read-it, was-the-auth-real.
        let cells = events_csv_row(&row_from_source(&stored_login()));
        let at = |name: &str| EVENTS_CSV_COLUMNS.iter().position(|c| *c == name).unwrap();
        assert_eq!(cells[at("username")], "admin");
        assert_eq!(cells[at("password")], "", "a pre-scrub value reached a cell");
        assert_eq!(cells[at("credential_status")], "extracted");
        assert_eq!(cells[at("auth_outcome")], "simulated");
    }

    #[test]
    fn the_as_columns_read_the_fields_the_ingest_writes() {
        // #3704: field names as `_field_caps` reports them on honeypot-v2.
        let mut src = stored_login();
        src["source"] = json!({
            "as": {"asn": 14061, "organization_name": "DIGITALOCEAN-ASN"}
        });
        let cells = events_csv_row(&row_from_source(&src));
        let at = |name: &str| EVENTS_CSV_COLUMNS.iter().position(|c| *c == name).unwrap();
        assert_eq!(cells[at("asn")], "14061");
        assert_eq!(cells[at("organization")], "DIGITALOCEAN-ASN");
    }

    #[test]
    fn a_document_indexed_before_the_sensors_were_fixed_still_exports_clean() {
        // The scrubber reads what a document says, so a password captured
        // last month is redacted on download now, without a reindex. This is
        // the case that cannot be fixed sensor-side, which is why the
        // boundary exists at all.
        let mut src = stored_login();
        src["honeypot"]["credential_status"] = Value::Null;
        src["honeypot"]["auth_outcome"] = Value::Null;
        let out = csv_body(EVENTS_CSV_COLUMNS, &[events_csv_row(&row_from_source(&src))]);
        assert!(!out.contains(SECRET), "a historical password reached the CSV: {out}");
    }
}
