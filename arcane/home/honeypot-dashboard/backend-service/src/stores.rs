//! Store-backed endpoints reading the authoritative worker/dashboard index
//! families directly (campaigns-v1, attacker-clusters-v1, attackers-v1,
//! cowrie-ttylog-v1, dashboard-alert-state-v1,
//! dashboard-payload-inventory-v1). These carry the correlators' full
//! output — scores, explanations, acknowledge state — so the port shows
//! exactly what the Go tier shows, not an approximation.
//!
//! #1611 workstream E.10: `auth-events-worker-state`, `ml-worker-state`,
//! and the other `dashboard-*-state`/`*-worker-state` indices are each a
//! single worker's own resume cursor (last-processed offset/timestamp) —
//! operational bookkeeping with no per-event or per-operator meaning, the
//! same category as a Kafka consumer group's committed offset. They're
//! deliberately absent from the `generic` allowlist below and from every
//! other endpoint in this crate; this comment is that decision on record
//! so the census question doesn't reopen.

use crate::viewer_search;
use crate::contract;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::events::PAGE_WINDOW;
use crate::AppState;

#[derive(Deserialize)]
pub struct StoreQuery {
    #[serde(default)]
    pub offset: u64,
    #[serde(default = "default_size")]
    pub size: u64,
    /// Free-text Lucene query string (dead-letters' search box, elastic.go's
    /// deadLetters `q` param). Only dead-letters.tsx sends this today, but
    /// every generic-backed store list can use it — additive, ignored by
    /// callers that never set it.
    #[serde(default)]
    pub q: Option<String>,
    /// #1716: restrict the recordings list to one source address. The per-IP
    /// profile has always linked here with `?ip=`; until this it was silently
    /// ignored, because the list had no source column to filter on.
    #[serde(default)]
    pub ip: Option<String>,
    /// #2179: set to "sources" on /api/v1/payloads to append a whole-store
    /// per-source census (`source_buckets` + `source_other`) to the page.
    /// Other routes ignore this; the payloads handler is the only consumer,
    /// matching how `q`/`ip` grew here before it.
    /// `counts` on a generic store with a counted field (`count_field`)
    /// appends how many documents carry each of its values.
    #[serde(default)]
    pub aggs: Option<String>,
    /// One value of that counted field; the list holds only its documents.
    #[serde(default)]
    pub facet: Option<String>,
    /// The window of a store sorted by a date (store_window.rs): `all`, or a
    /// duration such as `24h` or `7d`. `from`/`to` replace it. Unset, the
    /// store is unbounded, as it always was.
    #[serde(default)]
    pub since: Option<String>,
    /// RFC 3339 window start, inclusive (replaces `since`).
    #[serde(default)]
    pub from: Option<String>,
    /// RFC 3339 window end, inclusive (replaces `since`).
    #[serde(default)]
    pub to: Option<String>,
    /// `cursor` pages by search_after on one point-in-time snapshot, newest
    /// first, past the 10,000-row offset window; the answer carries `next`.
    #[serde(default)]
    pub paging: Option<String>,
    /// The `next` cursor of the page before, with `paging=cursor`.
    #[serde(default)]
    pub after: Option<String>,
}

/// Terms-agg bucket count for payloads' source census. Larger than any
/// realistic distinct-source population (dionaea/cowrie/scripts plus
/// per-directory labels), with `source_other` disclosed on top (#2179).
pub(crate) const SOURCES_AGG_TERMS: usize = 50;

/// #430: the payload inventory's kind and platform filters. `kind` takes the
/// machine code (`KindCode`: pe-dll, elf-exe, text, shell), `platform` the
/// `Platform` value (Windows, Linux, Unknown). Both take a comma-separated
/// list, so one URL holds a multi-select.
#[derive(Deserialize, Default)]
pub struct PayloadFilters {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
}

const FACET_VALUES_MAX: usize = 32;
const KIND_AGG_TERMS: usize = 50;
const PLATFORM_AGG_TERMS: usize = 20;

/// The values in one comma-separated list. A value must be a plain token
/// (letters, digits, `-`, `_`, `.` and space): the codes and platform names
/// are, and anything else could widen a term query, so it is refused.
pub(crate) fn facet_values(raw: Option<&str>) -> Result<Vec<String>, String> {
    let Some(text) = raw else { return Ok(Vec::new()) };
    let values: Vec<String> = text.split(',').map(str::trim).filter(|value| !value.is_empty()).map(str::to_string).collect();
    if values.len() > FACET_VALUES_MAX {
        return Err(format!("at most {FACET_VALUES_MAX} values per filter"));
    }
    if values.iter().any(|value| !value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))) {
        return Err("kind and platform take plain values, separated by commas".to_string());
    }
    Ok(values)
}

/// The filter clause for the kind and platform lists; None when neither is set.
pub(crate) fn facet_filter(filters: &PayloadFilters) -> Result<Option<Value>, String> {
    let mut clauses = Vec::new();
    let kinds = facet_values(filters.kind.as_deref())?;
    if !kinds.is_empty() {
        clauses.push(json!({"terms": {"KindCode": kinds}}));
    }
    let platforms = facet_values(filters.platform.as_deref())?;
    if !platforms.is_empty() {
        clauses.push(json!({"terms": {"Platform": platforms}}));
    }
    Ok((!clauses.is_empty()).then(|| json!({"bool": {"filter": clauses}})))
}

/// The option-count aggregations asked by `aggs` (a comma list of `sources`,
/// `kinds`, `platforms`). The counts are over the window, not the filters:
/// each option shows how many payloads of the range it would select.
pub(crate) fn facet_aggs(wanted: &[&str]) -> serde_json::Map<String, Value> {
    let mut aggs = serde_json::Map::new();
    if wanted.contains(&"kinds") {
        aggs.insert("kinds".into(), json!({"terms": {"field": "KindCode", "size": KIND_AGG_TERMS}, "aggs": {"label": {"terms": {"field": "Kind", "size": 1}}}}));
    }
    if wanted.contains(&"platforms") {
        aggs.insert("platforms".into(), json!({"terms": {"field": "Platform", "size": PLATFORM_AGG_TERMS}}));
    }
    aggs
}

fn default_size() -> u64 {
    25
}

/// A refusal of the operator's search text, on its way through a store read.
#[derive(Debug, thiserror::Error)]
#[error("{1}")]
struct TextRefused(StatusCode, String);

fn bad_gateway(error: anyhow::Error) -> (StatusCode, String) {
    if let Some(TextRefused(status, message)) = error.downcast_ref() {
        return (*status, message.clone());
    }
    // #3984 (947900813): the store's error text (index names, shard detail,
    // payloads) stays in the server log; the caller gets a generic answer.
    tracing::error!(error = %error, "store read failed");
    (StatusCode::BAD_GATEWAY, "store unavailable".into())
}

fn bad_request(message: String) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, message)
}

/// A store read's failure: an expired cursor is the caller's to restart (410),
/// a cursor from another list is the caller's mistake (400), anything else is
/// Elasticsearch's (502).
fn store_error(error: anyhow::Error) -> (StatusCode, String) {
    let text = error.to_string();
    if text == crate::store_window::CURSOR_EXPIRED {
        return (StatusCode::GONE, text);
    }
    if text == crate::store_window::CURSOR_FOREIGN {
        return (StatusCode::BAD_REQUEST, text);
    }
    bad_gateway(error)
}

/// Refuses a window or a cursor the store cannot read, before any search runs.
fn check_store_query(q: &StoreQuery, sort_field: &str) -> Result<(), (StatusCode, String)> {
    crate::store_window::window_clause(sort_field, q.since.as_deref(), q.from.as_deref(), q.to.as_deref()).map_err(bad_request)?;
    if let Some(after) = q.after.as_deref().filter(|text| !text.is_empty()) {
        crate::store_window::check_cursor_shape(after).map_err(bad_request)?;
    }
    Ok(())
}

/// The sort every store list is paged by: the store's own field, then a
/// deterministic tiebreak.
///
/// Both keys are load-bearing.
///
/// `unmapped_type` keeps a store whose index does not exist yet from
/// erroring -- but it also means a *misspelled* field sorts every document
/// as null instead of failing. That is how three lists shipped in no order
/// at all: ml-anomalies asked for "timestamp" where the worker writes
/// "@timestamp", auth-events asked for "last_seen" where Keycloak writes
/// "@timestamp", and static-analysis asked for "Analysis.GeneratedUTC",
/// which its documents do not carry in any spelling. It has to match the
/// field's real type, or a keyword sort reintroduces the same silent no-op.
///
/// The tiebreak is what makes paging correct rather than merely tidy.
/// `from`/`size` over a sort with ties leaves the order within a tie
/// undefined, so the same document can come back on two pages while another
/// is never shown at all -- and an all-null sort is one giant tie. `_doc` is
/// the cheapest total order Elasticsearch offers.
fn sort_spec(sort_field: &str, unmapped_type: &str) -> Value {
    json!([
        {sort_field: {"order": "desc", "unmapped_type": unmapped_type}},
        {"_doc": {"order": "asc"}}
    ])
}

/// Generic hits page: {"total": N, "rows": [ _source... ]}. The BFF/routes
/// know each store's shape; this tier guarantees ordering + paging.
async fn store_page(
    state: &AppState,
    indices: &[&str],
    sort_field: &str,
    unmapped_type: &str,
    q: &StoreQuery,
    extra_filter: Option<Value>,
) -> anyhow::Result<Value> {
    store_page_excluding(state, indices, (sort_field, unmapped_type), q, extra_filter, &[], None).await
}

/// Where the page starts. Elasticsearch refuses a page that reaches past the
/// `PAGE_WINDOW` rows, so a later one answers the last page it can serve, and
/// every answer says where it starts (as events.rs does).
fn window_start(q: &StoreQuery) -> u64 {
    q.offset.min(PAGE_WINDOW - q.size.min(100))
}

/// One page of a store list: all matches, how many of them can be paged to,
/// and where this page starts.
fn page_answer(total: u64, q: &StoreQuery, rows: Vec<Value>) -> Value {
    json!({"total": total, "pageable": total.min(PAGE_WINDOW), "offset": window_start(q), "rows": rows})
}

/// The field a generic store counts its documents by (`aggs=counts`) and
/// narrows to one value of (`facet=`).
fn count_field(name: &str) -> Option<&'static str> {
    match name {
        "agent-campaigns" => Some("matched_categories.keyword"),
        "problem-reports" => Some("status"),
        _ => None,
    }
}

/// Adds the counts and the one chosen value to a list search. The value is a
/// post filter: the counts stay those of the whole list, so the other values
/// keep their numbers while one is chosen.
fn with_counts(body: &mut Value, field: &str, q: &StoreQuery) {
    if q.aggs.as_deref() == Some("counts") {
        body["aggs"] = json!({"counts": {"terms": {"field": field, "size": 50}}});
    }
    if let Some(value) = q.facet.as_deref().filter(|value| !value.is_empty()) {
        body["post_filter"] = json!({"term": {field: value}});
    }
}

/// The clause for `?q=` over a store, by the operator's role.
async fn store_text(state: &AppState, indices: &[&str], q: &StoreQuery) -> anyhow::Result<Option<Value>> {
    let Some(text) = q.q.as_deref().map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    let clause = viewer_search::text_clause(state, indices, text, viewer_search::STORES).await;
    clause.map(Some).map_err(|(status, message)| TextRefused(status, message).into())
}

/// The request body every store list search sends: paging, sort, query and
/// -- when a store config lists any -- the `_source.excludes` that keep
/// credential-shaped fields like canarytokens' `auth_token` out of the
/// response entirely. Elasticsearch drops excluded fields before `_source`
/// is built, so nothing downstream of this request can leak what never
/// arrived. Split out from `store_page_excluding` so the wiring itself is
/// unit-testable without a live cluster.
fn store_search_body(
    sort_field: &str,
    unmapped_type: &str,
    q: &StoreQuery,
    filter: Option<Value>,
    excludes: &[&str],
) -> Value {
    let query = filter.unwrap_or_else(|| json!({"match_all": {}}));
    let mut body = json!({
        "from": window_start(q),
        "size": q.size.min(100),
        "track_total_hits": true,
        "sort": sort_spec(sort_field, unmapped_type),
        "query": query
    });
    if !excludes.is_empty() {
        body["_source"] = json!({"excludes": excludes});
    }
    body
}

async fn store_page_excluding(
    state: &AppState,
    indices: &[&str],
    (sort_field, unmapped_type): (&str, &str),
    q: &StoreQuery,
    extra_filter: Option<Value>,
    excludes: &[&str],
    counted: Option<&str>,
) -> anyhow::Result<Value> {
    // A store sorted by a date is a time-bound list: its window bounds the
    // query (the handlers validate it first, so a refusal here is not expected).
    let window = if unmapped_type == "date" {
        crate::store_window::window_clause(sort_field, q.since.as_deref(), q.from.as_deref(), q.to.as_deref()).map_err(anyhow::Error::msg)?
    } else {
        None
    };
    let filter = match extra_filter {
        Some(filter) => Some(filter),
        None => store_text(state, indices, q).await?,
    };
    let mut body = store_search_body(sort_field, unmapped_type, q, filter, excludes);
    if let Some(clause) = window {
        body["query"] = json!({"bool": {"filter": [clause, body["query"].clone()]}});
    }
    if let Some(field) = counted {
        with_counts(&mut body, field, q);
    }
    store_answer(state, indices, body, q).await
}

/// Runs a list search and answers its page: by cursor when the caller asks for
/// one, else by offset.
async fn store_answer(state: &AppState, indices: &[&str], body: Value, q: &StoreQuery) -> anyhow::Result<Value> {
    if q.paging.as_deref() == Some("cursor") {
        let size = q.size.clamp(1, 100);
        let page = state.es.search_cursor(indices, body, size, q.after.as_deref()).await?;
        let rows: Vec<Value> = page.hits.iter().map(store_row).collect();
        return Ok(json!({"total": page.total, "rows": rows, "next": page.next}));
    }
    let result = state.es.search_index(indices, body).await?;
    let total = result["hits"]["total"]["value"].as_u64().unwrap_or(0);
    let rows: Vec<Value> = result["hits"]["hits"].as_array().map(|hits| hits.iter().map(store_row).collect()).unwrap_or_default();
    let mut page = page_answer(total, q, rows);
    if let Some(buckets) = result["aggregations"]["counts"]["buckets"].as_array() {
        page["counts"] = buckets.iter().map(|b| json!({"key": b["key"], "count": b["doc_count"]})).collect();
    }
    Ok(page)
}

/// One store row: the hit's document, with its id riding along.
fn store_row(hit: &Value) -> Value {
    // _doc_id rides along for row-level actions (e.g. the ML anomaly ack
    // keys on the anomalies page).
    let mut row = hit["_source"].clone();
    row["_doc_id"] = hit["_id"].clone();
    row
}

#[utoipa::path(
    get,
    path = "/api/v1/campaigns",
    summary = "Campaign store.",
    params(
        ("offset" = inline(Option<contract::NonNegativeInt>), Query, description = "Result window start."),
        ("size" = inline(Option<contract::PositiveInt>), Query, description = "Page size."),
        ("q" = inline(Option<String>), Query, description = "Free-text Lucene query string. A viewer's text finds whole words and values; parts of words need administrator rights."),
        ("ip" = inline(Option<String>), Query, description = "Narrow to one source address."),
        ("aggs" = inline(Option<String>), Query, description = "`sources` adds the payload-inventory source buckets; anything else is ignored."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 403, description = "A viewer: the search text names a field only an administrator reads, or asks for a part of a word (`*`, `?`, a regular expression, a fuzzy word, a comparison of texts); the text says which.", body = String, content_type = "text/plain"),
        (status = 503, description = "A viewer: the search took longer than 10 seconds, or too many viewers' searches are running; the text says which.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn campaigns(
    State(state): State<AppState>,
    Query(q): Query<StoreQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    store_page(&state, &["campaigns-v1"], "score", "long", &q, None)
        .await
        .map(Json)
        .map_err(bad_gateway)
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters",
    summary = "Attacker-cluster store.",
    params(
        ("offset" = inline(Option<contract::NonNegativeInt>), Query, description = "Result window start."),
        ("size" = inline(Option<contract::PositiveInt>), Query, description = "Page size."),
        ("q" = inline(Option<String>), Query, description = "Free-text Lucene query string. A viewer's text finds whole words and values; parts of words need administrator rights."),
        ("ip" = inline(Option<String>), Query, description = "Narrow to one source address."),
        ("aggs" = inline(Option<String>), Query, description = "`sources` adds the payload-inventory source buckets; anything else is ignored."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 403, description = "A viewer: the search text names a field only an administrator reads, or asks for a part of a word (`*`, `?`, a regular expression, a fuzzy word, a comparison of texts); the text says which.", body = String, content_type = "text/plain"),
        (status = 503, description = "A viewer: the search took longer than 10 seconds, or too many viewers' searches are running; the text says which.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn clusters(
    State(state): State<AppState>,
    Query(q): Query<StoreQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    store_page(&state, &["attacker-clusters-v1"], "events", "long", &q, None)
        .await
        .map(Json)
        .map_err(bad_gateway)
}

#[utoipa::path(
    get,
    path = "/api/v1/attackers",
    summary = "Attacker-entity store.",
    params(
        ("offset" = inline(Option<contract::NonNegativeInt>), Query, description = "Result window start."),
        ("size" = inline(Option<contract::PositiveInt>), Query, description = "Page size."),
        ("q" = inline(Option<String>), Query, description = "Free-text Lucene query string. A viewer's text finds whole words and values; parts of words need administrator rights."),
        ("ip" = inline(Option<String>), Query, description = "Narrow to one source address."),
        ("aggs" = inline(Option<String>), Query, description = "`sources` adds the payload-inventory source buckets; anything else is ignored."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 403, description = "A viewer: the search text names a field only an administrator reads, or asks for a part of a word (`*`, `?`, a regular expression, a fuzzy word, a comparison of texts); the text says which.", body = String, content_type = "text/plain"),
        (status = 503, description = "A viewer: the search took longer than 10 seconds, or too many viewers' searches are running; the text says which.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn attackers(
    State(state): State<AppState>,
    Query(q): Query<StoreQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    store_page(&state, &["attackers-v1"], "events", "long", &q, None)
        .await
        .map(Json)
        .map_err(bad_gateway)
}

/// GET /api/v1/recordings — one row per *recorded session*.
///
/// #1716: this used to page over `cowrie-ttylog-v1`, which is content-
/// addressed: the document `_id` is the sha256 of the recording's bytes. Bot
/// traffic is repetitive enough that identical sessions collapse onto one
/// document — 111,845 distinct sessions across 171 distinct recordings when
/// measured, one of which was produced by 28,479 sessions from 8 different
/// source IPs. Attribution columns on that list could only ever show one
/// arbitrarily-chosen session's address as though it were the answer.
///
/// The Go dashboard never had this problem because recordings.html listed one
/// row per `cowrie.log.closed` **event**, so every row genuinely had one
/// session and one address. Same-looking table, different unit. This restores
/// that unit.
///
/// Everything the list renders is native to the close event — `shasum`,
/// `size`, `duration_ms`, `session` — so there is no join and no per-row
/// lookup. The replay pane still keys on `shasum` against `cowrie-ttylog-v1`,
/// which remains the right place for the bytes: many sessions, one recording.
#[utoipa::path(
    get,
    path = "/api/v1/recordings",
    summary = "TTY recording store.",
    description = "One row per recorded session, newest first. `size_display` and `duration_display` are the values written out (`4.0 KB`, `5 m 3 s`), beside the raw `size_bytes` and `duration_ms`.",
    params(
        ("offset" = inline(Option<contract::NonNegativeInt>), Query, description = "Result window start."),
        ("size" = inline(Option<contract::PositiveInt>), Query, description = "Page size."),
        ("q" = inline(Option<String>), Query, description = "Free-text Lucene query string. A viewer's text finds whole words and values; parts of words need administrator rights."),
        ("ip" = inline(Option<String>), Query, description = "Narrow to one source address."),
        ("aggs" = inline(Option<String>), Query, description = "`sources` adds the payload-inventory source buckets; anything else is ignored."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn recordings(
    State(state): State<AppState>,
    Query(q): Query<StoreQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let size = q.size.min(100);
    let mut filter = vec![json!({"term": {"honeypot.eventid": "cowrie.log.closed"}})];
    if let Some(ip) = q.ip.as_deref().filter(|value| !value.is_empty()) {
        filter.push(json!({"term": {"source.ip": ip}}));
    }
    let body = json!({
        "from": window_start(&q),
        "size": size,
        "track_total_hits": true,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": [
            "@timestamp", "source.ip", "source.geo.country_iso_code",
            "honeypot.session", "honeypot.shasum", "honeypot.size", "honeypot.duration_ms"
        ],
        // #2145: a healthcheck session against cowrie closes like a real
        // one and would render as a recordings row with empty shasum and
        // country; attacker-facing list, so probes stay out.
        "query": {"bool": {
            "filter": filter,
            "must_not": [crate::es::internal_probe_exclusion()]
        }}
    });
    let result = state
        .es
        .search_index(&["honeypot-v2-*"], body)
        .await
        .map_err(bad_gateway)?;
    let total = result["hits"]["total"]["value"].as_u64().unwrap_or(0);
    let rows: Vec<Value> = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|hit| recording_row(&hit["_source"]))
        .collect();
    Ok(Json(page_answer(total, &q, rows)))
}

/// One recorded session of the list, from its close event.
fn recording_row(source: &Value) -> Value {
    let honeypot = &source["honeypot"];
    // The tunnel endpoint appears here on 18% of close events, where
    // enrichment did not rewrite the address (#1714). Rendering it as
    // the attacker invites an operator to investigate our own
    // infrastructure, so it is reported as no attribution at all.
    // A relay address means enrichment did not recover the client;
    // do not present the relay as the attacker (#1714).
    let raw_ip = source["source"]["ip"].as_str().unwrap_or("");
    let src_ip = if raw_ip.is_empty() || raw_ip == crate::fleet::tunnel_peer_ip() {
        ""
    } else {
        raw_ip
    };
    let size = honeypot["size"].as_u64().unwrap_or(0);
    let duration = honeypot["duration_ms"].as_u64().unwrap_or(0);
    json!({
        "when": source["@timestamp"].as_str().unwrap_or(""),
        "src_ip": src_ip,
        // ISO alpha-2, matching every other country badge in the
        // dashboard: the badge shows the code, lib/country.ts resolves
        // the full name into its tooltip (#1718).
        "country": source["source"]["geo"]["country_iso_code"].as_str().unwrap_or(""),
        "session": honeypot["session"].as_str().unwrap_or(""),
        "shasum": honeypot["shasum"].as_str().unwrap_or(""),
        "size_bytes": size,
        "size_display": crate::display::bytes(size),
        "duration_ms": duration,
        "duration_display": crate::display::duration_ms(i64::try_from(duration).unwrap_or(i64::MAX)),
    })
}

const ALERT_INDEX: &str = "dashboard-alert-state-v1";

/// What `/api/v1/alerts` takes beside the store parameters (dash#846).
#[derive(Deserialize, Default)]
pub struct AlertFilters {
    /// Text to find in an alert's message or key, in any case.
    #[serde(default)]
    pub text: Option<String>,
    /// `new` (not acknowledged) or `acknowledged`; unset or `all` is both.
    #[serde(default)]
    pub state: Option<String>,
}

/// The most characters of `text` an alert search reads.
const ALERT_TEXT_MAX: usize = 120;

/// The open alerts, as every other read of this store counts them: an alert
/// without the flag was never acknowledged.
fn acknowledged_clause(acknowledged: bool) -> Value {
    let flag = json!({"term": {"Acknowledged": true}});
    if acknowledged { flag } else { json!({"bool": {"must_not": [flag]}}) }
}

fn alert_state_clause(state: Option<&str>) -> Result<Option<Value>, String> {
    match state.map(str::trim) {
        None | Some("") | Some("all") => Ok(None),
        Some("new") => Ok(Some(acknowledged_clause(false))),
        Some("acknowledged") => Ok(Some(acknowledged_clause(true))),
        Some(_) => Err("state must be new, acknowledged or all".into()),
    }
}

/// `*text*`, with the operator's own `*`, `?` and `\` taken literally.
fn contains_pattern(text: &str) -> Value {
    let mut pattern = String::from("*");
    for c in text.chars() {
        if matches!(c, '*' | '?' | '\\') {
            pattern.push('\\');
        }
        pattern.push(c);
    }
    pattern.push('*');
    json!({"value": pattern, "case_insensitive": true})
}

/// Alerts whose message or key contains `text`, exactly as typed but in any
/// case. None when there is nothing to look for.
///
/// `Message` is an analyzed field, so it can only be asked for its words. The
/// whole text is therefore compared with the stored message
/// ([`alert_runtime`]), and to keep that from reading every document of the
/// store, the message must first hold each run of ASCII letters and digits of
/// `text` inside one of its words, which the index answers. (A run cannot be
/// split over two words: the analyzer never cuts between two letters or
/// digits, except in a word of more than 255 characters.)
///
/// A viewer's text is the whole key, or whole words of the message in their
/// order (`viewer_search`).
pub(crate) fn alert_text_filter(text: Option<&str>) -> Option<Value> {
    let needle: String = text?.trim().chars().take(ALERT_TEXT_MAX).collect();
    let needle = needle.trim_end();
    if needle.is_empty() {
        return None;
    }
    if crate::credential_view::accounts_only() {
        return Some(json!({"bool": {
            "should": [{"term": {"Key": {"value": needle, "case_insensitive": true}}}, {"match_phrase": {"Message": needle}}],
            "minimum_should_match": 1
        }}));
    }
    let mut message: Vec<Value> = needle
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|run| !run.is_empty())
        .map(|run| json!({"wildcard": {"Message": contains_pattern(run)}}))
        .collect();
    message.push(json!({"wildcard": {MESSAGE_WHOLE: contains_pattern(needle)}}));
    Some(json!({"bool": {
        "should": [
            {"wildcard": {"Key": contains_pattern(needle)}},
            {"bool": {"filter": message}}
        ],
        "minimum_should_match": 1
    }}))
}

const MESSAGE_WHOLE: &str = "message_whole";

/// The stored message as one value, for [`alert_text_filter`].
fn alert_runtime() -> Value {
    json!({MESSAGE_WHOLE: {
        "type": "keyword",
        "script": {"source": "def m = params._source.Message; if (m != null) { emit(m.toString()); }"}
    }})
}

/// Every clause at once; the whole store when there is none.
fn all_of(clauses: Vec<Value>) -> Value {
    if clauses.is_empty() { json!({"match_all": {}}) } else { json!({"bool": {"filter": clauses}}) }
}

/// One search that counts the window's alerts by state: `counts` over the
/// whole window, `matching` over those the text also finds.
fn alert_counts_body(window: Option<Value>, text: Option<Value>) -> Value {
    let by_state = json!({
        "new": {"filter": acknowledged_clause(false)},
        "acknowledged": {"filter": acknowledged_clause(true)}
    });
    let mut aggs = by_state.clone();
    if let Some(text) = &text {
        aggs["matching"] = json!({"filter": text, "aggs": by_state});
    }
    let mut body = json!({"size": 0, "track_total_hits": true, "query": all_of(window.into_iter().collect()), "aggs": aggs});
    if text.is_some() {
        body["runtime_mappings"] = alert_runtime();
    }
    body
}

fn alert_counts(aggs: &Value) -> Value {
    let count = |name: &str| aggs[name]["doc_count"].as_u64().unwrap_or(0);
    let (new, acknowledged) = (count("new"), count("acknowledged"));
    json!({"all": new + acknowledged, "new": new, "acknowledged": acknowledged})
}

#[utoipa::path(
    get,
    path = "/api/v1/alerts",
    summary = "Alert-state store.",
    description = "Newest first by `LastSeen`. `text` and `state` narrow the list before it is paged, so an alert older than the first page is found; `total` counts what they leave. `aggs=counts` adds `counts` ({all, new, acknowledged} over the whole window, whatever the filters) and `matching` (the same over the alerts `text` finds; equal to `counts` without a text).",
    params(
        ("offset" = inline(Option<contract::NonNegativeInt>), Query, description = "Result window start."),
        ("size" = inline(Option<contract::PositiveInt>), Query, description = "Page size."),
        ("q" = inline(Option<String>), Query, description = "Free-text Lucene query string. A viewer's text finds whole words and values; parts of words need administrator rights."),
        ("text" = inline(Option<String>), Query, description = "Keeps the alerts whose message or key contains this text, in any case. Plain text, not a Lucene query; the first 120 characters count. A viewer's text is the whole message or key."),
        ("state" = inline(Option<String>), Query, description = "`new` (not acknowledged), `acknowledged`, or `all` (the default)."),
        ("ip" = inline(Option<String>), Query, description = "Narrow to one source address."),
        ("aggs" = inline(Option<String>), Query, description = "`counts` adds the counts by state over the whole window; anything else is ignored."),
        ("since" = inline(Option<String>), Query, description = "Window of a store sorted by a date: `all`, or a duration such as `24h` or `7d`. from/to replace it. Unset, the store is unbounded."),
        ("from" = inline(Option<String>), Query, description = "Window start, RFC 3339, inclusive. Replaces since."),
        ("to" = inline(Option<String>), Query, description = "Window end, RFC 3339, inclusive. Replaces since."),
        ("paging" = inline(Option<String>), Query, description = "`cursor` pages by search_after on one point-in-time snapshot, newest first, past the 10,000-row offset window; the answer carries `next`."),
        ("after" = inline(Option<String>), Query, description = "The `next` cursor of the page before (with paging=cursor), sent with the same filters. A cursor older than two minutes is answered 410."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 403, description = "A viewer: the search text names a field only an administrator reads, or asks for a part of a word (`*`, `?`, a regular expression, a fuzzy word, a comparison of texts); the text says which.", body = String, content_type = "text/plain"),
        (status = 503, description = "A viewer: the search took longer than 10 seconds, or too many viewers' searches are running; the text says which.", body = String, content_type = "text/plain"),
        (status = 410, description = "The cursor's snapshot has expired; start the list again.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn alerts(
    State(state): State<AppState>,
    Query(q): Query<StoreQuery>,
    Query(filters): Query<AlertFilters>,
) -> Result<Json<Value>, (StatusCode, String)> {
    check_store_query(&q, "LastSeen")?;
    let by_state = alert_state_clause(filters.state.as_deref()).map_err(bad_request)?;
    if crate::credential_view::accounts_only() {
        viewer_search::whole_words(filters.text.as_deref().unwrap_or_default())?;
    }
    let text = alert_text_filter(filters.text.as_deref());
    let window = crate::store_window::window_clause("LastSeen", q.since.as_deref(), q.from.as_deref(), q.to.as_deref()).map_err(bad_request)?;
    let lucene = store_text(&state, &[ALERT_INDEX], &q).await.map_err(store_error)?;
    let clauses: Vec<Value> = lucene
        .into_iter()
        .chain(by_state)
        .chain(text.clone())
        .collect();
    let mut body = store_search_body("LastSeen", "date", &q, Some(all_of(window.clone().into_iter().chain(clauses).collect())), &[]);
    if text.is_some() {
        body["runtime_mappings"] = alert_runtime();
    }
    let page = store_answer(&state, &[ALERT_INDEX], body, &q);
    if q.aggs.as_deref() != Some("counts") {
        return page.await.map(Json).map_err(store_error);
    }
    let counted = state.es.search_index(&[ALERT_INDEX], alert_counts_body(window, text));
    let (page, counted) = tokio::join!(page, counted);
    let (mut page, counted) = (page.map_err(store_error)?, counted.map_err(bad_gateway)?);
    let aggs = &counted["aggregations"];
    page["counts"] = alert_counts(aggs);
    page["matching"] = if aggs["matching"].is_object() { alert_counts(&aggs["matching"]) } else { page["counts"].clone() };
    Ok(Json(page))
}

/// The payload inventory's free-text search (`?q=` on /api/v1/payloads).
///
/// The inventory's keyword fields are case-sensitive to a wildcard, so each
/// term runs with `case_insensitive`. A value that is all hex digits also
/// matches the hash by prefix, which is how an operator finds a sample from
/// the start of its SHA-256. `*`, `?` and `\` are stripped from the input
/// so the operator's text can never widen a wildcard or break the query.
/// Blank input (nothing left after stripping) returns `None`, so the route
/// lists the inventory unfiltered.
///
/// A viewer's text is a whole value, or whole words of the analysis path
/// (`viewer_search`).
pub(crate) fn payload_search_filter(text: &str) -> Option<Value> {
    let needle: String = text
        .chars()
        .filter(|c| !matches!(c, '*' | '?' | '\\'))
        .take(120)
        .collect::<String>()
        .trim()
        .to_lowercase();
    if needle.is_empty() {
        return None;
    }
    let whole = crate::credential_view::accounts_only();
    let holds = |field: &str| {
        if whole {
            json!({"term": {field: {"value": needle, "case_insensitive": true}}})
        } else {
            json!({"wildcard": {field: {"value": format!("*{needle}*"), "case_insensitive": true}}})
        }
    };
    let mut should = vec![
        holds("Kind"),
        holds("KindCode"),
        holds("Platform"),
        holds("MIME"),
        holds("Sources"),
        json!({"match": {"AnalysisPath": needle}}),
    ];
    if needle.chars().all(|c| c.is_ascii_hexdigit()) {
        should.push(if whole { json!({"term": {"Hash": needle}}) } else { json!({"prefix": {"Hash": needle}}) });
    }
    Some(json!({"bool": {"should": should, "minimum_should_match": 1}}))
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads",
    summary = "Captured-payload store.",
    params(
        ("offset" = inline(Option<contract::NonNegativeInt>), Query, description = "Result window start."),
        ("size" = inline(Option<contract::PositiveInt>), Query, description = "Page size."),
        ("q" = inline(Option<String>), Query, description = "Free text, matched case-insensitively against the hash prefix, kind, kind code, platform, MIME type, source and analysis path. Not a Lucene query on this route. A viewer's text is a whole value."),
        ("ip" = inline(Option<String>), Query, description = "Narrow to one source address."),
        ("aggs" = inline(Option<String>), Query, description = "Comma list of counts over the window: `sources` (the source buckets), `kinds` (kind_buckets: key = KindCode, label, count), `platforms` (platform_buckets: key, count). Anything else is ignored."),
        ("kind" = inline(Option<String>), Query, description = "Comma list of KindCode values to keep (for example `pe-dll,elf-exe`). Multi-select, combined with the other filters and the window (#430)."),
        ("platform" = inline(Option<String>), Query, description = "Comma list of Platform values to keep (for example `Windows,Linux`). Multi-select, combined with the other filters and the window (#430)."),
        ("since" = inline(Option<String>), Query, description = "Window of a store sorted by a date: `all`, or a duration such as `24h` or `7d`. from/to replace it. Unset, the store is unbounded."),
        ("from" = inline(Option<String>), Query, description = "Window start, RFC 3339, inclusive. Replaces since."),
        ("to" = inline(Option<String>), Query, description = "Window end, RFC 3339, inclusive. Replaces since."),
        ("paging" = inline(Option<String>), Query, description = "`cursor` pages by search_after on one point-in-time snapshot, newest first, past the 10,000-row offset window; the answer carries `next`."),
        ("after" = inline(Option<String>), Query, description = "The `next` cursor of the page before (with paging=cursor). A cursor older than two minutes is answered 410."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "A viewer: the search text asks for a part of a word (`*`, `?`); the text says so.", body = String, content_type = "text/plain"),
        (status = 503, description = "A viewer: the search took longer than 10 seconds, or too many viewers' searches are running; the text says which.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 410, description = "The cursor's snapshot has expired; start the list again.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn payloads(
    State(state): State<AppState>,
    Query(q): Query<StoreQuery>,
    Query(facets): Query<PayloadFilters>,
) -> Result<Json<Value>, (StatusCode, String)> {
    // The payload picker searches the whole inventory, not just the first
    // page it loads, so `q` here is free text rather than the generic
    // Lucene string every other store takes (see payload_search_filter).
    // Blank input is the unfiltered inventory, not the raw text as Lucene.
    if crate::credential_view::accounts_only() {
        viewer_search::whole_words(q.q.as_deref().unwrap_or_default())?;
    }
    let text = q.q.as_deref().and_then(payload_search_filter).unwrap_or_else(|| json!({"match_all": {}}));
    // #430: kind and platform narrow the same list, and the cursor pages it.
    let filter = match facet_filter(&facets).map_err(bad_request)? {
        Some(clause) => json!({"bool": {"filter": [text, clause]}}),
        None => text,
    };
    check_store_query(&q, "MtimeUTC")?;
    let mut page = store_page(&state, &["dashboard-payload-inventory-v1"], "MtimeUTC", "date", &q, Some(filter))
        .await
        .map_err(store_error)?;
    // #2179: opt-in whole-store source census (`?aggs=sources`) behind one
    // terms aggregation. The filter chips used to discover sources from the
    // first loaded page only -- a source that appeared nowhere in page 1 got
    // no chip at all, so rarer captures were present but unfilterable -- and
    // each chip cost its own size=1 round-trip. The agg returns every
    // Sources value on record with its exact count; `source_other` carries
    // sum_other_doc_count so the UI can still say "+N more" if the terms
    // size itself ever becomes the bound.
    // The census counts the same window the list shows; `aggs` names what to count.
    let wanted_text = q.aggs.clone().unwrap_or_default();
    let wanted: Vec<&str> = wanted_text.split(',').map(str::trim).collect();
    let mut census = facet_aggs(&wanted);
    if wanted.contains(&"sources") {
        census.insert("sources".into(), json!({"terms": {"field": "Sources", "size": SOURCES_AGG_TERMS}}));
    }
    if !census.is_empty() {
        let window = crate::store_window::window_clause("MtimeUTC", q.since.as_deref(), q.from.as_deref(), q.to.as_deref()).map_err(bad_request)?;
        let result = state
            .es
            .search_index(
                &["dashboard-payload-inventory-v1"],
                json!({
                    "size": 0,
                    "query": window.unwrap_or_else(|| json!({"match_all": {}})),
                    "aggs": Value::Object(census)
                }),
            )
            .await
            .map_err(bad_gateway)?;
        if wanted.contains(&"sources") {
            page["source_buckets"] = result["aggregations"]["sources"]["buckets"].clone();
            page["source_other"] = result["aggregations"]["sources"]["sum_other_doc_count"].clone();
        }
        if wanted.contains(&"kinds") {
            page["kind_buckets"] = Value::Array(
                result["aggregations"]["kinds"]["buckets"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|bucket| json!({"key": bucket["key"], "count": bucket["doc_count"], "label": bucket["label"]["buckets"][0]["key"]}))
                    .collect(),
            );
        }
        if wanted.contains(&"platforms") {
            page["platform_buckets"] = Value::Array(
                result["aggregations"]["platforms"]["buckets"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|bucket| json!({"key": bucket["key"], "count": bucket["doc_count"]}))
                    .collect(),
            );
        }
    }
    Ok(Json(page))
}

#[derive(Deserialize)]
pub struct AckBody {
    pub ack: bool,
}

#[utoipa::path(
    post,
    path = "/api/v1/alerts/{key}/ack",
    summary = "Acknowledge one alert.",
    params(
        ("key" = inline(String), Path, description = "Alert-state document key (the hashified signature triple)."),
    ),
    request_body(content = inline(serde_json::Value), description = "Deserialized by the handler into `AckBody`. The shape is left open here on purpose -- see the module doc."),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "Well-formed but unprocessable. Two causes, both text/plain: the Json<T> extractor refused the body before the handler ran, or the route's own domain check rejected the reference it was asked to resolve (the reports store answers this for an unresolvable scope or an unexpected storage failure).", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// POST /api/v1/alerts/{key}/ack — flip one alert's Acknowledged flag
/// (dashboard-alert-state-v1 doc id == alert key), the ported
/// alertManager.acknowledge.
pub async fn acknowledge(
    State(state): State<AppState>,
    axum::extract::Path(key): axum::extract::Path<String>,
    Json(body): Json<AckBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    state
        .es
        .update_doc(ALERT_INDEX, &key, json!({"Acknowledged": body.ack}))
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(json!({"ok": true, "key": key, "ack": body.ack})))
}

/// How many alerts one step of the bulk acknowledge changes, and how long the
/// steps go on: a caller waits at most 30 s for its answer.
const ACK_ALL_BATCH: u64 = 10_000;
const ACK_ALL_BUDGET: std::time::Duration = std::time::Duration::from_secs(15);

#[derive(Deserialize)]
pub struct AckAllBody {
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
    /// The preview's `as_of`. Without it the call only counts.
    #[serde(default)]
    as_of: Option<String>,
}

#[utoipa::path(
    post,
    path = "/api/v1/alerts/ack-all",
    summary = "Acknowledge every open alert of a window, or count them first.",
    request_body(content = inline(serde_json::Value), description = "Deserialized by the handler into `AckAllBody`. The shape is left open here on purpose -- see the module doc."),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "Well-formed but unprocessable: the Json<T> extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// POST /api/v1/alerts/ack-all — the bulk acknowledge (apiary-dashboard#429),
/// in two steps so that what is confirmed is what is changed.
///
/// Without `as_of` nothing is written: the answer is `matching`, the open
/// alerts of the window, and `as_of`, the moment they were counted. With it,
/// the open alerts last seen up to that moment are acknowledged; one that
/// arrived or fired again since stays open. It works in batches for at most
/// `ACK_ALL_BUDGET`; `remaining` counts what is still open of those counted,
/// and repeating the call goes on with them.
pub async fn acknowledge_all(
    State(state): State<AppState>,
    Json(body): Json<AckAllBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let now = chrono::Utc::now().to_rfc3339();
    let as_of = body.as_of.as_deref().unwrap_or(&now);
    let query = open_alerts(&body, as_of).map_err(bad_request)?;
    let found = state
        .es
        .search_index(&[ALERT_INDEX], json!({"size": 0, "track_total_hits": true, "query": query}))
        .await
        .map_err(bad_gateway)?;
    let matching = found["hits"]["total"]["value"].as_u64().unwrap_or(0);
    if body.as_of.is_none() {
        return Ok(Json(json!({"matching": matching, "as_of": as_of})));
    }
    let started = std::time::Instant::now();
    let mut acknowledged = 0;
    while started.elapsed() < ACK_ALL_BUDGET {
        let changed = state
            .es
            .update_by_query(&[ALERT_INDEX], query.clone(), "ctx._source.Acknowledged = true", json!({}), Some(ACK_ALL_BATCH))
            .await
            .map_err(bad_gateway)?;
        if changed == 0 {
            break;
        }
        acknowledged += changed;
    }
    Ok(Json(json!({"acknowledged": acknowledged, "remaining": matching.saturating_sub(acknowledged)})))
}

/// The open alerts of the body's window, last seen up to `as_of`.
fn open_alerts(body: &AckAllBody, as_of: &str) -> Result<Value, String> {
    let window = crate::store_window::window_clause("LastSeen", body.since.as_deref(), body.from.as_deref(), body.to.as_deref())?;
    let seen = crate::store_window::window_clause("LastSeen", None, None, Some(as_of))?;
    let filter: Vec<Value> = window.into_iter().chain(seen).collect();
    Ok(json!({"bool": {"filter": filter, "must_not": [{"term": {"Acknowledged": true}}]}}))
}

/// (index, sort field, sort field type, sensitive/heavy fields excluded
/// from list responses). The type is not decoration -- see the sort spec in
/// store_page_excluding for what a wrong one costs.
type StoreConfig = (&'static str, &'static str, &'static str, &'static [&'static str]);

pub(crate) fn store_config(name: &str) -> Option<StoreConfig> {
    Some(match name {
        // #1611 workstream E.9: `error`, `details.username`, and
        // `details.redirect_uri` are already present here (no excludes) —
        // the workstream's ask is first-class *columns* for them on the
        // auth-events.tsx table, a frontend-only change; this passthrough
        // already carries every field they'd need.
        // "last_seen" is not a field these documents have -- Keycloak's
        // event stream writes @timestamp -- so this list came back in no
        // order at all until #1566.
        "auth-events" => ("auth-failure-events", "@timestamp", "date", &[] as &[&str]),
        // llm-worker output; index may not exist yet (ignore_unavailable).
        "llm-analysis" => ("llm-analysis", "@timestamp", "date", &[]),
        // Likewise "timestamp": the ml-worker writes @timestamp. Measured
        // on the live index, the first page mixed 20:58, 20:59 and 20:57
        // rows in that order (#1566).
        "ml-anomalies" => ("ml-anomalies", "@timestamp", "date", &[]),
        // Matches dashboard/agent_campaigns.go's own refreshAgentCampaigns
        // sort (`sort=@timestamp:asc`) — the campaign-verdict documents
        // this index holds have no last_seen field at all (see the
        // agent-intrusion-worker port's build_campaign_verdict, #1610).
        // #3854: `events` (every correlated event with its rule matches and
        // decode chains) is ~200 KB per campaign, so 100 list rows were
        // 21 MB and the dashboard's list failed to load. The list carries
        // `event_count`; one campaign's events come with
        // /api/v1/store/agent-campaigns/{id}.
        "agent-campaigns" => ("agent-intrusion-campaigns", "@timestamp", "date", &["events"]),
        // #3111: auth_token is the platform's password-equivalent
        // management credential (canarytokens.rs's dedicated list/create
        // endpoints already strip it via redact_record()) -- this generic
        // passthrough reads the same index and must match that invariant
        // instead of serving the raw _source.
        "canarytokens" => ("dashboard-canarytokens-v1", "created_at", "date", &["auth_token"]),
        "problem-reports" => ("dashboard-problem-reports-v1", "submitted_at", "date", &["dom_snapshot"]),
        "dead-letters" => ("dead-letter-honeypot", "@timestamp", "date", &[]),
        "yara" => ("yara-analysis-v1", "@timestamp", "date", &[]),
        "sandbox-runs" => ("sandbox-analysis-v1", "@timestamp", "date", &[]),
        "ghidra-runs" => ("ghidra-analysis-v1", "@timestamp", "date", &[]),
        // These documents carry only Analysis and Fingerprint -- there is
        // no GeneratedUTC, and no time field at all, so there is nothing to
        // order by chronologically. Fingerprint is the one mapped field, so
        // it is what makes paging deterministic instead of arbitrary.
        "static-analysis" => ("dashboard-static-analysis-v1", "Fingerprint", "keyword", &[]),
        // Result families that may not exist yet on a given deployment
        // (ignore_unavailable keeps them safe): revdeck, CAPE, GitHub.
        "revdeck" => ("revdeck-analysis-v1", "@timestamp", "date", &[]),
        // #4196: `cape.report` is CAPE's raw report, whose behavior call
        // trace ran to 48 MB in one 87 MB result; every list read of 100 rows
        // parsed all of it, and two at once OOM-killed the backend. A list
        // row needs the envelope (status, score, signatures); the report
        // comes with /api/v1/cape/{sha} (summarized) and .../raw.
        "cape" => ("cape-analysis-v1", "@timestamp", "date", &["cape.report"]),
        "github-analysis" => ("github-analysis-v1", "@timestamp", "date", &[]),
        "workbench-runs" => ("dashboard-workbench-runs-v1", "created_at", "date", &[]),
        "generated-reports" => ("dashboard-generated-reports-v1", "created_at", "date", &["pdf_base64"]),
        "report-definitions" => ("dashboard-reports-definitions-v1", "updated", "date", &[]),
        "intelligence" => ("dashboard-intelligence-archive-v1", "generated", "date", &[]),
        _ => return None,
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/store/{name}",
    summary = "One allowlisted store, through the generic passthrough.",
    params(
        ("name" = inline(contract::StoreName), Path, description = "Allowlisted generic store. Anything else is a 404 -- this route is not an arbitrary index read."),
        ("offset" = inline(Option<contract::NonNegativeInt>), Query, description = "Result window start."),
        ("size" = inline(Option<contract::PositiveInt>), Query, description = "Page size."),
        ("q" = inline(Option<String>), Query, description = "Free-text Lucene query string. A viewer's text finds whole words and values; parts of words need administrator rights."),
        ("ip" = inline(Option<String>), Query, description = "Narrow to one source address."),
        ("aggs" = inline(Option<String>), Query, description = "`counts` adds `counts`: the documents per value of the store's counted field (`agent-campaigns`: category, `problem-reports`: status), whatever `facet` is."),
        ("facet" = inline(Option<String>), Query, description = "One value of the counted field; the list and its total hold only those documents."),
        ("since" = inline(Option<String>), Query, description = "Window of a store sorted by a date: `all`, or a duration such as `24h` or `7d`. from/to replace it. Unset, the store is unbounded."),
        ("from" = inline(Option<String>), Query, description = "Window start, RFC 3339, inclusive. Replaces since."),
        ("to" = inline(Option<String>), Query, description = "Window end, RFC 3339, inclusive. Replaces since."),
        ("paging" = inline(Option<String>), Query, description = "`cursor` pages by search_after on one point-in-time snapshot, newest first, past the 10,000-row offset window; the answer carries `next`."),
        ("after" = inline(Option<String>), Query, description = "The `next` cursor of the page before (with paging=cursor). A cursor older than two minutes is answered 410."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 403, description = "A viewer: the search text names a field only an administrator reads, or asks for a part of a word (`*`, `?`, a regular expression, a fuzzy word, a comparison of texts); the text says which.", body = String, content_type = "text/plain"),
        (status = 503, description = "A viewer: the search took longer than 10 seconds, or too many viewers' searches are running; the text says which.", body = String, content_type = "text/plain"),
        (status = 410, description = "The cursor's snapshot has expired; start the list again.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// Generic allowlisted store passthrough: /api/v1/store/{name}. Every
/// remaining store-shaped page reads through here instead of growing its
/// own handler; the allowlist keeps arbitrary index reads impossible.
pub async fn generic(
    State(state): State<AppState>,
    axum::extract::Path(name): axum::extract::Path<String>,
    Query(q): Query<StoreQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let Some((index, sort, sort_type, excludes)) = store_config(&name) else {
        return Err((StatusCode::NOT_FOUND, format!("unknown store {name}")));
    };
    check_store_query(&q, sort)?;
    let mut page = store_page_excluding(&state, &[index], (sort, sort_type), &q, None, excludes, count_field(&name))
        .await
        .map_err(store_error)?;
    if name == "dead-letters" {
        if let Some(rows) = page["rows"].as_array_mut() {
            for row in rows.iter_mut() {
                summarize_dead_letter(row);
            }
        }
    }
    Ok(Json(page))
}

/// The longest `message` or `error.message` a dead-letter LIST row carries,
/// in bytes. Filebeat stores the whole rejected event in `message` and
/// Elasticsearch's refusal, including a "Preview of field's value", in
/// `error.message`; a rejected zeek redis line runs to ~450 KB in each, so
/// 100 full rows were 84 MB and the page died reading them. The full
/// document stays one click away at `/api/v1/store/dead-letters/{id}`.
pub(crate) const DEAD_LETTER_PREVIEW_BYTES: usize = 4096;
/// The longest refusal reason lifted into `failure.reason`, in bytes.
const DEAD_LETTER_REASON_BYTES: usize = 1024;

/// Cuts `text` to at most `max` bytes on a char boundary. True when it cut.
fn cut_at(text: &mut String, max: usize) -> bool {
    if text.len() <= max {
        return false;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    true
}

/// One dead-letter list row, made readable and bounded.
///
/// Before anything is cut, the two facts a list needs are lifted out of the
/// strings that hold them, because a truncated JSON string no longer parses:
/// - `origin`: where the rejected event came from (`logset`, `pipeline`,
///   `path` = its `log.file.path`), read from the event in `message`.
/// - `failure`: why Elasticsearch refused it (`type`, `reason`), read from
///   the JSON in `error.message`; `type` falls back to the row's own
///   `error.type` (Filebeat writes the HTTP status there).
///
/// Then `message` and `error.message` are cut to
/// `DEAD_LETTER_PREVIEW_BYTES`, and `_truncated` names the fields that were.
/// Only keys that exist are written; nothing is invented.
pub(crate) fn summarize_dead_letter(row: &mut Value) {
    let Some(map) = row.as_object_mut() else { return };
    if let Some(original) = map.get("message").and_then(Value::as_str).and_then(|m| serde_json::from_str::<Value>(m).ok()) {
        let mut origin = serde_json::Map::new();
        for (key, value) in [
            ("logset", &original["logset"]),
            ("pipeline", &original["pipeline"]),
            ("path", &original["log"]["file"]["path"]),
        ] {
            if let Some(text) = value.as_str().filter(|t| !t.is_empty()) {
                origin.insert(key.into(), json!(text));
            }
        }
        if !origin.is_empty() {
            map.insert("origin".into(), Value::Object(origin));
        }
    }
    let refusal = map.get("error.message").and_then(Value::as_str).and_then(|m| serde_json::from_str::<Value>(m).ok());
    let mut failure = serde_json::Map::new();
    let kind = refusal.as_ref().and_then(|r| r["type"].as_str().map(String::from)).or_else(|| match map.get("error.type") {
        Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    });
    if let Some(kind) = kind {
        failure.insert("type".into(), json!(kind));
    }
    if let Some(mut reason) = refusal.as_ref().and_then(|r| r["reason"].as_str().map(String::from)) {
        cut_at(&mut reason, DEAD_LETTER_REASON_BYTES);
        failure.insert("reason".into(), json!(reason));
    }
    if !failure.is_empty() {
        map.insert("failure".into(), Value::Object(failure));
    }
    let mut cut = Vec::new();
    for field in ["message", "error.message"] {
        if let Some(Value::String(text)) = map.get_mut(field) {
            if cut_at(text, DEAD_LETTER_PREVIEW_BYTES) {
                cut.push(field);
            }
        }
    }
    if !cut.is_empty() {
        map.insert("_truncated".into(), json!(cut));
    }
}

#[derive(Deserialize)]
pub struct PurgeQuery {
    #[serde(default)]
    pub q: Option<String>,
}

#[utoipa::path(
    delete,
    path = "/api/v1/store/{name}",
    summary = "Purge dead letters matching ?q= (dead-letters only).",
    params(
        ("name" = inline(contract::StoreName), Path, description = "Allowlisted generic store. Anything else is a 404 -- this route is not an arbitrary index read."),
        ("q" = inline(Option<String>), Query, description = "Lucene query string; absent or empty purges every retained dead letter."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 405, description = "The store exists but exposes no delete side (only dead-letters does).", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// DELETE /api/v1/store/{name} — allowlisted like `generic`'s GET side,
/// but only dead-letters has a delete today (ported from elastic.go's
/// purgeDeadLetters). Sharing the route with `generic` rather than
/// registering a second literal path at `/api/v1/store/dead-letters`
/// avoids relying on axum/matchit's literal-over-param route precedence
/// for what would otherwise be an overlapping registration.
///
/// Admin-gated at the BFF (not here), same posture as every other admin
/// action in this tier. Purges exactly the same `q` Lucene query-string
/// scope the GET side searches with — an absent/empty q purges every
/// retained dead letter, matching Go's documented "the operator purges
/// exactly the scope they were just looking at" contract.
pub async fn generic_delete(
    axum::extract::Path(name): axum::extract::Path<String>,
    State(state): State<AppState>,
    Query(q): Query<PurgeQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if name != "dead-letters" {
        return Err((StatusCode::METHOD_NOT_ALLOWED, format!("store {name} has no delete route")));
    }
    let query = match q.q.as_deref().map(str::trim).filter(|text| !text.is_empty()) {
        Some(text) => viewer_search::as_typed(text, viewer_search::STORES),
        None => json!({"match_all": {}}),
    };
    let deleted = state.es.delete_by_query("dead-letter-honeypot", query).await.map_err(bad_gateway)?;
    Ok(Json(json!({"deleted": deleted})))
}


#[cfg(test)]
mod sort_tests {
    use super::sort_spec;

    #[test]
    fn the_store_field_leads_and_carries_its_own_type() {
        // A date sort and a keyword sort must not both claim "date": an
        // unmapped_type that disagrees with the field is the same silent
        // no-op as a misspelled field name.
        let dated = sort_spec("@timestamp", "date");
        assert_eq!(dated[0]["@timestamp"]["order"], "desc");
        assert_eq!(dated[0]["@timestamp"]["unmapped_type"], "date");

        let keyed = sort_spec("Fingerprint", "keyword");
        assert_eq!(keyed[0]["Fingerprint"]["unmapped_type"], "keyword");
    }

    #[test]
    fn every_sort_has_a_tiebreak_so_paging_cannot_repeat_or_skip() {
        // The bug this guards. from/size over a sort with ties leaves the
        // order inside a tie undefined, so a document can appear on two
        // pages while another never appears -- and the measured live data
        // ties hard (48 ml-anomaly rows on one IP in a single second).
        for (field, kind) in [("@timestamp", "date"), ("score", "long"), ("Fingerprint", "keyword")] {
            let spec = sort_spec(field, kind);
            assert_eq!(spec.as_array().map(Vec::len), Some(2), "{field} lost its tiebreak");
            assert_eq!(spec[1]["_doc"]["order"], "asc", "{field}'s tiebreak is not a total order");
        }
    }
}

#[cfg(test)]
mod store_config_tests {
    use super::{store_config, store_search_body, StoreQuery};
    use serde_json::json;

    #[test]
    fn cape_list_rows_leave_the_raw_report_out() {
        let (_, _, _, excludes) = store_config("cape").expect("cape is a known store");
        assert!(excludes.contains(&"cape.report"), "the cape list must not carry CAPE's raw report (#4196)");
    }

    #[test]
    fn canarytokens_passthrough_excludes_the_management_auth_token() {
        // #3111: the dedicated canarytoken endpoints strip auth_token
        // before it ever reaches a browser -- this generic passthrough
        // reads the same index and must carry the same exclude, or the
        // credential leaks to any authenticated non-admin operator.
        let (_, _, _, excludes) = store_config("canarytokens").expect("canarytokens is a known store");
        assert!(excludes.contains(&"auth_token"), "canarytokens store must exclude auth_token");
    }

    #[test]
    fn agent_campaign_list_rows_leave_out_their_events() {
        let (_, _, _, excludes) = store_config("agent-campaigns").expect("agent-campaigns is a known store");
        assert!(excludes.contains(&"events"));
    }

    #[test]
    fn unknown_store_name_has_no_config() {
        assert!(store_config("not-a-real-store").is_none());
    }

    #[test]
    fn canarytokens_passthrough_query_strips_auth_token_from_a_full_document() {
        // #3111: store_config listing "auth_token" is not enough on its own
        // -- generic() has to actually thread it into the request this
        // handler sends, or the config entry is decoration. This drives the
        // real store_search_body() the passthrough calls (not a
        // reimplementation of it), so a future refactor that drops the
        // wiring fails here first.
        let (_, sort_field, sort_type, excludes) =
            store_config("canarytokens").expect("canarytokens is a known store");
        let q = StoreQuery { offset: 0, size: 25, q: None, ip: None, aggs: None, facet: None, since: None, from: None, to: None, paging: None, after: None };
        let body = store_search_body(sort_field, sort_type, &q, None, excludes);
        assert_eq!(body["_source"]["excludes"], json!(["auth_token"]));

        // A full ES document exactly as canarytokens.rs's create() persists
        // it (see that module's es_record fixture): nine fields, credential
        // included. `_source.excludes` is a flat top-level key removal --
        // modeled here rather than requiring a live cluster -- so this
        // proves the exclude this passthrough sends actually drops
        // auth_token from a real document shape and nothing else.
        let mut full_document = json!({
            "id": "0fdec0yF",
            "token_type": "ms_word",
            "memo": "decoy 0fdec0yF",
            "token_url": "https://decoys.example-shack.net/0fdec0yF",
            "hostname": "quiet-river-4211.decoys.example-shack.net",
            "filename_hint": "quarterly-report.docx",
            "auth_token": "tok-secret-abcdef1234567890",
            "created_by": "ops",
            "created_at": "2026-08-27T00:00:00+00:00",
        });
        for field in excludes {
            full_document.as_object_mut().unwrap().remove(*field);
        }
        let wire = full_document.to_string();
        assert!(!wire.contains("auth_token"), "field name leaked past the passthrough's excludes: {wire}");
        assert!(
            !wire.contains("tok-secret-abcdef1234567890"),
            "credential value leaked past its own key: {wire}"
        );
        for kept in [
            "id", "token_type", "memo", "token_url", "hostname",
            "filename_hint", "created_by", "created_at",
        ] {
            assert!(full_document.get(kept).is_some(), "excludes dropped {kept} along with the credential");
        }
    }
}

#[cfg(test)]
mod alert_list_tests {
    use super::*;

    #[test]
    fn a_recording_writes_its_size_and_length_out_beside_the_numbers() {
        let row = recording_row(&json!({
            "@timestamp": "2026-12-14T05:20:37Z", "source": {"ip": "192.0.2.7"},
            "honeypot": {"session": "a1b2c3", "shasum": "ab", "size": 1536, "duration_ms": 303_000}
        }));
        assert_eq!((row["size_bytes"].as_u64(), row["size_display"].as_str()), (Some(1536), Some("1.5 KB")));
        assert_eq!((row["duration_ms"].as_u64(), row["duration_display"].as_str()), (Some(303_000), Some("5 m 3 s")));
        assert_eq!(row["src_ip"], "192.0.2.7");
        // A close event without them reads as the zero it always sent.
        let bare = recording_row(&json!({}));
        assert_eq!((bare["size_display"].as_str(), bare["duration_display"].as_str()), (Some("0 B"), Some("0 ms")));
    }

    #[test]
    fn a_state_is_one_of_the_lists_two_or_both() {
        for both in [None, Some(""), Some(" "), Some("all")] {
            assert_eq!(alert_state_clause(both), Ok(None));
        }
        let flag = json!({"term": {"Acknowledged": true}});
        assert_eq!(alert_state_clause(Some("acknowledged")), Ok(Some(flag.clone())));
        // An alert without the flag is a new one.
        assert_eq!(alert_state_clause(Some("new")), Ok(Some(json!({"bool": {"must_not": [flag]}}))));
        assert!(alert_state_clause(Some("open; drop")).is_err());
    }

    #[test]
    fn a_text_is_looked_for_whole_in_the_message_and_in_the_key() {
        assert_eq!(alert_text_filter(None), None);
        assert_eq!(alert_text_filter(Some("  ")), None);
        let filter = alert_text_filter(Some(" risk=critical (UN ")).unwrap();
        let should = &filter["bool"]["should"];
        assert_eq!(should[0], json!({"wildcard": {"Key": {"value": "*risk=critical (UN*", "case_insensitive": true}}}));
        let message = should[1]["bool"]["filter"].as_array().unwrap();
        let words: Vec<&str> = message.iter().filter_map(|c| c["wildcard"]["Message"]["value"].as_str()).collect();
        assert_eq!(words, ["*risk*", "*critical*", "*UN*"], "the words the index narrows by");
        assert_eq!(message[3]["wildcard"][MESSAGE_WHOLE]["value"], "*risk=critical (UN*", "and the text as typed");
        assert_eq!(filter["bool"]["minimum_should_match"], 1);
    }

    #[test]
    fn the_operator_s_own_wildcards_are_plain_characters() {
        assert_eq!(contains_pattern("a*b?c\\d")["value"], "*a\\*b\\?c\\\\d*");
        // Nothing but signs: no word to narrow by, still a whole-text search.
        let filter = alert_text_filter(Some("*")).unwrap();
        assert_eq!(filter["bool"]["should"][1]["bool"]["filter"], json!([{"wildcard": {MESSAGE_WHOLE: {"value": "*\\**", "case_insensitive": true}}}]));
        // A long text is cut at whole characters.
        let long = "ä".repeat(500);
        let value = alert_text_filter(Some(&long)).unwrap()["bool"]["should"][0]["wildcard"]["Key"]["value"].as_str().unwrap().chars().count();
        assert_eq!(value, ALERT_TEXT_MAX + 2);
    }

    #[test]
    fn the_counts_cover_the_window_and_the_matches_the_text() {
        let window = json!({"range": {"LastSeen": {"gte": "now-7d"}}});
        let plain = alert_counts_body(Some(window.clone()), None);
        assert_eq!(plain["query"], json!({"bool": {"filter": [window]}}));
        assert_eq!(plain["size"], 0);
        assert!(plain.get("runtime_mappings").is_none() && plain["aggs"].get("matching").is_none());
        let text = alert_text_filter(Some("ghidra"));
        let both = alert_counts_body(None, text.clone());
        assert_eq!(both["query"], json!({"match_all": {}}), "the text narrows the matches, never the counts");
        assert_eq!(Some(both["aggs"]["matching"]["filter"].clone()), text);
        assert!(both["runtime_mappings"][MESSAGE_WHOLE].is_object());
        assert_eq!(alert_counts(&json!({"new": {"doc_count": 7}, "acknowledged": {"doc_count": 3}})), json!({"all": 10, "new": 7, "acknowledged": 3}));
    }
}

#[cfg(test)]
mod list_paging_tests {
    use super::*;

    #[test]
    fn the_bulk_acknowledge_takes_only_what_was_counted() {
        let body = |text: &str| serde_json::from_str::<AckAllBody>(text).unwrap();
        let query = open_alerts(&body(r#"{"from": "2026-12-01T00:00:00Z", "to": "2026-12-08T00:00:00Z"}"#), "2026-12-22T02:00:00Z").unwrap();
        assert_eq!(
            query["bool"]["filter"],
            json!([
                {"range": {"LastSeen": {"gte": "2026-12-01T00:00:00+00:00", "lte": "2026-12-08T00:00:00+00:00"}}},
                {"range": {"LastSeen": {"lte": "2026-12-22T02:00:00+00:00"}}}
            ])
        );
        assert_eq!(query["bool"]["must_not"], json!([{"term": {"Acknowledged": true}}]));
        assert_eq!(open_alerts(&body(r#"{"since": "all"}"#), "2026-12-22T02:00:00Z").unwrap()["bool"]["filter"].as_array().unwrap().len(), 1);
        assert!(open_alerts(&body("{}"), "yesterday").is_err());
        assert!(open_alerts(&body(r#"{"since": "soon"}"#), "2026-12-22T02:00:00Z").is_err());
    }

    fn query(text: &str) -> StoreQuery {
        axum::extract::Query::try_from_uri(&format!("/x?{text}").parse().unwrap()).unwrap().0
    }

    #[test]
    fn a_page_past_the_window_is_the_last_one_elasticsearch_serves() {
        let body = |text| store_search_body("@timestamp", "date", &query(text), None, &[]);
        assert_eq!(body("offset=250&size=25")["from"], 250);
        assert_eq!(body("offset=73725&size=25")["from"], 9_975);
        assert_eq!(body("offset=73725&size=500")["from"], 9_900);
        // The answer says so: all matches, and those a pager may offer.
        let answer = |total| page_answer(total, &query("offset=73725&size=25"), vec![]);
        assert_eq!(answer(73_830), json!({"total": 73_830, "pageable": 10_000, "offset": 9_975, "rows": []}));
        assert_eq!(answer(251)["pageable"], 251);
    }

    #[test]
    fn one_value_narrows_the_rows_but_not_the_counts() {
        let field = count_field("agent-campaigns").unwrap();
        let mut body = json!({"query": {"match_all": {}}});
        with_counts(&mut body, field, &query("aggs=counts&facet=encoded_egress"));
        assert_eq!(body["query"], json!({"match_all": {}}));
        assert_eq!(body["aggs"]["counts"]["terms"]["field"], field);
        assert_eq!(body["post_filter"], json!({"term": {field: "encoded_egress"}}));

        let mut plain = json!({});
        with_counts(&mut plain, field, &query("aggs=sources&facet="));
        assert_eq!(plain, json!({}));
        assert!(count_field("dead-letters").is_none());
    }
}

#[cfg(test)]
mod dead_letter_tests {
    use super::{summarize_dead_letter, DEAD_LETTER_PREVIEW_BYTES};
    use serde_json::{json, Value};

    /// The live shape (2026-11-14): Filebeat's dead-letter document for a
    /// zeek redis line whose `cmd.value` broke the flattened `zeek` field.
    fn rejected(value_len: usize) -> Value {
        let blob = "\\x7f".repeat(value_len / 4);
        let original = json!({"@timestamp": "2026-11-09T08:00:15.466Z", "pipeline": "honeypot", "logset": "zeek",
            "log": {"file": {"path": "/logs/zeek/redis.2026-11-09-07-00-00.log"}}, "zeek": {"cmd.value": blob}});
        let refusal = json!({"type": "document_parsing_exception",
            "reason": format!("[1:462] failed to parse field [zeek] of type [flattened] in document with id 'x'. Preview of field's value: '{blob}'")});
        json!({"@timestamp": "2026-11-09T08:00:15.466Z", "_doc_id": "qJJS", "error.type": 400,
            "error.message": refusal.to_string(), "message": original.to_string()})
    }

    #[test]
    fn a_huge_row_is_cut_but_keeps_its_origin_and_reason() {
        let mut row = rejected(450_000);
        assert!(row.to_string().len() > 900_000);
        summarize_dead_letter(&mut row);
        assert!(row.to_string().len() < 3 * DEAD_LETTER_PREVIEW_BYTES + 2048, "row is still {} bytes", row.to_string().len());
        assert_eq!(row["message"].as_str().unwrap().len(), DEAD_LETTER_PREVIEW_BYTES);
        assert_eq!(row["_truncated"], json!(["message", "error.message"]));
        assert_eq!(row["origin"], json!({"logset": "zeek", "pipeline": "honeypot", "path": "/logs/zeek/redis.2026-11-09-07-00-00.log"}));
        assert_eq!(row["failure"]["type"], "document_parsing_exception");
        let reason = row["failure"]["reason"].as_str().unwrap();
        assert!(reason.starts_with("[1:462] failed to parse field [zeek]"));
        assert!(reason.len() <= 1024);
        assert_eq!(row["_doc_id"], "qJJS");
    }

    #[test]
    fn a_small_row_is_left_whole() {
        let mut row = rejected(40);
        let message = row["message"].clone();
        summarize_dead_letter(&mut row);
        assert_eq!(row["message"], message);
        assert!(row.get("_truncated").is_none());
        assert_eq!(row["origin"]["logset"], "zeek");
    }

    #[test]
    fn a_row_without_json_keeps_only_what_it_has() {
        let mut row = json!({"@timestamp": "t", "_doc_id": "a", "error.type": "mapper_parsing_exception", "message": "plain text line"});
        summarize_dead_letter(&mut row);
        assert!(row.get("origin").is_none());
        assert_eq!(row["failure"], json!({"type": "mapper_parsing_exception"}));
        assert!(row.get("_truncated").is_none());
    }

    #[test]
    fn a_cut_never_splits_a_character() {
        let mut row = json!({"message": "é".repeat(DEAD_LETTER_PREVIEW_BYTES)});
        summarize_dead_letter(&mut row);
        let message = row["message"].as_str().unwrap();
        assert!(message.len() <= DEAD_LETTER_PREVIEW_BYTES && message.chars().all(|c| c == 'é'));
    }
}

#[cfg(test)]
mod payload_search_tests {
    use super::payload_search_filter;

    #[test]
    fn blank_or_wildcard_only_input_is_no_filter() {
        assert!(payload_search_filter("").is_none());
        assert!(payload_search_filter("   ").is_none());
        assert!(payload_search_filter("*?\\").is_none());
    }

    #[test]
    fn a_hex_term_also_matches_the_hash_by_prefix_in_lowercase() {
        let filter = payload_search_filter("  12013662DE ").expect("filter");
        let should = filter["bool"]["should"].as_array().expect("should");
        assert!(should.iter().any(|clause| clause["prefix"]["Hash"] == "12013662de"));
    }

    #[test]
    fn a_word_term_searches_kind_and_skips_the_hash_prefix() {
        let filter = payload_search_filter("dll").expect("filter");
        let should = filter["bool"]["should"].as_array().expect("should");
        assert!(should.iter().all(|clause| clause.get("prefix").is_none()));
        assert_eq!(should[0]["wildcard"]["Kind"]["value"], "*dll*");
        assert_eq!(should[0]["wildcard"]["Kind"]["case_insensitive"], true);
    }

    #[test]
    fn wildcard_characters_in_the_input_are_removed_not_passed_through() {
        let filter = payload_search_filter("a*b?").expect("filter");
        let should = filter["bool"]["should"].as_array().expect("should");
        assert_eq!(should[0]["wildcard"]["Kind"]["value"], "*ab*");
    }
}

#[cfg(test)]
mod payload_facet_tests {
    use super::*;

    fn filters(kind: Option<&str>, platform: Option<&str>) -> PayloadFilters {
        PayloadFilters { kind: kind.map(str::to_string), platform: platform.map(str::to_string) }
    }

    #[test]
    fn a_comma_list_is_a_multi_select() {
        assert_eq!(facet_values(Some("pe-dll, elf-exe")).unwrap(), vec!["pe-dll", "elf-exe"]);
        assert_eq!(facet_values(Some(" , ")).unwrap(), Vec::<String>::new());
        assert_eq!(facet_values(None).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn a_value_that_could_widen_the_query_is_refused() {
        assert!(facet_values(Some("pe-dll*")).is_err());
        assert!(facet_values(Some("a\"b")).is_err());
        assert!(facet_values(Some("x:y")).is_err());
    }

    #[test]
    fn too_many_values_are_refused() {
        let many = (0..=FACET_VALUES_MAX).map(|i| format!("v{i}")).collect::<Vec<_>>().join(",");
        assert!(facet_values(Some(&many)).is_err());
    }

    #[test]
    fn no_filter_adds_no_clause() {
        assert_eq!(facet_filter(&filters(None, None)).unwrap(), None);
    }

    #[test]
    fn kind_and_platform_are_each_a_terms_clause_on_their_own_field() {
        let clause = facet_filter(&filters(Some("pe-dll,elf-exe"), Some("Linux"))).unwrap().unwrap();
        let clauses = clause["bool"]["filter"].as_array().unwrap();
        assert_eq!(clauses[0], json!({"terms": {"KindCode": ["pe-dll", "elf-exe"]}}));
        assert_eq!(clauses[1], json!({"terms": {"Platform": ["Linux"]}}));
    }

    #[test]
    fn only_the_counts_asked_for_are_aggregated() {
        let kinds = facet_aggs(&["kinds"]);
        assert!(kinds.contains_key("kinds") && !kinds.contains_key("platforms"));
        assert_eq!(kinds["kinds"]["terms"]["field"], json!("KindCode"));
        assert!(facet_aggs(&["sources"]).is_empty(), "sources is built by its own census, not here");
        let both = facet_aggs(&["kinds", "platforms"]);
        assert_eq!(both["platforms"]["terms"]["field"], json!("Platform"));
    }
}

