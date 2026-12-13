//! Kill-chain analytics (#1224) — the three chart endpoints, JSON shapes
//! identical to the Go tier's /api/kill-chain-sankey, /api/attck-coverage
//! and /api/campaign-timeline so the ported chart builders consume them
//! unchanged. One structural upgrade: instead of re-running
//! intelligence.go's per-event technique heuristics over an in-memory
//! cache, this tier aggregates the ATT&CK technique IDs
//! ip-enrichment-worker already promotes onto documents
//! (honeypot.canonical_attck_techniques, #1197/#1202). #1611 workstream D
//! widened the worker to promote the full technique set directly
//! (T1190/T0886/T1692.001 included, see ip_enrichment/attck.rs) — this
//! used to supplement those three with query-time filter aggregations
//! here (a narrower, flattened-field-safe approximation of
//! dashboard/intelligence.go's own path-substring heuristic); now that a
//! real tag exists on new documents, this is a plain terms aggregation
//! only. Historical documents written before this change won't carry the
//! new tags until reindexed/rolled over — not backfilled by this change.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

use crate::AppState;

/// #426: the window a kill-chain read covers, in hours. Without `since` it is
/// the 48 hours the page always read; the range picker's presets (1h to 7d)
/// and All time (capped at the rollups' eight days) name it explicitly.
pub const DEFAULT_HOURS: usize = 48;
/// The longest window: the hourly rollups keep eight days (`rollups.rs`).
pub const MAX_HOURS: usize = 168;

#[derive(Debug, Default, Deserialize)]
pub struct WindowQuery {
    /// `all`, or a duration such as `24h` or `7d` (capped at seven days).
    #[serde(default)]
    pub since: Option<String>,
}

/// The window in hours a request names. A refused value is a 400.
pub fn hours_of(window: &WindowQuery) -> Result<usize, String> {
    let text = match window.since.as_deref().filter(|text| !text.is_empty()) {
        None => return Ok(DEFAULT_HOURS),
        Some("all") => return Ok(MAX_HOURS),
        Some(text) => text,
    };
    let unit = text.chars().last().ok_or("since is empty")?;
    let count: usize = text[..text.len() - unit.len_utf8()]
        .parse()
        .map_err(|_| "since must be all, or a duration such as 24h or 7d".to_string())?;
    let hours = match unit {
        'h' => count,
        'd' => count.saturating_mul(24),
        _ => return Err("since must be all, or a duration such as 24h or 7d".to_string()),
    };
    if hours == 0 {
        return Err("since must name at least one hour".to_string());
    }
    Ok(hours.min(MAX_HOURS))
}

/// The gte bound of a window of `hours`, as Elasticsearch reads it.
fn window_gte(hours: usize) -> String {
    format!("now-{hours}h")
}
const GROUP_CAP: u64 = 1000;

pub const TACTICS: &[&str] = &[
    "Reconnaissance",
    "Initial Access",
    "Execution",
    "Credential Access",
    "Lateral Movement",
    "Command and Control",
    "Impair Process Control",
];

/// Shared with rollups.rs, whose worker materializes the same per-hour
/// grouping semantics these endpoints used to compute per request (#2046).
pub(crate) fn tactic_for(technique: &str) -> Option<&'static str> {
    Some(match technique {
        "T1595" => "Reconnaissance",
        "T1190" => "Initial Access",
        "T1059" | "T1059.001" | "T1059.003" | "T1059.004" => "Execution",
        "T1110" => "Credential Access",
        "T0886" => "Lateral Movement",
        "T1105" => "Command and Control",
        "T1692.001" => "Impair Process Control",
        _ => return None,
    })
}

fn technique_name(technique: &str) -> &'static str {
    match technique {
        "T1595" => "Active Scanning",
        "T1190" => "Exploit Public-Facing Application",
        "T1059" => "Command and Scripting Interpreter",
        "T1059.001" => "PowerShell",
        "T1059.003" => "Windows Command Shell",
        "T1059.004" => "Unix Shell",
        "T1110" => "Brute Force",
        "T0886" => "Remote Services",
        "T1105" => "Ingress Tool Transfer",
        "T1692.001" => "Unauthorized Message: Command Message",
        _ => "",
    }
}

pub(crate) fn tactic_index(tactic: &str) -> usize {
    TACTICS
        .iter()
        .position(|candidate| *candidate == tactic)
        .unwrap_or(usize::MAX)
}

fn bad_gateway(error: anyhow::Error) -> (StatusCode, String) {
    (StatusCode::BAD_GATEWAY, error.to_string())
}

/// Technique → count over the recent window: a plain terms aggregation on
/// the worker-promoted tag. #1611 workstream D removed the three
/// query-time supplemental filter aggregations this used to also run
/// (ICS/ICS-write/web-exploit) now that ip-enrichment-worker promotes
/// T0886/T1692.001/T1190 directly onto canonical_attck_techniques.
async fn technique_counts(state: &AppState, hours: usize) -> anyhow::Result<HashMap<String, u64>> {
    let body = json!({
        "size": 0,
        // #2145: conpot healthchecks arrive tagged T0886, so unfiltered
        // the fleet's own probes would count as technique usage in both
        // the kill-chain grid and the sankey flows.
        "query": {"bool": {
            "filter": [{"range": {"@timestamp": {"gte": window_gte(hours)}}}],
            "must_not": [crate::es::internal_probe_exclusion()]
        }},
        "aggs": {
            "techs": {"terms": {"field": "honeypot.canonical_attck_techniques", "size": 40}}
        }
    });
    let result = state.es.search_agg(body).await?;
    let aggs = &result["aggregations"];
    let mut counts: HashMap<String, u64> = HashMap::new();
    for bucket in aggs["techs"]["buckets"].as_array().into_iter().flatten() {
        counts.insert(
            bucket["key"].as_str().unwrap_or("").to_string(),
            bucket["doc_count"].as_u64().unwrap_or(0),
        );
    }
    Ok(counts)
}

// --- ATT&CK coverage grid (Go: attckGrid) ---

#[derive(Serialize)]
pub struct AttckCell {
    pub tactic_idx: usize,
    pub technique_idx: usize,
    pub count: u64,
}

#[derive(Serialize)]
pub struct AttckGrid {
    pub tactics: Vec<&'static str>,
    pub techniques: Vec<String>,
    pub cells: Vec<AttckCell>,
}

/// #2046: per-technique counts folded from the rollup's hourly `tech`
/// docs. None while #2046's shared presence probe says the 48h window
/// isn't covered yet.
async fn coverage_counts(state: &AppState, hours: usize) -> Option<HashMap<String, u64>> {
    if !crate::rollups::window_covered(state, hours).await {
        return None;
    }
    let docs = crate::rollups::attack_hours(state, hours).await.ok()?;
    let mut counts: HashMap<String, u64> = HashMap::new();
    for doc in &docs {
        if doc["kind"].as_str().unwrap_or("") != "tech" {
            continue;
        }
        let technique = doc["technique"].as_str().unwrap_or("");
        if technique.is_empty() {
            continue;
        }
        *counts.entry(technique.to_string()).or_insert(0) += doc["count"].as_u64().unwrap_or(0);
    }
    Some(counts)
}

#[utoipa::path(
    get,
    path = "/api/v1/charts/attck-coverage",
    summary = "ATT&CK technique coverage as a grid.",
    params(
        ("since" = inline(Option<String>), Query, description = "Window: `all` (capped at 168 hours), or a duration such as `24h` or `7d` (capped at 168 hours). Unset, the last 48 hours (#426)."),
    ),
    responses(
        (status = 400, description = "Rejected: the window is not one this endpoint reads (since, from or to).", body = String, content_type = "text/plain"),
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn attck_coverage(
    State(state): State<AppState>,
    Query(window): Query<WindowQuery>,
) -> Result<Json<AttckGrid>, (StatusCode, String)> {
    let hours = hours_of(&window).map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    // #2046: summed tech docs are the primary path; the plain terms
    // aggregation below remains the fall-through while coverage is missing.
    // The rows pipeline after this branch is byte-identical either way.
    let counts = match coverage_counts(&state, hours).await {
        Some(counts) => counts,
        None => technique_counts(&state, hours).await.map_err(bad_gateway)?,
    };
    let mut rows: Vec<(String, u64, usize)> = counts
        .into_iter()
        .filter_map(|(id, count)| tactic_for(&id).map(|tactic| (id, count, tactic_index(tactic))))
        .collect();
    rows.sort_by(|a, b| a.2.cmp(&b.2).then(a.0.cmp(&b.0)));
    let mut grid = AttckGrid {
        tactics: TACTICS.to_vec(),
        techniques: Vec::new(),
        cells: Vec::new(),
    };
    for (id, count, tactic_idx) in rows {
        grid.techniques
            .push(format!("{} {}", id, technique_name(&id)));
        grid.cells.push(AttckCell {
            tactic_idx,
            technique_idx: grid.techniques.len() - 1,
            count,
        });
    }
    Ok(Json(grid))
}

// --- Kill-chain sankey (Go: sankeyData) ---

#[derive(Serialize)]
pub struct SankeyNode {
    pub name: String,
}

#[derive(Serialize)]
pub struct SankeyLink {
    pub source: String,
    pub target: String,
    pub value: u64,
}

#[derive(Serialize)]
pub struct SankeyData {
    pub nodes: Vec<SankeyNode>,
    pub links: Vec<SankeyLink>,
}

#[utoipa::path(
    get,
    path = "/api/v1/charts/kill-chain-sankey",
    summary = "Kill-chain stages as a sankey.",
    params(
        ("since" = inline(Option<String>), Query, description = "Window: `all` (capped at 168 hours), or a duration such as `24h` or `7d` (capped at 168 hours). Unset, the last 48 hours (#426)."),
    ),
    responses(
        (status = 400, description = "Rejected: the window is not one this endpoint reads (since, from or to).", body = String, content_type = "text/plain"),
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn sankey(
    State(state): State<AppState>,
    Query(window): Query<WindowQuery>,
) -> Result<Json<SankeyData>, (StatusCode, String)> {
    let hours = hours_of(&window).map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    // #3910: the worker's snapshot of the live grouping below (`page_rollup`)
    // answers first while recent: one document read, where the rolled
    // hours (#2046) are two searches and the live grouping is 1-2 s. The
    // snapshot is the default window only; other windows are read live.
    if hours == DEFAULT_HOURS {
        if let Some(snapshot) =
            crate::page_rollup::read(&state, crate::page_rollup::KILL_CHAIN_SANKEY).await
        {
            return Ok(Json(sankey_from_groups(&snapshot)));
        }
    }
    // The sankey is always the live two-level grouping: hourly link/touch
    // sums overcount it (#3929, #3937), so the rollup is not used here.
    let result = state
        .es
        .search_agg(sankey_body_for(hours))
        .await
        .map_err(bad_gateway)?;
    Ok(Json(sankey_from_groups(&result)))
}

/// The live request behind `/api/v1/charts/kill-chain-sankey`, shared with
/// its snapshot: per-session (or per-IP for sessionless sensors) technique
/// sets, each group flowing one unit between consecutive touched tactics --
/// same grouping fallback as buildKillChainSankey.
pub(crate) fn sankey_body() -> Value {
    sankey_body_for(DEFAULT_HOURS)
}

/// The sankey's live request over a window of `hours` (#426).
pub(crate) fn sankey_body_for(hours: usize) -> Value {
    json!({
        "size": 0,
        // #2145: conpot healthchecks arrive tagged T0886, so unfiltered
        // the fleet's own probes would count as technique usage in both
        // the kill-chain grid and the sankey flows.
        "query": {"bool": {
            "filter": [{"range": {"@timestamp": {"gte": window_gte(hours)}}}],
            "must_not": [crate::es::internal_probe_exclusion()]
        }},
        "aggs": {
            "sessions": {
                "terms": {"field": "honeypot.session", "size": GROUP_CAP},
                "aggs": {"techs": {"terms": {"field": "honeypot.canonical_attck_techniques", "size": 12}}}
            },
            "ips": {
                "terms": {"field": "source.ip", "size": GROUP_CAP},
                "aggs": {"techs": {"terms": {"field": "honeypot.canonical_attck_techniques", "size": 12}}}
            }
        }
    })
}

/// Nodes and links from an answer to [`sankey_body`] (or its snapshot).
fn sankey_from_groups(result: &Value) -> SankeyData {
    let aggs = &result["aggregations"];
    let mut flows: HashMap<(String, String), u64> = HashMap::new();
    let mut touched: HashMap<String, bool> = HashMap::new();
    for group_agg in ["sessions", "ips"] {
        for bucket in aggs[group_agg]["buckets"].as_array().into_iter().flatten() {
            let mut tactics: Vec<&str> = bucket["techs"]["buckets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|tech| tactic_for(tech["key"].as_str().unwrap_or("")))
                .collect();
            tactics.sort_by_key(|tactic| tactic_index(tactic));
            tactics.dedup();
            for tactic in &tactics {
                touched.insert(tactic.to_string(), true);
            }
            for pair in tactics.windows(2) {
                *flows
                    .entry((pair[0].to_string(), pair[1].to_string()))
                    .or_insert(0) += 1;
            }
        }
    }
    let nodes: Vec<SankeyNode> = TACTICS
        .iter()
        .filter(|tactic| touched.contains_key(**tactic))
        .map(|tactic| SankeyNode {
            name: tactic.to_string(),
        })
        .collect();
    let mut links: Vec<SankeyLink> = flows
        .into_iter()
        .map(|((source, target), value)| SankeyLink {
            source,
            target,
            value,
        })
        .collect();
    links.sort_by_key(|link| (tactic_index(&link.source), tactic_index(&link.target)));
    SankeyData { nodes, links }
}

// --- Campaign timeline (Go: timelineRow) ---

#[derive(Serialize)]
pub struct TimelineRow {
    pub cidr: String,
    pub start_ms: i64,
    pub end_ms: i64,
    pub score: f64,
    pub events: u64,
}

#[utoipa::path(
    get,
    path = "/api/v1/charts/campaign-timeline",
    summary = "Campaigns over time.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn campaign_timeline(
    State(state): State<AppState>,
) -> Result<Json<Vec<TimelineRow>>, (StatusCode, String)> {
    let campaigns = state
        .es
        .search_index(
            &["campaigns-v1"],
            json!({"size": 200, "sort": [{"first": {"order": "asc", "unmapped_type": "date"}}],
                   "query": {"match_all": {}}}),
        )
        .await
        .map_err(bad_gateway)?;
    let rows: Vec<TimelineRow> = campaigns["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|hit| {
            let source = &hit["_source"];
            let start = chrono::DateTime::parse_from_rfc3339(source["first"].as_str()?).ok()?;
            let end = chrono::DateTime::parse_from_rfc3339(source["last"].as_str()?).ok()?;
            Some(TimelineRow {
                cidr: source["cidr"].as_str().unwrap_or("").to_string(),
                start_ms: start.timestamp_millis(),
                end_ms: end.timestamp_millis(),
                score: source["score"].as_f64().unwrap_or(0.0),
                events: source["events"].as_u64().unwrap_or(0),
            })
        })
        .collect();
    Ok(Json(rows))
}

// --- The kill-chain page (apiary-dashboard#578) ---

/// One ATT&CK grid cell as the page lists it.
#[derive(Debug, PartialEq, Serialize)]
pub struct CoverageCell {
    pub tactic: &'static str,
    pub technique: String,
    pub name: String,
    pub events: u64,
}

/// A sankey link between two of the page's nodes, by position.
#[derive(Debug, PartialEq, Serialize)]
pub struct FlowLink {
    pub source: usize,
    pub target: usize,
    pub value: u64,
}

#[derive(Serialize)]
pub struct Flow {
    pub nodes: Vec<SankeyNode>,
    pub links: Vec<FlowLink>,
}

/// A campaign on the page's timeline, its span as ISO instants.
#[derive(Debug, PartialEq, Serialize)]
pub struct TimelineSpan {
    pub cidr: String,
    pub first: String,
    pub last: String,
    pub events: u64,
}

#[derive(Serialize)]
pub struct KillChainPage {
    pub tactics: Vec<&'static str>,
    pub coverage: Vec<CoverageCell>,
    pub flow: Flow,
    pub timeline: Vec<TimelineSpan>,
}

/// The grid as the page lists it: one row per cell, the technique's id
/// and name apart (the grid joins them for the Go-era chart builders).
fn coverage_cells(grid: &AttckGrid) -> Vec<CoverageCell> {
    grid.cells
        .iter()
        .filter_map(|cell| {
            let tactic = grid.tactics.get(cell.tactic_idx)?;
            let entry = grid.techniques.get(cell.technique_idx)?;
            let (technique, name) = entry.split_once(' ').unwrap_or((entry.as_str(), ""));
            Some(CoverageCell {
                tactic,
                technique: technique.to_string(),
                name: name.to_string(),
                events: cell.count,
            })
        })
        .collect()
}

/// The sankey with its links pointing at nodes by position, which is what
/// the page's chart draws; a link naming no node is dropped.
fn flow_of(sankey: SankeyData) -> Flow {
    let index: HashMap<&str, usize> =
        sankey.nodes.iter().enumerate().map(|(i, node)| (node.name.as_str(), i)).collect();
    let links = sankey
        .links
        .iter()
        .filter_map(|link| {
            Some(FlowLink {
                source: *index.get(link.source.as_str())?,
                target: *index.get(link.target.as_str())?,
                value: link.value,
            })
        })
        .collect();
    Flow { nodes: sankey.nodes, links }
}

/// Epoch milliseconds as the ISO instant the page shows (millisecond
/// precision, UTC).
fn iso_millis(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn timeline_spans(rows: Vec<TimelineRow>) -> Vec<TimelineSpan> {
    rows.into_iter()
        .map(|row| TimelineSpan {
            cidr: row.cidr,
            first: iso_millis(row.start_ms),
            last: iso_millis(row.end_ms),
            events: row.events,
        })
        .collect()
}

#[utoipa::path(
    get,
    path = "/api/v1/kill-chain/page",
    summary = "The kill-chain page in one answer: the ATT&CK coverage, the tactic flow and the campaign timeline.",
    description = "apiary-dashboard#578: the page made three reads (the three charts) and reshaped them itself. The window applies to the coverage and the flow, as on the two chart endpoints; the timeline is every campaign.",
    params(
        ("since" = inline(Option<String>), Query, description = "Window: `all` (capped at 168 hours), or a duration such as `24h` or `7d` (capped at 168 hours). Unset, the last 48 hours (#426)."),
    ),
    responses(
        (status = 400, description = "Rejected: the window is not one this endpoint reads.", body = String, content_type = "text/plain"),
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed a query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn page(
    State(state): State<AppState>,
    Query(window): Query<WindowQuery>,
) -> Result<Json<KillChainPage>, (StatusCode, String)> {
    let since = || WindowQuery { since: window.since.clone() };
    let (grid, sankey, timeline) = tokio::try_join!(
        attck_coverage(State(state.clone()), Query(since())),
        self::sankey(State(state.clone()), Query(since())),
        campaign_timeline(State(state.clone())),
    )?;
    let Json(grid) = grid;
    Ok(Json(KillChainPage {
        coverage: coverage_cells(&grid),
        tactics: grid.tactics,
        flow: flow_of(sankey.0),
        timeline: timeline_spans(timeline.0),
    }))
}

#[cfg(test)]
mod page_tests {
    use super::*;

    #[test]
    fn a_cell_splits_its_technique_and_drops_when_out_of_range() {
        let grid = AttckGrid {
            tactics: vec!["Execution", "Persistence"],
            techniques: vec!["T1059.004 Unix Shell".into(), "T1098 Account Manipulation".into()],
            cells: vec![
                AttckCell { tactic_idx: 0, technique_idx: 0, count: 7 },
                AttckCell { tactic_idx: 1, technique_idx: 1, count: 2 },
                AttckCell { tactic_idx: 5, technique_idx: 0, count: 1 },
                AttckCell { tactic_idx: 0, technique_idx: 9, count: 1 },
            ],
        };
        assert_eq!(
            coverage_cells(&grid),
            vec![
                CoverageCell { tactic: "Execution", technique: "T1059.004".into(), name: "Unix Shell".into(), events: 7 },
                CoverageCell { tactic: "Persistence", technique: "T1098".into(), name: "Account Manipulation".into(), events: 2 },
            ]
        );
    }

    #[test]
    fn links_point_at_nodes_by_position_and_unknown_names_drop() {
        let flow = flow_of(SankeyData {
            nodes: vec![SankeyNode { name: "Execution".into() }, SankeyNode { name: "Persistence".into() }],
            links: vec![
                SankeyLink { source: "Execution".into(), target: "Persistence".into(), value: 3 },
                SankeyLink { source: "Execution".into(), target: "Impact".into(), value: 1 },
            ],
        });
        assert_eq!(flow.links, vec![FlowLink { source: 0, target: 1, value: 3 }]);
    }

    #[test]
    fn timeline_spans_are_iso_instants_with_milliseconds() {
        let spans = timeline_spans(vec![TimelineRow {
            cidr: "198.51.100.0/24".into(),
            start_ms: 1_765_584_000_000,
            end_ms: 1_765_587_600_500,
            score: 1.0,
            events: 12,
        }]);
        assert_eq!(spans[0].first, "2025-12-13T00:00:00.000Z");
        assert_eq!(spans[0].last, "2025-12-13T01:00:00.500Z");
        assert_eq!(spans[0].events, 12);
    }
}

#[cfg(test)]
mod window_tests {
    use super::*;

    fn since(text: &str) -> WindowQuery {
        WindowQuery {
            since: Some(text.to_string()),
        }
    }

    #[test]
    fn no_window_is_the_48_hours_the_page_always_read() {
        assert_eq!(hours_of(&WindowQuery::default()), Ok(DEFAULT_HOURS));
    }

    #[test]
    fn presets_name_their_hours() {
        assert_eq!(hours_of(&since("1h")), Ok(1));
        assert_eq!(hours_of(&since("6h")), Ok(6));
        assert_eq!(hours_of(&since("24h")), Ok(24));
        assert_eq!(hours_of(&since("7d")), Ok(168));
    }

    #[test]
    fn all_time_and_longer_spans_are_capped_at_the_rollup_retention() {
        assert_eq!(hours_of(&since("all")), Ok(MAX_HOURS));
        assert_eq!(hours_of(&since("30d")), Ok(MAX_HOURS));
    }

    #[test]
    fn a_refused_window_names_the_accepted_forms() {
        assert!(hours_of(&since("yesterday")).is_err());
        assert!(hours_of(&since("0h")).is_err());
        assert!(hours_of(&since("2w")).is_err());
    }
}
