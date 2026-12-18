//! /api/v1/source-health — per-sensor ingestion freshness + ES cluster
//! state, the port's version of the Go source-health page's ES half, plus
//! (#1682) the filebeat/log-tail half this module's own doc comment used
//! to defer to #1610 — that issue's scope turned out to be ES-native
//! worker migrations only (attacker-identity, agent-intrusion, ip-
//! enrichment, correlator, es-results-importer, payload-inventory) and
//! closed without ever touching Filebeat. worker.rs's filebeat_alerts
//! already ports elastic.go's refreshFilebeat query for alerting
//! purposes; pipeline_health below reuses the same FILEBEAT_URL /stats
//! shape for the read-only status card source_health.html had.

use axum::{extract::State, http::StatusCode, Json};
use serde::Serialize;
use serde_json::json;

use crate::AppState;

#[derive(Serialize)]
pub struct SensorHealth {
    pub sensor: String,
    pub documents: u64,
    pub last_seen: String,
    /// ACTIVE / QUIET / STALE, relative to how often this sensor normally
    /// speaks rather than a flat hour for the whole fleet — see
    /// `sensor_state` for why (#1931).
    pub state: String,
    /// #3908: documents in Zeek's per-PDU Modbus log from this sensor, all
    /// time. They are NOT in `documents` (or in any total on this page):
    /// one doc per Modbus request or response from a few dozen pollers was
    /// 59 % of every event and made this page take 14 s. Present only on
    /// the sensors that write that log, so the zeek rows can still say
    /// where the rest of their data went.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modbus_pdus: Option<u64>,
}

#[derive(Serialize)]
pub struct Storage {
    pub cluster_status: String,
    pub index_count: u64,
    pub doc_count: u64,
    pub store_bytes: u64,
}

#[utoipa::path(
    get,
    path = "/api/v1/settings/storage",
    summary = "Index sizes and document counts.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// /api/v1/settings/storage — the ES storage summary the legacy settings
/// modal's storage pane shows.
pub async fn storage(State(state): State<AppState>) -> Result<Json<Storage>, (StatusCode, String)> {
    let (index_count, doc_count, store_bytes) = state
        .es
        .storage_summary()
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(Storage {
        cluster_status: state.es.cluster_status().await,
        index_count,
        doc_count,
        store_bytes,
    }))
}

/// YARA scanner card (ui/source_health.html "YARA scanner",
/// dashboard/yara.go yaraSummary) — aggregated from the yara-analysis-v1
/// ES mirror, the same read-only path the Go page used.
#[derive(Serialize)]
pub struct YaraHealth {
    /// false when the yara-analysis-v1 search failed — the Go card's
    /// Enabled bit (loadYaraSamplesES' ok).
    pub enabled: bool,
    pub last_scan: String,
    pub rules_sha256: String,
    pub samples: u64,
    pub matched: u64,
    pub errors: u64,
}

/// "Dashboard runtime" card, ported honestly: this is the Rust backend
/// service, so Go heap/goroutines have no equivalent — /proc/self uptime
/// and memory stand in.
#[derive(Serialize)]
pub struct RuntimeHealth {
    pub uptime_seconds: u64,
    pub rss_bytes: u64,
    pub vm_bytes: u64,
}

/// "Ingestion freshness" card — dashboard/elastic.go refresh()'s verdict:
/// healthy, delayed (>2m), stale (>15m) on the newest indexed event.
#[derive(Serialize)]
pub struct IngestFreshness {
    pub state: String,
    pub last_ingest: String,
    pub age_seconds: i64,
    pub recent_dead_letters: u64,
}

/// "Pipeline status" card (source_health.html:55) — Filebeat's own
/// libbeat output-events counters via FILEBEAT_URL's /stats endpoint,
/// plus decode failures (filebeat-* is Filebeat's own default index for
/// lines its json.decode processor couldn't parse at all — a distinct,
/// earlier failure layer than dead-letter-honeypot, which only holds
/// documents ES itself rejected).
#[derive(Serialize)]
pub struct PipelineHealth {
    /// "disabled" (no FILEBEAT_URL), "unreachable", an HTTP status
    /// string, or "healthy".
    pub state: String,
    pub acked: i64,
    pub failed: i64,
    pub dropped: i64,
    pub active: i64,
    pub decode_failures: u64,
}

#[derive(Serialize)]
pub struct SourceHealth {
    pub cluster_status: String,
    pub total_documents: u64,
    pub sensors: Vec<SensorHealth>,
    pub yara: YaraHealth,
    pub runtime: RuntimeHealth,
    pub ingest: IngestFreshness,
    pub dead_letters: u64,
    pub pipeline: PipelineHealth,
    /// #3330: whether the alerts this page is about actually reach the
    /// configured webhook. It belongs here rather than only in Settings
    /// because this is the page an operator opens when something is not
    /// arriving — "the pipeline is fine, the webhook is refusing us" is
    /// the distinction it can now make.
    pub webhook: crate::webhook_delivery::DeliveryHealth,
    /// Events in the last 24h whose source address could not be recovered
    /// — the same documents the events explorer renders as `unattributed`
    /// (#1723). They are counted in every total above but belong to no
    /// source IP, so per-source counts legitimately do not add up to the
    /// totals beside them; without this the discrepancy reads as a bug in
    /// the dashboard rather than a property of tunnel-delivered traffic.
    pub unattributed_24h: u64,
    /// #4126 follow-up: per sensor, the last 24 h of payloads seen vs captured,
    /// truncated, and seen-not-captured (the gap that alerts).
    pub payload_capture: Vec<crate::payload_seen::PayloadCaptureHealth>,
    /// #3573: events in the last 24h that carry no source address because the
    /// fleet itself produced them (our VPS and homeserver, health checks,
    /// operator UIs, link-local and loopback). Not attacker traffic, so not in
    /// `unattributed_24h`; shown as its own line.
    pub fleet_internal_24h: u64,
    /// #3908: all documents in Zeek's per-PDU Modbus log
    /// (`es::MODBUS_DETAIL_INDICES`), counted separately because every
    /// other figure here leaves them out; the per-sensor split is on the
    /// zeek rows' `modbus_pdus`. 0 when the count could not be read.
    pub modbus_pdus: u64,
    /// Payload Workbench runs the reconcile sweep has not finished (see
    /// `WorkbenchHealth`). Shown here because this is the page an operator
    /// opens when analysis results stop arriving.
    pub workbench: WorkbenchHealth,
    /// The shared GPU queue (`gpu-job-queue`): Ghidra's jobs waiting for the
    /// GPU's headroom (see `GpuQueueHealth`).
    pub gpu_queue: GpuQueueHealth,
    /// #4047: the detonation bridges' host isolation, from the analyzer
    /// readiness probe. An alert means a host table dropped packets that
    /// should never reach it; the route stays unavailable until it is reset.
    pub sandbox_isolation: SandboxIsolationHealth,
    /// #4339: upstream rule and knowledge feed freshness (see feeds.rs).
    pub feeds: crate::feeds::Feeds,
}

/// Host isolation of every detonation bridge (#4047, #4048), as the host
/// readiness probe last reported it.
#[derive(Serialize, Default, Clone, Debug, PartialEq)]
pub struct SandboxIsolationHealth {
    /// False when there is no probe report at all; the page then says so.
    pub checked: bool,
    /// The report exists but is older than the probe's freshness limit, so
    /// the bridges below may no longer be true.
    pub stale: bool,
    pub probed_at: String,
    pub bridges: Vec<BridgeIsolationHealth>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct BridgeIsolationHealth {
    pub bridge: String,
    pub route: String,
    pub verified: bool,
    pub alert: bool,
    pub reason: String,
    pub failures: Vec<String>,
    pub input_drops: u64,
    pub forward_drops: u64,
}

pub fn sandbox_isolation_from(
    report: Option<&crate::analyzer_readiness::ReadinessReport>,
    now: chrono::DateTime<chrono::Utc>,
) -> SandboxIsolationHealth {
    let Some(report) = report else {
        return SandboxIsolationHealth::default();
    };
    let mut bridges: Vec<BridgeIsolationHealth> = report
        .isolation
        .iter()
        .map(|(bridge, state)| BridgeIsolationHealth {
            bridge: bridge.clone(),
            route: state.route.clone(),
            verified: state.verified,
            alert: state.alert,
            reason: state.reason.clone(),
            failures: state.failures.clone(),
            input_drops: state.drops.input,
            forward_drops: state.drops.forward,
        })
        .collect();
    bridges.sort_by(|a, b| a.bridge.cmp(&b.bridge));
    SandboxIsolationHealth {
        checked: true,
        stale: !crate::analyzer_readiness::is_fresh(report, now),
        probed_at: report.probed_at.clone(),
        bridges,
    }
}

/// Grace after a child's own limit before it counts as stuck. The reconcile
/// sweep times an open child out within about a minute of its limit, so a child
/// still open past this has not been reconciled at all.
const WORKBENCH_STUCK_GRACE_S: i64 = 10 * 60;

const RUN_SCAN_LIMIT: usize = 500;

#[derive(Serialize, Default, Clone, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum RunCoverage {
    Complete,
    Partial,
    #[default]
    Unavailable,
}

/// Workbench runs whose reconcile is not making progress.
#[derive(Serialize, Default, Clone, Debug, PartialEq)]
pub struct WorkbenchHealth {
    pub coverage: RunCoverage,
    pub inspected: usize,
    pub observed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub query_ms: Option<u64>,
    /// Older clients must never read a partial zero as a clean check.
    pub checked: bool,
    pub stuck_runs: u64,
    pub stuck_children: u64,
    /// Minutes past its limit of the most overdue stuck child; 0 when none.
    pub oldest_stuck_minutes: i64,
}

/// Counts open children, in the non-terminal runs of an ES search response,
/// that are past their limit by more than the grace. A queued child's limit is
/// the earlier of its queue deadline and its deadline, which is how the sweep
/// (workbench_orchestrator::reconcile_run) times it out.
pub fn workbench_stuck_from(runs: &serde_json::Value, now: chrono::DateTime<chrono::Utc>) -> WorkbenchHealth {
    let Some(hits) = runs["hits"]["hits"].as_array() else {
        return WorkbenchHealth::default();
    };
    let total = &runs["hits"]["total"];
    let complete = total["relation"] == "eq"
        && total["value"].as_u64() == Some(hits.len() as u64)
        && runs["timed_out"] == false
        && runs["_shards"]["failed"] == 0
        && runs["terminated_early"] != true;
    let mut health = WorkbenchHealth {
        inspected: hits.len(),
        observed_at: Some(now),
        query_ms: runs["took"].as_u64(),
        ..Default::default()
    };
    let mut valid = complete;
    let grace = chrono::Duration::seconds(WORKBENCH_STUCK_GRACE_S);
    for hit in hits {
        let Some(children) = hit["_source"]["children"].as_array() else {
            valid = false;
            continue;
        };
        let mut run_stuck = false;
        for child in children {
            let state = child["state"].as_str().unwrap_or("");
            if crate::workbench_domain::is_terminal_state(state) {
                continue;
            }
            let parse = |key: &str| {
                child[key]
                    .as_str()
                    .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
            };
            let Some(deadline) = parse("deadline") else {
                valid = false;
                continue;
            };
            let limit = match (state == "queued", parse("queue_deadline")) {
                (true, Some(queue)) if queue < deadline => queue,
                _ => deadline,
            };
            let overdue = now - limit.with_timezone(&chrono::Utc);
            if overdue > grace {
                health.stuck_children += 1;
                run_stuck = true;
                health.oldest_stuck_minutes = health.oldest_stuck_minutes.max(overdue.num_minutes());
            }
        }
        if run_stuck {
            health.stuck_runs += 1;
        }
    }
    health.checked = valid;
    health.coverage = if valid { RunCoverage::Complete } else { RunCoverage::Partial };
    health
}

/// Reads the non-terminal runs and reports the stuck ones. An ES error leaves
/// `checked` false, which the page says rather than reading as "none stuck".
async fn workbench_health(state: &AppState) -> WorkbenchHealth {
    let runs = state
        .es
        .search_index(
            &[crate::workbench_es::RUNS_INDEX],
            json!({
                "size": RUN_SCAN_LIMIT,
                "track_total_hits": RUN_SCAN_LIMIT + 1,
                "query": {"bool": {"must_not": [
                    {"terms": {"state": crate::workbench_domain::TERMINAL_STATES}}
                ]}},
                "_source": ["id", "children"]
            }),
        )
        .await;
    match runs {
        Ok(runs) => workbench_stuck_from(&runs, chrono::Utc::now()),
        Err(_) => WorkbenchHealth::default(),
    }
}

/// A queued GPU job waiting longer than this is stalled.
pub const GPU_QUEUE_STALL_MINUTES: i64 = 60;

/// The shared GPU queue (`gpu-job-queue`, gpu_queue.py) as source health reads
/// it: jobs waiting for the GPU's headroom, and how long the oldest has
/// waited. A job still waiting past `GPU_QUEUE_STALL_MINUTES` is stalled.
#[derive(Serialize, Default, Clone, Debug, PartialEq)]
pub struct GpuQueueHealth {
    /// False when the queue index could not be read; the counts are then unknown.
    pub checked: bool,
    pub queued: u64,
    pub stalled: u64,
    /// Minutes the oldest queued job has waited; 0 when none.
    pub oldest_queued_minutes: i64,
}

/// Counts the queued jobs of a `gpu-job-queue` search response by how long
/// each has waited since `requested_at`.
pub fn gpu_queue_health_from(jobs: &serde_json::Value, now: chrono::DateTime<chrono::Utc>) -> GpuQueueHealth {
    let mut health = GpuQueueHealth { checked: true, ..Default::default() };
    let stall = chrono::Duration::minutes(GPU_QUEUE_STALL_MINUTES);
    for hit in jobs["hits"]["hits"].as_array().into_iter().flatten() {
        let source = &hit["_source"];
        if source["status"].as_str() != Some("queued") {
            continue;
        }
        health.queued += 1;
        let Some(requested) = source["requested_at"]
            .as_str()
            .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
        else {
            continue;
        };
        let waited = now - requested.with_timezone(&chrono::Utc);
        health.oldest_queued_minutes = health.oldest_queued_minutes.max(waited.num_minutes());
        if waited > stall {
            health.stalled += 1;
        }
    }
    health
}

/// Reads the queued GPU jobs. An ES error leaves `checked` false.
async fn gpu_queue_health(state: &AppState) -> GpuQueueHealth {
    let jobs = state
        .es
        .search_index(
            &["gpu-job-queue"],
            json!({
                "size": 500,
                "query": {"term": {"status.keyword": "queued"}},
                "_source": ["status", "requested_at"]
            }),
        )
        .await;
    match jobs {
        Ok(jobs) => gpu_queue_health_from(&jobs, chrono::Utc::now()),
        Err(_) => GpuQueueHealth::default(),
    }
}

/// Total and per-sensor document counts of the per-PDU Modbus log (#3908).
/// A cheap read on its own: no query, one terms aggregation on a field
/// that is constant per index. A failure degrades to "unknown" (all zero)
/// rather than failing the page.
async fn modbus_pdu_counts(state: &AppState) -> (u64, std::collections::HashMap<String, u64>) {
    // #3910: an all-time count, so the worker's snapshot serves it.
    if let Some(snapshot) = crate::page_rollup::read(state, crate::page_rollup::SOURCE_HEALTH_MODBUS).await {
        return parse_modbus_pdu_counts(&snapshot);
    }
    match state.es.search_index(crate::es::MODBUS_DETAIL_INDICES, modbus_pdu_body()).await {
        Ok(result) => parse_modbus_pdu_counts(&result),
        Err(error) => {
            tracing::warn!(%error, "source-health: modbus PDU count failed");
            (0, Default::default())
        }
    }
}

/// The Modbus PDU count behind `source-health`, shared with its snapshot.
pub(crate) fn modbus_pdu_body() -> serde_json::Value {
    json!({
        "size": 0,
        "track_total_hits": true,
        "aggs": {"sensors": {"terms": {"field": "event.sensor", "size": 10}}}
    })
}

fn parse_modbus_pdu_counts(result: &serde_json::Value) -> (u64, std::collections::HashMap<String, u64>) {
    let total = result["hits"]["total"]["value"].as_u64().unwrap_or(0);
    let per_sensor = result["aggregations"]["sensors"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|bucket| Some((bucket["key"].as_str()?.to_string(), bucket["doc_count"].as_u64()?)))
        .collect();
    (total, per_sensor)
}

/// Uptime + memory from /proc/self — zeroes off Linux or on parse failure
/// rather than failing the whole endpoint.
fn runtime_health() -> RuntimeHealth {
    let mut health = RuntimeHealth { uptime_seconds: 0, rss_bytes: 0, vm_bytes: 0 };
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            let kb = |line: &str| {
                line.split_whitespace().nth(1).and_then(|value| value.parse::<u64>().ok()).unwrap_or(0) * 1024
            };
            if line.starts_with("VmRSS:") {
                health.rss_bytes = kb(line);
            } else if line.starts_with("VmSize:") {
                health.vm_bytes = kb(line);
            }
        }
    }
    // starttime is stat field 22, counted from after the ")" closing the
    // comm field (comm itself may contain spaces). Ticks are _SC_CLK_TCK,
    // which is 100 on every Linux this deploys to (no libc dep to ask).
    if let (Ok(stat), Ok(uptime)) =
        (std::fs::read_to_string("/proc/self/stat"), std::fs::read_to_string("/proc/uptime"))
    {
        let boot_seconds = uptime.split_whitespace().next().and_then(|v| v.parse::<f64>().ok());
        let start_ticks = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(19))
            .and_then(|v| v.parse::<f64>().ok());
        if let (Some(boot), Some(start)) = (boot_seconds, start_ticks) {
            health.uptime_seconds = (boot - start / 100.0).max(0.0) as u64;
        }
    }
    health
}

async fn yara_health(state: &AppState) -> YaraHealth {
    let body = json!({
        "size": 1,
        "track_total_hits": true,
        "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        "query": {"exists": {"field": "yara.sha256"}},
        "aggs": {
            // matched/errors mirror yaraSummary's len(Matches)>0 /
            // Error != "" counts; an empty array has no value in ES, so
            // exists alone matches Go's len>0.
            "matched": {"filter": {"exists": {"field": "yara.matches"}}},
            "errors": {"filter": {"bool": {
                "filter": [{"exists": {"field": "yara.error"}}],
                "must_not": [{"term": {"yara.error": ""}}]
            }}}
        }
    });
    let Ok(result) = state.es.search_index(&["yara-analysis-v1"], body).await else {
        return YaraHealth {
            enabled: false,
            last_scan: String::new(),
            rules_sha256: String::new(),
            samples: 0,
            matched: 0,
            errors: 0,
        };
    };
    let newest = &result["hits"]["hits"][0]["_source"];
    // report.updated_at is scanner.py's whole-corpus results.json stamp;
    // yara.scanned_at the per-sample one. Newest doc first, prefer the
    // corpus stamp like yaraSummary's max-of-both.
    let last_scan = [&newest["report"]["updated_at"], &newest["yara"]["report_updated_at"], &newest["yara"]["scanned_at"]]
        .iter()
        .filter_map(|value| value.as_str())
        .max()
        .unwrap_or("")
        .to_string();
    YaraHealth {
        enabled: true,
        last_scan,
        rules_sha256: newest["report"]["rules_sha256"].as_str().unwrap_or("").to_string(),
        samples: result["hits"]["total"]["value"].as_u64().unwrap_or(0),
        matched: result["aggregations"]["matched"]["doc_count"].as_u64().unwrap_or(0),
        errors: result["aggregations"]["errors"]["doc_count"].as_u64().unwrap_or(0),
    }
}

/// Total + last-24h dead letters (elastic.go refresh()'s DeadLetters /
/// RecentDeadLetters counts). ignore_unavailable makes a missing index 0.
async fn dead_letter_counts(state: &AppState) -> (u64, u64) {
    let body = json!({
        "size": 0,
        "track_total_hits": true,
        "aggs": {"recent": {"filter": {"range": {"@timestamp": {"gte": "now-24h"}}}}}
    });
    match state.es.search_index(&["dead-letter-honeypot"], body).await {
        Ok(result) => (
            result["hits"]["total"]["value"].as_u64().unwrap_or(0),
            result["aggregations"]["recent"]["doc_count"].as_u64().unwrap_or(0),
        ),
        Err(_) => (0, 0),
    }
}

/// filebeat-* decode-failure count (elastic.go refresh()'s
/// FilebeatDecodeFailures — a plain doc count, no aggregation needed).
/// ignore_unavailable makes a missing index (no Filebeat json.decode
/// failures ever shipped) read as 0, not an error.
async fn filebeat_decode_failures(state: &AppState) -> u64 {
    state
        .es
        .search_index(&["filebeat-*"], json!({"size": 0, "track_total_hits": true}))
        .await
        .ok()
        .and_then(|result| result["hits"]["total"]["value"].as_u64())
        .unwrap_or(0)
}

async fn pipeline_health(state: &AppState) -> PipelineHealth {
    let decode_failures = filebeat_decode_failures(state).await;
    // Unset or blank means Filebeat is not co-located with this backend
    // (#3576): report "disabled" instead of probing a name that cannot
    // resolve and calling the pipeline "unreachable".
    let url = std::env::var("FILEBEAT_URL").unwrap_or_default().trim().to_string();
    if url.is_empty() {
        return PipelineHealth { state: "disabled".into(), acked: 0, failed: 0, dropped: 0, active: 0, decode_failures };
    }
    let stats_url = format!("{}/stats", url.trim_end_matches('/'));
    let client = reqwest::Client::new();
    let (fb_state, acked, failed, dropped, active) = match client.get(&stats_url).send().await {
        Err(_) => ("unreachable".to_string(), 0, 0, 0, 0),
        Ok(response) if !response.status().is_success() => (response.status().to_string(), 0, 0, 0, 0),
        Ok(response) => match response.json::<serde_json::Value>().await {
            Ok(body) => {
                let events = &body["libbeat"]["output"]["events"];
                (
                    "healthy".to_string(),
                    events["acked"].as_i64().unwrap_or(0),
                    events["failed"].as_i64().unwrap_or(0),
                    events["dropped"].as_i64().unwrap_or(0),
                    events["active"].as_i64().unwrap_or(0),
                )
            }
            Err(_) => (String::new(), 0, 0, 0, 0),
        },
    };
    PipelineHealth { state: fb_state, acked, failed, dropped, active, decode_failures }
}

/// Seven days, in seconds -- the window `recent` counts over.
const RATE_WINDOW_S: i64 = 7 * 24 * 3600;

/// How many of a sensor's own typical gaps may pass before it is stale.
///
/// Ten is deliberately generous. The cost of being late to call a quiet
/// sensor stale is that somebody notices an hour later; the cost of being
/// early is an alert that fires forever and teaches the operator to ignore
/// the place where real ones appear.
const STALE_GAP_MULTIPLE: i64 = 10;

/// Never call a sensor stale sooner than this, however chatty it is.
const MIN_STALE_S: i64 = 3600;

/// Never wait longer than this, however quiet it is -- a sensor silent for
/// two weeks is worth saying out loud even if it only ever spoke monthly.
const MAX_STALE_S: i64 = 14 * 24 * 3600;

/// ACTIVE / QUIET / STALE, judged against the sensor's own rate (#1931).
///
/// This was a flat hour for every sensor. On a fleet where cowrie sees
/// millions of events a day and wordpot sees two, a flat hour means the
/// quiet ones are stale roughly twenty-three hours a day while behaving
/// perfectly -- measured live, wordpot's stale alert had re-fired 3,651
/// times and dicompot's 2,890, for sensors that answered a probe correctly
/// the moment they were asked.
///
/// So the threshold is the sensor's own median-ish gap (the 7-day window
/// over its own count in that window) times STALE_GAP_MULTIPLE, clamped.
/// cowrie's gap is sub-second, so it clamps to the one-hour floor and still
/// alerts within minutes of going quiet. wordpot's is ~12h, so it is given
/// days -- which is the point.
///
/// A sensor with no events in the window has no baseline to reason from and
/// falls back to the floor: it is either new or genuinely gone, and both are
/// worth surfacing.
fn sensor_state(age_s: i64, recent_7d: u64) -> &'static str {
    let stale_after = if recent_7d == 0 {
        MIN_STALE_S
    } else {
        let typical_gap_s = RATE_WINDOW_S / recent_7d as i64;
        (typical_gap_s * STALE_GAP_MULTIPLE).clamp(MIN_STALE_S, MAX_STALE_S)
    };
    // QUIET is the run-up to stale rather than a second fixed step, so a
    // chatty sensor still reads QUIET within minutes and a slow one does
    // not flap straight from ACTIVE to STALE.
    let quiet_after = (stale_after / 12).max(300);

    if age_s < quiet_after {
        "ACTIVE"
    } else if age_s < stale_after {
        "QUIET"
    } else {
        "STALE"
    }
}

/// The all-time per-sensor aggregation behind `/api/v1/source-health`,
/// shared with its snapshot.
pub(crate) fn all_time_body() -> serde_json::Value {
    json!({
        "size": 0,
        "track_total_hits": true,
        // #1677/#1767: self-generated healthcheck probes are excluded from
        // every figure on this page. They are not an observation, and counting
        // them made this page actively misleading -- through the 45-hour
        // ingestion blackout that began 2026-08-20 21:00 a loopback probe
        // landed every nine seconds, so "ingestion freshness" read healthy the
        // whole way, and 61% of the "unattributed" count below was
        // healthchecks rather than tunnel-delivered traffic (312,685 of
        // 514,696 over 24h, measured 2026-08-23). It is also why the totals
        // here are smaller than the raw index size the storage pane reports.
        "query": {"bool": {"must_not": [crate::es::internal_probe_exclusion()]}},
        "aggs": {
            "sensors": {
                "terms": {"field": "event.sensor", "size": SENSOR_TERMS, "order": {"last": "desc"}},
                "aggs": {
                    "last": {"max": {"field": "@timestamp"}},
                    // #1931: how often this sensor normally speaks, so
                    // "stale" can mean "quiet for this sensor" rather than
                    // "quiet for an hour". Seven days is long enough to
                    // survive a slow weekend and short enough to notice a
                    // sensor that has genuinely changed rate.
                    "recent": {"filter": {"range": {"@timestamp": {"gte": "now-7d"}}}}
                }
            },
            "newest": {"max": {"field": "@timestamp"}},
            // Same 24h window dead_letter_counts() already uses, so the
            // two "last 24h" figures on this page mean the same thing.
            // must_not exists rather than a term on "": a tunnel-delivered
            // event has no source.ip field at all.
            //
            // #3573: split in two. The fleet's own traffic (DNS, NTP, ICMP,
            // health checks, operator UIs, our VPS and homeserver) is not an
            // attacker whose address went missing, and was most of this
            // number (290k of 692k over 24h on 2026-11-30). It is counted on
            // its own line below; what stays here is traffic that came
            // through the tunnel and whose client address is not recovered.
            "unattributed": {
                "filter": {
                    "bool": {
                        "filter": [{"range": {"@timestamp": {"gte": "now-24h"}}}],
                        "must_not": [{"exists": {"field": "source.ip"}}, crate::fleet::fleet_internal_filter()]
                    }
                }
            },
            "fleet_internal": {
                "filter": {
                    "bool": {
                        "filter": [
                            {"range": {"@timestamp": {"gte": "now-24h"}}},
                            crate::fleet::fleet_internal_filter()
                        ],
                        "must_not": [{"exists": {"field": "source.ip"}}]
                    }
                }
            }
        }
    })
}

const SENSOR_TERMS: usize = 60;

/// The live part of `/api/v1/source-health` next to its snapshot (#3910):
/// the newest event and each sensor's last event over the last hour.
/// Freshness is what this page is for, so it never trails by a cycle.
fn recent_body() -> serde_json::Value {
    json!({
        "size": 0,
        "track_total_hits": false,
        "query": {"bool": {
            "filter": [{"range": {"@timestamp": {"gte": RECENT_WINDOW}}}],
            "must_not": [crate::es::internal_probe_exclusion()]
        }},
        "aggs": {
            "sensors": {
                "terms": {"field": "event.sensor", "size": SENSOR_TERMS, "order": {"last": "desc"}},
                "aggs": {"last": {"max": {"field": "@timestamp"}}}
            },
            "newest": {"max": {"field": "@timestamp"}}
        }
    })
}

const RECENT_WINDOW: &str = "now-1h";

/// The answer to [`all_time_body`]: the worker's snapshot with the last hour
/// read live on top ([`with_recent`]), or the whole search live when no
/// recent snapshot exists.
async fn sensor_activity(state: &AppState) -> anyhow::Result<serde_json::Value> {
    match crate::page_rollup::read(state, crate::page_rollup::SOURCE_HEALTH).await {
        Some(snapshot) => {
            let recent = state.es.search_agg(recent_body()).await?;
            Ok(with_recent(&snapshot, &recent))
        }
        None => state.es.search_agg(all_time_body()).await,
    }
}

/// A snapshot of [`all_time_body`] brought up to date with an answer to
/// [`recent_body`]: `newest` and every sensor's `last` are the later of the
/// two, a sensor that only the last hour knows is added with that hour's
/// events, and the sensors are ordered by `last` again. Counts (documents,
/// the 7-day rate, unattributed) stay as of the snapshot, at most a few
/// minutes behind.
fn with_recent(snapshot: &serde_json::Value, recent: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    let later = |old: &Value, new: &Value| -> Value {
        match (old["value"].as_f64(), new["value"].as_f64()) {
            (Some(old_ms), Some(new_ms)) if new_ms > old_ms => new.clone(),
            (None, Some(_)) => new.clone(),
            _ => old.clone(),
        }
    };
    let mut result = snapshot.clone();
    let aggs = &recent["aggregations"];
    result["aggregations"]["newest"] = later(&snapshot["aggregations"]["newest"], &aggs["newest"]);
    let mut buckets: Vec<Value> = snapshot["aggregations"]["sensors"]["buckets"].as_array().cloned().unwrap_or_default();
    for live in aggs["sensors"]["buckets"].as_array().into_iter().flatten() {
        match buckets.iter_mut().find(|bucket| bucket["key"] == live["key"]) {
            Some(bucket) => bucket["last"] = later(&bucket["last"], &live["last"]),
            None => buckets.push(json!({
                "key": live["key"],
                "doc_count": live["doc_count"],
                "last": live["last"],
                "recent": {"doc_count": live["doc_count"]},
            })),
        }
    }
    buckets.sort_by(|a, b| {
        let last = |bucket: &Value| bucket["last"]["value"].as_f64().unwrap_or(0.0);
        last(b).total_cmp(&last(a))
    });
    buckets.truncate(SENSOR_TERMS);
    result["aggregations"]["sensors"]["buckets"] = Value::Array(buckets);
    result
}

#[utoipa::path(
    get,
    path = "/api/v1/source-health",
    summary = "Per-source ingestion health, the page behind \"Source & pipeline health\".",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn source_health(State(state): State<AppState>) -> Result<Json<SourceHealth>, (StatusCode, String)> {
    read_source_health(&state).await.map(Json)
}

/// The source-health reading behind `/api/v1/source-health`, for the shell
/// summary's conditions as well as the page.
pub(crate) async fn read_source_health(state: &AppState) -> Result<SourceHealth, (StatusCode, String)> {
    let state = state.clone();
    // #3908: the fleet-wide aggregation skips the per-PDU Modbus log, which
    // is counted on its own beside it.
    let (result, (modbus_pdus, modbus_per_sensor)) = tokio::join!(sensor_activity(&state), modbus_pdu_counts(&state));
    let result = result.map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;

    let cluster_status = state.es.cluster_status().await;
    let total_documents = result["hits"]["total"]["value"].as_u64().unwrap_or(0);
    let now_ms = chrono::Utc::now().timestamp_millis();

    let newest_ms = result["aggregations"]["newest"]["value"].as_f64().map(|value| value as i64);
    let ingest_age_s = newest_ms.map(|ms| ((now_ms - ms) / 1000).max(0));
    let (dead_letters, recent_dead_letters) = dead_letter_counts(&state).await;
    let ingest = IngestFreshness {
        // elastic.go refresh(): healthy, delayed over 2 minutes, stale
        // over 15.
        state: match ingest_age_s {
            None => "unknown",
            Some(age) if age > 15 * 60 => "stale",
            Some(age) if age > 2 * 60 => "delayed",
            Some(_) => "healthy",
        }
        .to_string(),
        last_ingest: result["aggregations"]["newest"]["value_as_string"].as_str().unwrap_or("").to_string(),
        age_seconds: ingest_age_s.unwrap_or(-1),
        recent_dead_letters,
    };
    let yara = yara_health(&state).await;
    let sensors = result["aggregations"]["sensors"]["buckets"]
        .as_array()
        .map(|buckets| {
            buckets
                .iter()
                .map(|bucket| {
                    let last_ms = bucket["last"]["value"].as_f64().unwrap_or(0.0) as i64;
                    let age_s = ((now_ms - last_ms) / 1000).max(0);
                    let recent_7d = bucket["recent"]["doc_count"].as_u64().unwrap_or(0);
                    let sensor = bucket["key"].as_str().unwrap_or("").to_string();
                    SensorHealth {
                        modbus_pdus: modbus_per_sensor.get(&sensor).copied(),
                        sensor,
                        documents: bucket["doc_count"].as_u64().unwrap_or(0),
                        last_seen: bucket["last"]["value_as_string"].as_str().unwrap_or("").to_string(),
                        state: sensor_state(age_s, recent_7d).to_string(),
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let workbench = workbench_health(&state).await;
    let gpu_queue = gpu_queue_health(&state).await;
    let payload_capture = crate::payload_seen::capture_health(&state).await;
    let feeds = crate::feeds::load(&state).await;
    Ok(SourceHealth {
        feeds,
        cluster_status,
        payload_capture,
        total_documents,
        sensors,
        yara,
        runtime: runtime_health(),
        ingest,
        dead_letters,
        pipeline: pipeline_health(&state).await,
        // Never a hard failure of this endpoint: a delivery record that
        // cannot be read leaves the rest of the page worth rendering, and
        // the card states its own reason.
        webhook: crate::webhook_delivery::summary(&state.es).await,
        unattributed_24h: result["aggregations"]["unattributed"]["doc_count"].as_u64().unwrap_or(0),
        fleet_internal_24h: result["aggregations"]["fleet_internal"]["doc_count"].as_u64().unwrap_or(0),
        modbus_pdus,
        workbench,
        gpu_queue,
        sandbox_isolation: sandbox_isolation_from(crate::analyzer_readiness::load().as_ref(), chrono::Utc::now()),
    })
}


#[cfg(test)]
mod tests {
    use super::sensor_state;

    fn sensor(key: &str, docs: u64, last_ms: f64, recent: u64) -> serde_json::Value {
        serde_json::json!({
            "key": key, "doc_count": docs,
            "last": {"value": last_ms, "value_as_string": format!("t{last_ms}")},
            "recent": {"doc_count": recent}
        })
    }

    #[test]
    fn the_last_hour_brings_a_snapshot_up_to_date() {
        let snapshot = serde_json::json!({
            "hits": {"total": {"value": 1000, "relation": "eq"}},
            "aggregations": {
                "newest": {"value": 500.0, "value_as_string": "t500"},
                "unattributed": {"doc_count": 7},
                "sensors": {"buckets": [sensor("cowrie", 900, 500.0, 90), sensor("wordpot", 100, 400.0, 2)]}
            }
        });
        let recent = serde_json::json!({"aggregations": {
            "newest": {"value": 800.0, "value_as_string": "t800"},
            "sensors": {"buckets": [
                {"key": "suricata", "doc_count": 3, "last": {"value": 800.0, "value_as_string": "t800"}},
                {"key": "wordpot", "doc_count": 1, "last": {"value": 700.0, "value_as_string": "t700"}},
                {"key": "cowrie", "doc_count": 5, "last": {"value": 450.0, "value_as_string": "t450"}}
            ]}
        }});
        let merged = super::with_recent(&snapshot, &recent);
        // Freshness from the last hour, counts from the snapshot.
        assert_eq!(merged["aggregations"]["newest"]["value_as_string"], "t800");
        assert_eq!(merged["hits"]["total"]["value"], 1000);
        assert_eq!(merged["aggregations"]["unattributed"]["doc_count"], 7);
        let buckets = merged["aggregations"]["sensors"]["buckets"].as_array().unwrap();
        let keys: Vec<&str> = buckets.iter().map(|b| b["key"].as_str().unwrap()).collect();
        assert_eq!(keys, vec!["suricata", "wordpot", "cowrie"], "ordered by last again");
        assert_eq!(buckets[0]["doc_count"], 3, "a sensor only the last hour knows");
        assert_eq!(buckets[1]["last"]["value_as_string"], "t700");
        assert_eq!(buckets[1]["doc_count"], 100);
        assert_eq!(buckets[2]["last"]["value_as_string"], "t500", "an older live value never wins");

        // A quiet hour leaves the snapshot's own values.
        let quiet = serde_json::json!({"aggregations": {"newest": {"value": null}, "sensors": {"buckets": []}}});
        let merged = super::with_recent(&snapshot, &quiet);
        assert_eq!(merged["aggregations"]["newest"]["value_as_string"], "t500");
        assert_eq!(merged["aggregations"]["sensors"], snapshot["aggregations"]["sensors"]);
    }

    #[test]
    fn the_snapshot_runs_the_live_body() {
        // The live fallback and the snapshot are one request, and the live
        // part is only the last hour.
        let body = super::all_time_body();
        assert_eq!(body["track_total_hits"], true);
        assert!(body["query"]["bool"].get("filter").is_none(), "all time");
        let recent = super::recent_body();
        assert_eq!(recent["query"]["bool"]["filter"][0]["range"]["@timestamp"]["gte"], "now-1h");
        assert_eq!(recent["query"]["bool"]["must_not"], body["query"]["bool"]["must_not"]);
    }

    #[test]
    fn modbus_pdu_counts_read_total_and_per_sensor() {
        let result = serde_json::json!({
            "hits": {"total": {"value": 218_332_307u64, "relation": "eq"}},
            "aggregations": {"sensors": {"buckets": [
                {"key": "zeek", "doc_count": 178_222_049u64},
                {"key": "zeek-proxy", "doc_count": 40_110_258u64}
            ]}}
        });
        let (total, per_sensor) = super::parse_modbus_pdu_counts(&result);
        assert_eq!(total, 218_332_307);
        assert_eq!(per_sensor.get("zeek"), Some(&178_222_049));
        assert_eq!(per_sensor.get("zeek-proxy"), Some(&40_110_258));
        assert_eq!(super::parse_modbus_pdu_counts(&serde_json::Value::Null), (0, Default::default()));
    }

    // Rates measured on the live fleet, 2026-08-25.
    const COWRIE_7D: u64 = 2_000_000; // millions a day
    const WORDPOT_7D: u64 = 14; // two a day
    const DICOMPOT_7D: u64 = 112; // sixteen a day

    #[test]
    fn a_quiet_sensor_is_not_stale_while_it_is_behaving() {
        // The bug. wordpot sees two events a day, so a flat one-hour rule
        // called it stale roughly twenty-three hours out of every
        // twenty-four -- its stale alert had re-fired 3,651 times for a
        // sensor that answered a probe correctly when asked.
        let twelve_hours = 12 * 3600;
        assert_ne!(sensor_state(twelve_hours, WORDPOT_7D), "STALE");
        assert_ne!(sensor_state(708 * 60, DICOMPOT_7D), "STALE", "dicompot at 708m");
    }

    #[test]
    fn a_quiet_sensor_is_still_stale_eventually() {
        // Generous is not infinite: silence well past its own rhythm is
        // still worth saying.
        assert_eq!(sensor_state(6 * 24 * 3600, WORDPOT_7D), "STALE");
    }

    #[test]
    fn a_busy_sensor_still_alerts_within_the_hour() {
        // The half that must not regress. cowrie's typical gap is
        // sub-second, so it clamps to the floor and an outage surfaces as
        // fast as it ever did.
        assert_eq!(sensor_state(30, COWRIE_7D), "ACTIVE");
        assert_eq!(sensor_state(3599, COWRIE_7D), "QUIET");
        assert_eq!(sensor_state(3601, COWRIE_7D), "STALE");
    }

    #[test]
    fn a_sensor_with_no_history_falls_back_to_the_floor() {
        // No baseline to reason from: either brand new or genuinely gone,
        // and both are worth surfacing rather than waiting two weeks.
        assert_eq!(sensor_state(3601, 0), "STALE");
        assert_eq!(sensor_state(60, 0), "ACTIVE");
    }

    #[test]
    fn the_wait_is_bounded_at_both_ends() {
        // One event in the whole window would otherwise mean a seventy-day
        // threshold; and a firehose cannot push the floor below an hour.
        assert_eq!(sensor_state(15 * 24 * 3600, 1), "STALE", "capped at two weeks");
        assert_eq!(sensor_state(3601, u64::MAX), "STALE", "floored at one hour");
    }

    #[test]
    fn quiet_comes_before_stale_for_every_rate() {
        // A sensor should never jump ACTIVE -> STALE with no warning band,
        // whatever its rate.
        for rate in [1u64, WORDPOT_7D, DICOMPOT_7D, COWRIE_7D] {
            let mut seen_quiet = false;
            let mut last = "ACTIVE";
            for age in (0..(15 * 24 * 3600)).step_by(600) {
                let now = sensor_state(age, rate);
                if now == "QUIET" {
                    seen_quiet = true;
                }
                if now == "STALE" {
                    assert_eq!(last, "QUIET", "rate {rate} went {last} -> STALE at {age}s");
                    break;
                }
                last = now;
            }
            assert!(seen_quiet, "rate {rate} never passed through QUIET");
        }
    }
}

#[cfg(test)]
mod sandbox_isolation_tests {
    use super::sandbox_isolation_from;
    use crate::analyzer_readiness::{BridgeDrops, BridgeIsolation, ReadinessReport};
    use chrono::TimeZone;
    use std::collections::HashMap;

    fn report(probed_at: &str) -> ReadinessReport {
        let mut isolation = HashMap::new();
        isolation.insert(
            "virbr-hpsbx".to_string(),
            BridgeIsolation {
                route: "linux-sandbox".into(),
                verified: true,
                drops: BridgeDrops { input: 3, forward: 0, output: 0, arp: 90 },
                alert: true,
                reason: "isolation alert on virbr-hpsbx".into(),
                ..Default::default()
            },
        );
        isolation.insert(
            "virbr-cape".to_string(),
            BridgeIsolation { route: "cape".into(), verified: false, failures: vec!["zone".into()], ..Default::default() },
        );
        ReadinessReport { probed_at: probed_at.into(), routes: HashMap::new(), isolation, network_modes: HashMap::new(), guest_images: HashMap::new(), image_inventory: HashMap::new() }
    }

    #[test]
    fn no_report_is_unchecked() {
        let now = chrono::Utc.with_ymd_and_hms(2026, 11, 29, 12, 0, 0).unwrap();
        let health = sandbox_isolation_from(None, now);
        assert!(!health.checked);
        assert!(health.bridges.is_empty());
    }

    #[test]
    fn bridges_are_sorted_and_carry_alert_and_counts() {
        let now = chrono::Utc.with_ymd_and_hms(2026, 11, 29, 12, 0, 30).unwrap();
        let health = sandbox_isolation_from(Some(&report("2026-11-29T12:00:00Z")), now);
        assert!(health.checked);
        assert!(!health.stale);
        assert_eq!(health.bridges[0].bridge, "virbr-cape");
        assert!(!health.bridges[0].verified);
        assert_eq!(health.bridges[1].bridge, "virbr-hpsbx");
        assert!(health.bridges[1].alert);
        assert_eq!(health.bridges[1].input_drops, 3);
    }

    #[test]
    fn an_old_report_is_stale() {
        let now = chrono::Utc.with_ymd_and_hms(2026, 11, 29, 13, 0, 0).unwrap();
        assert!(sandbox_isolation_from(Some(&report("2026-11-29T12:00:00Z")), now).stale);
    }

    #[test]
    fn a_probe_older_than_4047_parses_without_isolation() {
        let parsed: ReadinessReport =
            serde_json::from_str(r#"{"probed_at":"2026-11-29T12:00:00Z","routes":{}}"#).unwrap();
        assert!(parsed.isolation.is_empty());
    }
}

#[cfg(test)]
mod workbench_stuck_tests {
    use super::*;

    fn at(s: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&chrono::Utc)
    }

    fn run(children: serde_json::Value) -> serde_json::Value {
        json!({"timed_out":false,"_shards":{"failed":0},"hits": {"total":{"relation":"eq","value":1},"hits": [{"_source": {"id": "run_x", "children": children}}]}})
    }

    #[test]
    fn bounded_scan_requires_complete_evidence_and_recovers() {
        let now = at("2026-11-29T12:00:00Z");
        let mut response = run(json!([]));
        response["took"] = json!(17);
        let mut hits = vec![response["hits"]["hits"][0].clone(); RUN_SCAN_LIMIT];
        let late = run(json!([{"state":"running","deadline":"2026-11-29T10:00:00Z","analyzer_id":"idle"}]));
        hits.push(late["hits"]["hits"][0].clone());
        response["hits"]["hits"] = json!(&hits[..RUN_SCAN_LIMIT]);
        response["hits"]["total"]["value"] = json!(500);
        let clean = workbench_stuck_from(&response, now);
        assert!(clean.checked);
        assert_eq!(clean.query_ms, Some(17));
        assert_eq!(clean.observed_at, Some(now));
        response["hits"]["total"]["value"] = json!(501);
        let partial = workbench_stuck_from(&response, now);
        assert!(!partial.checked);
        assert_eq!(partial.coverage, RunCoverage::Partial);
        assert_eq!((partial.inspected, partial.stuck_children), (500, 0));
        response["hits"]["hits"] = json!(&hits[1..]);
        assert_eq!(workbench_stuck_from(&response, now).stuck_children, 1);
        assert_eq!(workbench_stuck_from(&serde_json::Value::Null, now).coverage, RunCoverage::Unavailable);
        response["hits"]["total"]["value"] = json!(500);
        for patch in [json!({"timed_out":true}),json!({"_shards":{"failed":1}}),json!({"terminated_early":true})] {
            let mut failed = response.clone();
            failed.as_object_mut().unwrap().extend(patch.as_object().unwrap().clone());
            let result = workbench_stuck_from(&failed, now);
            assert!(!result.checked);
            assert_eq!(result.stuck_children, 1);
        }
        response["hits"]["total"]["relation"] = json!("gte");
        assert!(!workbench_stuck_from(&response, now).checked);
        response["hits"]["total"]["relation"] = json!("eq");
        assert!(workbench_stuck_from(&response, now).checked);
    }

    #[test]
    fn a_child_inside_its_limit_or_grace_is_not_stuck() {
        let now = at("2026-11-29T12:00:00Z");
        // Running, deadline 5 minutes ago: inside the 10 minute grace.
        let health = workbench_stuck_from(
            &run(json!([{"state": "running", "deadline": "2026-11-29T11:55:00Z", "queue_deadline": "2026-11-29T11:55:00Z"}])),
            now,
        );
        assert!(health.checked);
        assert_eq!(health.stuck_children, 0);
        // Queued, deadline in the future.
        let health = workbench_stuck_from(
            &run(json!([{"state": "queued", "deadline": "2026-11-29T13:00:00Z", "queue_deadline": "2026-11-29T13:00:00Z"}])),
            now,
        );
        assert_eq!(health.stuck_children, 0);
    }

    #[test]
    fn a_running_child_past_grace_is_stuck_and_its_run_counted_once() {
        let now = at("2026-11-29T12:00:00Z");
        let health = workbench_stuck_from(
            &run(json!([
                {"state": "running", "deadline": "2026-11-29T11:30:00Z", "queue_deadline": "2026-11-29T11:30:00Z"},
                {"state": "running", "deadline": "2026-11-29T11:45:00Z", "queue_deadline": "2026-11-29T11:45:00Z"}
            ])),
            now,
        );
        assert_eq!(health.stuck_runs, 1);
        assert_eq!(health.stuck_children, 2);
        assert_eq!(health.oldest_stuck_minutes, 30);
    }

    #[test]
    fn a_queued_child_is_limited_by_its_earlier_deadline() {
        let now = at("2026-11-29T12:00:00Z");
        // Queue deadline long past, timeout deadline still in the future: the sweep
        // times the child out at the queue deadline, so it is stuck.
        let health = workbench_stuck_from(
            &run(json!([{"state": "queued", "deadline": "2026-11-29T14:00:00Z", "queue_deadline": "2026-11-29T11:00:00Z"}])),
            now,
        );
        assert_eq!(health.stuck_children, 1);
        assert_eq!(health.oldest_stuck_minutes, 60);
    }

    #[test]
    fn terminal_children_and_empty_responses_are_not_stuck() {
        let now = at("2026-11-29T12:00:00Z");
        let health = workbench_stuck_from(
            &run(json!([{"state": "completed", "deadline": "2026-11-29T01:00:00Z"}, {"state": "timed_out", "deadline": "2026-11-29T01:00:00Z"}])),
            now,
        );
        assert_eq!(health.stuck_children, 0);
        assert!(health.checked);
        assert_eq!(workbench_stuck_from(&json!({"hits": {"hits": []}}), now).stuck_runs, 0);
    }
}


#[cfg(test)]
mod gpu_queue_health_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_queued_job_waiting_past_the_threshold_is_stalled() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-11-29T12:00:00Z").unwrap().with_timezone(&chrono::Utc);
        let jobs = json!({"hits": {"hits": [
            {"_source": {"status": "queued", "requested_at": "2026-11-29T01:00:00Z"}},
            {"_source": {"status": "queued", "requested_at": "2026-11-29T11:30:00Z"}},
            {"_source": {"status": "running", "requested_at": "2026-11-29T00:00:00Z"}}
        ]}});
        let health = gpu_queue_health_from(&jobs, now);
        assert!(health.checked);
        assert_eq!(health.queued, 2);
        assert_eq!(health.stalled, 1);
        assert_eq!(health.oldest_queued_minutes, 660);
    }

    #[test]
    fn an_empty_queue_is_checked_and_clear() {
        let now = chrono::Utc::now();
        let health = gpu_queue_health_from(&json!({"hits": {"hits": []}}), now);
        assert_eq!(health, GpuQueueHealth { checked: true, ..Default::default() });
    }
}
