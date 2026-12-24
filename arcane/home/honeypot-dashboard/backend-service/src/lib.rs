//! The library half of the crate: the handler modules, the shared state,
//! the /api route table, and the machine-readable /api contract (#3325).
//!
//! # Why the service is a library
//!
//! This used to be the other way round. Every handler module was declared
//! from `main.rs`, on the reasoning that a service does not need to be a
//! library and making it one would be a large refactor with no payoff. The
//! refactor arrived anyway, for a reason the earlier note did not foresee:
//! to generate the #3325 contract with `utoipa`/`utoipa-axum` the
//! annotations have to sit on the handlers, and a second binary -- the
//! `openapi` generator -- cannot see a first binary's modules. So the
//! modules moved here, and the move is what turned the contract from a
//! hand-transcribed parallel table into a description of the router that
//! actually serves.
//!
//! The move is deliberately mechanical: no module was renamed, split or
//! reorganized, and the 300-odd `crate::` references the handlers make
//! resolve to exactly the same items they did when the crate root was
//! `main.rs`. What `main.rs` keeps is the part that is genuinely a
//! process: reading the environment, refusing to boot without a service
//! token (#2183), constructing the state, and binding the listener.

use axum::{
    extract::State,
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},

    Json, Router,
};
use serde::Serialize;
use std::sync::Arc;

pub mod aggregates;
pub mod analysis_runs;
pub mod attackers_page;
pub mod artifacts;
pub mod attacker_identity;
pub mod backend_tls;
pub mod caller_limits;
pub mod audit;
pub mod canarytokens;
pub mod charts;
pub mod config;
pub mod config_history;
pub mod agent_intrusion;
pub mod analyzer_readiness;
pub mod campaign_correlator;
pub mod correlator;
pub mod correlations;
pub mod credentials;
pub mod credential_view;
pub mod criticality_rules;
pub mod dashboard;
pub mod error_scrub;
pub mod decode_correlate;
pub mod detail;
pub mod entity_details;
pub mod es;
pub mod event_detail;
pub mod obs;
pub mod event_page;
pub mod es_importer;
pub mod exploits;
pub mod domain_intel;
pub mod feeds;
pub mod detections;
pub mod display;
pub mod display_regions;
pub mod events;
pub mod facets;
pub mod fleet;
pub mod exports;
pub mod fusion;
pub mod ghidra_submit;
pub mod revdeck_actions;
pub mod github_analysis_submit;
pub mod gpu_queue;
pub mod keyset_cursor;
pub mod health;
pub mod host_fs;
pub mod host_gateway;
pub mod isolate;
pub mod honeyfs_implant;
pub mod investigate;
pub mod ip_block;
pub mod ip_enrichment;
pub mod kill_chain;
pub mod live;
pub mod loop_health;
pub mod llm_search;
pub mod mail;
pub mod ml_health;
pub mod overview;
pub mod overview_range;
pub mod payload_bytes;
pub mod payload_analysis;
pub mod payload_detail;
mod payload_sandbox;
pub mod payload_signers;
pub mod payload_static;
pub mod payload_inventory;
pub mod payload_kind;
pub mod payload_runs;
pub mod payload_seen;
pub mod payload_paths;
pub mod payload_static_analysis;
pub mod mail_upload;
pub mod payload_upload;
pub mod run_again;
pub mod run_options;
pub mod run_report_llm;
pub mod run_presets;
pub mod run_purge;
pub mod run_records;
pub mod run_exports;
pub mod run_zip;
pub mod run_viewer;
pub mod run_viewer_network;
pub mod run_viewer_process_detail;
pub mod run_viewer_processes;
pub mod run_viewer_rows;
pub mod run_viewer_pages;
pub mod run_viewer_records;
pub mod run_target;
pub mod run_tools;
pub mod upload_store;
pub mod live_view;
pub mod run_share_access;
pub mod run_share_token;
pub mod run_shares;
pub mod preferences;
pub mod problem_reports;
pub mod replay;
pub mod report_pdf;
pub mod readings;
pub mod reports;
pub mod reports_api;
pub mod reports_data;
pub mod reports_store;
pub mod reporter_stats;
pub mod result_envelope;
pub mod page_rollup;
#[cfg(test)]
mod page_rollup_tests;
#[cfg(test)]
mod rollup_read_tests;
#[cfg(test)]
mod investigate_partial_tests;
pub mod rollups;
pub mod sandbox_submit;
pub mod sensor_catalog;
pub mod sensors;
pub mod search;
pub mod secrets_boundary;
pub mod service_identity;
pub mod services_control;
pub mod session;
pub mod overview_page;
pub mod page_compose;
pub mod source_group;
pub mod payloads_page;
pub mod shell_summary;
pub mod sources_list;
pub mod store_window;
pub mod stores;
pub mod ics_severity;
pub mod ioc_correlation;
pub mod reputation;
pub mod threat_intel;
pub mod topology;
pub mod trust;
mod viewer_search;
#[cfg(test)]
mod error_scrub_router_tests;
#[cfg(test)]
mod caller_limits_router_tests;
#[cfg(test)]
mod trust_router_tests;
#[cfg(test)]
mod stored_documents_router_tests;
#[cfg(test)]
mod identity_router_tests;
pub mod webhook_delivery;
pub mod webhook_url;
pub mod zeek_proxy_attribution;
pub mod worker;
pub mod vault_rag;
pub mod automation_profiles;
pub mod workbench_api;
pub mod workbench_domain;
pub mod workbench_es;
pub mod workbench_orchestrator;
pub mod workbench_targets;
pub mod openapi;
pub mod contract;

#[derive(Clone)]
pub struct AppState {
    pub es: Arc<es::Es>,
    /// #3577: the scoped credentials, their rotation windows, and the
    /// actor-assertion key and mode. Replaces the single `service_token`;
    /// `trust::Trust::bff_only` is that old shape.
    pub trust: Arc<trust::Trust>,
    pub audit: Arc<audit::AuditLogger>,
    pub config_history: Arc<config_history::ConfigHistory>,
    /// #1972: request metrics + where durable JSONL request lines land
    /// (empty = durable shipping disabled; stdout tracing unaffected).
    pub observability: Arc<obs::Obs>,
}

/// The version of the `/api/v1` HTTP contract. Bump it on a breaking change
/// (a removed or renamed route, field or parameter, or a changed meaning);
/// additive changes keep it. Published on `/livez`, `/healthz` and as
/// `info.x-api-version` in `openapi.json`; the dashboard's supported set
/// lives in its `src/server/backendContract.ts`.
pub const API_VERSION: u32 = 1;

/// /livez — the process is up and its HTTP stack is answering. Says nothing
/// about Elasticsearch, and must never ask it.
///
/// This is the endpoint the container HEALTHCHECK curls on an interval, and
/// the reason it stays dependency-free is the whole point of #3317: a probe
/// that can block on Elasticsearch turns that dependency's outage into a
/// restart loop of a container which was never the thing that broke. The
/// old /healthz answered `{"ok": true, "es": <bool>}` from inside this
/// handler, so an ES outage showed up here as a slow or failed probe
/// instead of as an ES outage.
#[derive(Serialize)]
struct Liveness {
    live: bool,
    /// The version of the HTTP contract this binary serves (`API_VERSION`).
    /// Unlike `revision` it says what a caller may rely on, so an
    /// independently released dashboard can refuse a backend whose contract
    /// it does not speak. Dependency-free like the rest of this probe.
    api_version: u32,
    /// build.rs's compile stamp, so a probe can answer "is the running
    /// binary newer than the merge" without a second round trip. Same
    /// field main logs at boot.
    built: String,
    /// #3315: which revision of the repository this binary was compiled from,
    /// or "unknown". Unauthenticated and deliberately so — this is the field
    /// that turns "is the running binary newer than the merge?" from a manual
    /// inference into a curl, and /livez is already the one open probe on this
    /// service (the token middleware covers /api/v1 only, see
    /// require_service_token). A git revision names no secret: it is the same
    /// string the image carries in org.opencontainers.image.revision and that
    /// ghcr shows on the tag.
    ///
    /// This is the *answer* where `built` is the *inference*: `built` can only
    /// be compared against a time, and a rebuilt-from-old-commit image passes
    /// that comparison while running month-old code. `revision` is an object
    /// name, so it can be looked up — which is what
    /// scripts/verify-deploy.sh does, and why it reads this field rather than
    /// `built`. Both are here because both have a consumer, and neither is
    /// derivable from the other after the fact.
    revision: String,
    /// #3719: what the worker loops registered in `loop_health` cannot do,
    /// one line per problem. Present exactly when the status is 503: a loop
    /// that is up but cannot write its output is not live, whatever the HTTP
    /// stack says. Local state only, so this probe still never asks
    /// Elasticsearch (or the disk).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unhealthy: Vec<String>,
}

/// /readyz — Elasticsearch is reachable and this tier's own write targets
/// are not write-blocked, i.e. the backend can actually do its job rather
/// than merely be running. 503 plus a `reason` when it cannot.
///
/// Unlike liveness this endpoint is allowed to fail, so it is the one
/// diagnostics and the #3315 deploy verifier probe: "the process is up" is
/// the wrong question during an ingest outage, and it is the only question
/// the old endpoint could ask.
#[derive(Serialize)]
struct Readiness {
    ready: bool,
    /// Present exactly when `ready` is false, and specific enough to act
    /// on — "Elasticsearch is unreachable" and "these four indices are
    /// write-blocked" send an operator to different pages.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    /// green / yellow / red / unreachable. Reported even when ready, since
    /// yellow is the ordinary shape of a replicated cluster and a probe
    /// that only ever printed green would be no better than the constant
    /// it replaces.
    cluster: String,
    /// The write-blocked members of `es::WRITE_TARGET_FAMILIES`. Always
    /// present so a consumer can read one shape; named rather than counted,
    /// because the point is to be able to act on which ones.
    write_blocked: Vec<String>,
    /// #4339: per upstream feed (version, last sync, age, status, state).
    /// Detail only: a stale feed degrades detection but never makes the
    /// backend unready, so it never changes `ready`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    feeds: Vec<feeds::FeedReady>,
}

/// /readyz's own deadline, independent of the shared client's.
///
/// es::connect gives the transport 30s, sized for real multi-second queries
/// rather than for a probe — and es.rs's own comment on that budget records
/// a /healthz that stopped responding because a worker loop's aggregation
/// saturated the search queue. A readiness answer somebody is waiting on
/// should arrive in seconds, and a probe that blocks for 30 is
/// indistinguishable from the outage it exists to report.
const READINESS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The one place readiness is decided, kept pure so its truth table is
/// testable without an Elasticsearch to ask — the same discipline as
/// `resolve_service_token` below, and for the same reason: the interesting
/// cases are the ones where two independent probes disagree about how bad
/// things are, and a test that needs a live cluster to reach them is a test
/// that does not get run.
///
/// `cluster` and `write_blocked` are two Results rather than one tuple of
/// plain values so a partial failure is a case this function has to answer
/// for, instead of one a caller has to.
fn readiness_verdict(
    cluster: anyhow::Result<String>,
    write_blocked: anyhow::Result<Vec<String>>,
) -> Readiness {
    // Unreachable outranks everything else. A write-block reading against a
    // cluster we could not reach is not a fact, it is the absence of one,
    // and reporting it as the cause would be a guess.
    let cluster = match cluster {
        Ok(status) => status,
        Err(error) => {
            // #4192: the client error's text is the cluster URL; it goes to
            // the log, and the public probe answers with the fact only.
            tracing::warn!(error = %error, "readiness: elasticsearch unreachable");
            return Readiness {
                ready: false,
                reason: Some("elasticsearch is unreachable".to_string()),
                cluster: "unreachable".to_string(),
                write_blocked: Vec::new(),
                feeds: Vec::new(),
            }
        }
    };
    let blocked = match write_blocked {
        Ok(blocked) => blocked,
        Err(error) => {
            tracing::warn!(error = %error, "readiness: elasticsearch refused the probe");
            return Readiness {
                ready: false,
                reason: Some("elasticsearch refused the readiness probe".to_string()),
                cluster,
                write_blocked: Vec::new(),
                feeds: Vec::new(),
            }
        }
    };
    // Red means unassigned primaries, against which both reads and writes
    // fail. Yellow means unassigned *replicas*, which is the ordinary shape
    // of a replicated cluster during a rolling restart and costs this tier
    // nothing — a red-only gate would go not-ready on every deploy.
    if cluster == "red" {
        return Readiness {
            ready: false,
            reason: Some("elasticsearch cluster health is red (unassigned primaries)".to_string()),
            cluster,
            write_blocked: blocked,
            feeds: Vec::new(),
        };
    }
    if !blocked.is_empty() {
        return Readiness {
            ready: false,
            reason: Some(format!(
                "elasticsearch has index.blocks.write set on: {}. The flood-stage disk \
                 watermark sets this on every index at once, and so does an operator's \
                 `PUT /<index>/_block/write`; this endpoint cannot tell those apart, so \
                 check _cat/allocation free space before concluding which one it is.",
                blocked.join(", ")
            )),
            cluster,
            write_blocked: blocked,
            feeds: Vec::new(),
        };
    }
    Readiness { ready: true, reason: None, cluster, write_blocked: blocked, feeds: Vec::new() }
}

#[utoipa::path(
    get,
    path = "/livez",
    summary = "Liveness. The same handler as /healthz under a second name (main.rs); public like it.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 503, description = "A worker loop in this process cannot do its job (e.g. cannot open or write its output); `unhealthy` lists why.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
)]
/// GET /livez, and GET /healthz — the same handler under two names. See
/// `Liveness` for why the response carries no Elasticsearch signal.
///
/// #3719: 503 when a registered worker loop reports it cannot write. The
/// container HEALTHCHECK curls this, so `docker ps` shows the container
/// `(unhealthy)` instead of `(healthy)` while it silently loses output.
async fn livez() -> (StatusCode, Json<Liveness>) {
    livez_with(loop_health::unhealthy_reasons())
}

fn livez_with(unhealthy: Vec<String>) -> (StatusCode, Json<Liveness>) {
    let status = if unhealthy.is_empty() { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    (
        status,
        Json(Liveness {
            live: unhealthy.is_empty(),
            api_version: API_VERSION,
            built: build_stamp(),
            revision: git_revision(),
            unhealthy,
        }),
    )
}

#[cfg(test)]
mod livez_tests {
    use super::*;

    #[test]
    fn livez_is_200_when_no_loop_reports_a_problem() {
        let (status, Json(body)) = livez_with(Vec::new());
        assert_eq!(status, StatusCode::OK);
        let v = serde_json::to_value(&body).unwrap();
        assert_eq!(v["live"], serde_json::json!(true));
        assert!(v.get("unhealthy").is_none(), "no reasons field when healthy: {v}");
    }

    #[test]
    fn livez_is_503_with_the_reasons_when_a_loop_cannot_write() {
        // #3719: this is the answer the container HEALTHCHECK turns into
        // `(unhealthy)`, where it used to read `(healthy)` for days.
        let reasons = vec!["ip-enrichment: cowrie: output file is not open".to_string()];
        let (status, Json(body)) = livez_with(reasons.clone());
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let v = serde_json::to_value(&body).unwrap();
        assert_eq!(v["live"], serde_json::json!(false));
        assert_eq!(v["unhealthy"], serde_json::json!(reasons));
        assert_eq!(v["api_version"], serde_json::json!(API_VERSION), "the contract fields stay");
    }
}

#[utoipa::path(
    get,
    path = "/healthz",
    summary = "Liveness plus an Elasticsearch reachability flag. Public on purpose: the container healthcheck is the caller.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 503, description = "A worker loop in this process cannot do its job (see /livez).", body = inline(serde_json::Value), content_type = "application/json"),
    ),
)]
/// `/healthz` is the name the image's HEALTHCHECK, the port-test harness
/// and the ops scripts already use, so it stays as an alias rather than
/// being broken (killing a 2024-era name in a health-probe rename is how a
/// stack ends up reporting permanently unhealthy with nothing wrong). It
/// used to answer `{"ok": true, "es": <bool>}` where `ok` was the constant
/// #3317 is about; the `es` half of that answer now lives on /readyz, which
/// can say no.
async fn healthz() -> (StatusCode, Json<Liveness>) {
    livez().await
}

#[utoipa::path(
    get,
    path = "/readyz",
    summary = "Readiness: Elasticsearch reachable and this tier's write targets checked. Public like /healthz.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
)]
/// GET /readyz — see `Readiness`. Unauthenticated exactly like the liveness
/// probes and /metrics, because the callers are infrastructure: the deploy
/// verifier, diagnostics, and an operator on a jump host. Authentication
/// would not make it safer here, only less answerable.
async fn readyz(State(state): State<AppState>) -> (StatusCode, Json<Readiness>) {
    // Both probes in flight together: they are independent round trips and
    // the endpoint's whole value is being quick to answer. The async block
    // is what makes the pair a single future the deadline can wrap --
    // `join!` on its own expands to the values, not to something awaitable.
    let probes = tokio::time::timeout(READINESS_TIMEOUT, async {
        tokio::join!(
            state.es.cluster_health_status(),
            state.es.write_blocked(es::WRITE_TARGET_FAMILIES),
        )
    })
    .await;
    let (cluster, write_blocked) = match probes {
        Ok(probes) => probes,
        Err(_elapsed) => {
            // Both halves report the deadline, because a probe pair that
            // timed out established nothing about either question. The
            // verdict resolves the cluster half as unreachable; this one
            // exists so the pair stays a pair of Results rather than a
            // Result of a pair, and its text is never what gets reported.
            let expired = || anyhow::anyhow!("no answer within {}s", READINESS_TIMEOUT.as_secs());
            (Err(expired()), Err(expired()))
        }
    };
    let mut readiness = readiness_verdict(cluster, write_blocked);
    // #4339: feed freshness as detail, under its own short deadline and only
    // when the cluster answered; it never changes the verdict.
    if readiness.cluster != "unreachable" {
        if let Ok(feeds) = tokio::time::timeout(READINESS_TIMEOUT, feeds::load(&state)).await {
            readiness.feeds = feeds::ready_rows(&feeds);
        }
    }
    let status = if readiness.ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    tracing::debug!(ready = readiness.ready, cluster = %readiness.cluster, "readyz");
    (status, Json(readiness))
}

/// A boot refusal carries the code the cutover doc and dashboards grep
/// for, plus the exact remedy — the whole point of #2183 is that a
/// misconfigured instance explains itself instead of silently opening
/// every route. `std::fmt::Display` rather than deriving Debug on an enum:
/// anyhow prints this through `Error: {}` at exit, one line, no nesting.
#[derive(Debug)]
pub struct ServiceTokenRefusal {
    message: String,
}

impl ServiceTokenRefusal {
    fn new() -> Self {
        Self {
            message: concat!(
                "[E-SERVICE-TOKEN] refusing to start: SERVICE_TOKEN is unset or empty, ",
                "which would leave every /api/v1 route open to unauthenticated requests ",
                "(the BFF proxy tier mirrors this check). ",
                "Set SERVICE_TOKEN to a shared secret — see docs/DASHBOARD-CUTOVER.md step 2 — ",
                "or, for local development only, set APIARY_ALLOW_UNAUTH_DEV=1 explicitly (#2183).",
            )
            .to_string(),
        }
    }
}

impl std::fmt::Display for ServiceTokenRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ServiceTokenRefusal {}

/// The single decision behind #2183's boot gate, kept pure so tests can pin
/// its truth table without env-var races between parallel test threads.
///
/// - Ok(Some(token)) — a real token is configured; require_service_token
///   enforces it below.
/// - Ok(None) — SERVICE_TOKEN unset/empty AND APIARY_ALLOW_UNAUTH_DEV=1:
///   an explicitly opted-in unauthenticated dev instance, announced loudly.
/// - Err — otherwise: main refuses before binding, replacing #2044's
///   warn-only posture (a warning sat next to a listen socket that silently
///   accepted everything).
///
/// The override never weakens a configured token: with both set, the token
/// wins and the middleware enforces it as usual.
pub fn resolve_service_token(
    service_token: Option<&str>,
    allow_unauth_dev: bool,
) -> Result<Option<&str>, ServiceTokenRefusal> {
    match service_token.filter(|token| !token.is_empty()) {
        Some(token) => Ok(Some(token)),
        None if allow_unauth_dev => Ok(None),
        None => Err(ServiceTokenRefusal::new()),
    }
}

/// Exactly "1" enables the override — no truthiness zoo where someone's
/// `APIARY_ALLOW_UNAUTH_DEV=0` or `=false` quietly reads as consent.
pub fn allow_unauth_dev_from_env(raw: Option<&str>) -> bool {
    raw == Some("1")
}

/// Every /api/v1 route requires a credential (constant-time comparison).
/// /healthz, /livez, /readyz and /metrics stay open for the container
/// healthcheck and the scrape, same as the Go dashboard's -healthcheck probe.
///
/// #3577 split the one shared token into scoped credentials and stopped
/// believing plain actor headers. In order:
///
/// 1. No accepted credential: 401, as before. `x-service-token` carries the
///    BFF credential (current, or the previous one inside its rotation
///    window). A machine caller's `x-service-assertion` goes to
///    `service_gate` instead (#4422).
/// 2. (Retired in #4424: the export-only `x-export-token` credential. The
///    header is no credential any more.)
/// 3. The BFF credential then meets the actor gate, per
///    `ACTOR_ASSERTION_MODE`: `off` changes nothing (the pre-#3577
///    behaviour), `log` warns with `[E-ACTOR-ASSERTION]` about every request
///    `enforce` would refuse and changes nothing, and `enforce` refuses them.
///    Under `enforce` the client's `x-actor-username`/`x-actor-role` are
///    dropped and, for a verified assertion, rewritten from it, and the
///    `trust::VerifiedActor` is attached as a request extension.
/// 4. Every BFF request, in every mode, carries a `trust::ActorBinding`:
///    what the handlers that also take an actor from their body or query
///    (`actor_subject`, preferences `subject`, ML `actor`, ...) bind those
///    fields with, so `enforce` overrides them with the verified actor and
///    `log` reports where it would.
///
/// 5. A request on the dev credential pair (#3866) goes through the same
///    steps with its own key, and is marked `dev` on the request span, in the
///    durable request log (a `trust::DevRequest` response extension that
///    `obs::observe` reads) and, under `enforce`, in the verified actor
///    (`trust::DEV_ACTOR_PREFIX`) every audit and attribution record takes.
async fn require_service_token(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let now = chrono::Utc::now();
    // #4422: a machine caller's own signed assertion is a credential on its
    // own and is never combined with a bearer.
    if request.headers().contains_key(service_identity::SERVICE_ASSERTION_HEADER) {
        return service_gate(&state, now, request, next).await;
    }
    let Some(principal) = state.trust.principal(request.headers(), now) else {
        let method = request.method().clone();
        let route = matched_route(&request);
        return refuse(StatusCode::UNAUTHORIZED, "service token required".into(), "none", &method, &route);
    };
    if principal != trust::Principal::Dev {
        return gate(&state, principal, now, request, next).await;
    }
    tracing::Span::current().record("credential", "dev");
    let mut response = gate(&state, principal, now, request, next).await;
    response.extensions_mut().insert(trust::DevRequest);
    response
}

/// The route template a request matched, or its path when none did. Used
/// in log lines only: never a query string, header or body.
fn matched_route(request: &axum::extract::Request) -> String {
    request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|path| path.as_str().to_string())
        .unwrap_or_else(|| UNMATCHED_ROUTE.to_string())
}

/// What a log line names instead of a path no route matched: the raw path
/// is caller-chosen text.
const UNMATCHED_ROUTE: &str = "(no route)";

/// #4422: every refusal of the credential and identity gates is logged, with
/// a fixed reason, the credential class, method and route (the request id
/// comes from the enclosing span). Never the token or any header value.
fn refuse(status: StatusCode, reason: String, credential: &str, method: &axum::http::Method, route: &str) -> Response {
    tracing::warn!(
        %method, route, credential, status = status.as_u16(),
        "[E-IDENTITY] refused: {reason}"
    );
    (status, reason).into_response()
}

/// #4422/#4424: what the current `IDENTITY_MODE` lets through and a higher
/// one (`level`: `enforce` or `strict`) refuses. Under observe the line reads
/// `[E-IDENTITY] observe mode: enforce would refuse ...`, under enforce
/// `[E-IDENTITY] enforce mode: strict would refuse ...`.
fn would_refuse(mode: service_identity::IdentityMode, level: &str, reason: &str, credential: &str, method: &axum::http::Method, route: &str) {
    tracing::warn!(
        %method, route, credential,
        "[E-IDENTITY] {} mode: {level} would refuse this request: {reason}",
        mode.as_str()
    );
}

/// The path and query an assertion is checked against, as received.
fn request_target(uri: &axum::http::Uri) -> &str {
    uri.path_and_query().map_or(uri.path(), |target| target.as_str())
}

/// #4422: a machine caller's own signed assertion (`x-service-assertion`),
/// in every assertion mode. It must come alone: with a bearer it is a 401
/// (one credential per request), with any operator header or assertion a
/// 403 (a service identity never acts as a user). The assertion is verified
/// against the one key its `kid` names (`service_identity::verify_service`),
/// then the caller's allow-list in code decides the method and route, which
/// never includes an admin-only read. Its answer is redacted as a viewer's.
/// The verified `ServiceIdentity` rides on the request, so a handler can
/// refuse an operator named in a body (the share-link open, #4424).
async fn service_gate(
    state: &AppState,
    now: chrono::DateTime<chrono::Utc>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let route = matched_route(&request);
    let matched = request.extensions().get::<axum::extract::MatchedPath>().map(|p| p.as_str().to_string());
    let path = request.uri().path().to_string();
    let query = request.uri().query().unwrap_or("").to_string();
    let headers = request.headers();
    if headers.contains_key(trust::SERVICE_TOKEN_HEADER) || headers.contains_key(trust::EXPORT_TOKEN_HEADER) {
        return refuse(StatusCode::UNAUTHORIZED, "send one credential: a service assertion or a token, not both".into(), "service", &method, &route);
    }
    if service_identity::carries_actor(headers) {
        return refuse(StatusCode::FORBIDDEN, "a service identity carries no actor".into(), "service", &method, &route);
    }
    if state.trust.bff.is_none() {
        // An APIARY_ALLOW_UNAUTH_DEV instance has no boundary to verify
        // against; a service assertion there proves nothing.
        return refuse(StatusCode::UNAUTHORIZED, "this instance verifies no service identities".into(), "service", &method, &route);
    }
    let token = headers.get(service_identity::SERVICE_ASSERTION_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("");
    let identity = match state.trust.identity.verify_service(token, &method, request_target(request.uri()), now.timestamp()) {
        Ok(identity) => identity,
        Err(refusal) => return refuse(refusal.status(), refusal.reason().into(), "service", &method, &route),
    };
    if identity.query_unbound {
        state.observability.metrics.assertions_without_query.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    let credential = format!("service:{}", identity.caller.name());
    if identity.generic_audience {
        let mode = state.trust.identity.mode;
        if mode.strict() {
            return refuse(StatusCode::UNAUTHORIZED, service_identity::GENERIC_AUDIENCE_REASON.into(), &credential, &method, &route);
        }
        would_refuse(mode, "strict", service_identity::GENERIC_AUDIENCE_REASON, &credential, &method, &route);
    }
    if !trust::caller_may(identity.caller, &method, matched.as_deref(), &path, &query) {
        tracing::warn!(kid = %identity.kid, "[E-IDENTITY] service identity off its allow-list");
        return refuse(
            StatusCode::FORBIDDEN,
            format!("the {} identity only calls {}", identity.caller.name(), identity.caller.describe_routes()),
            &credential,
            &method,
            &route,
        );
    }
    tracing::Span::current().record("credential", credential.as_str());
    tracing::debug!(kid = %identity.kid, %method, route, "service identity verified");
    request
        .extensions_mut()
        .insert(trust::ActorBinding::new(trust::AssertionMode::Enforce, None, false, format!("{method} {route}")));
    request.extensions_mut().insert(identity);
    let response = credential_view::scope(true, next.run(request)).await;
    credential_view::redact_response(response).await
}

/// Steps 2 to 4 above, for a request whose credential is already known.
async fn gate(
    state: &AppState,
    principal: trust::Principal,
    now: chrono::DateTime<chrono::Utc>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let trust = state.trust.as_ref();
    let matched = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|path| path.as_str().to_string());
    let method = request.method().clone();
    let identity_mode = trust.identity.mode;
    if let trust::Principal::Caller(caller) = principal {
        // #4422: a scoped bearer is unsigned; its caller moves to a service
        // identity (`x-service-assertion`).
        let route = matched.clone().unwrap_or_else(|| UNMATCHED_ROUTE.to_string());
        let reason = "unsigned scoped caller token; use a service identity (x-service-assertion)";
        if identity_mode.enforces() {
            return refuse(StatusCode::UNAUTHORIZED, reason.into(), caller.name(), &method, &route);
        }
        would_refuse(identity_mode, "enforce", reason, caller.name(), &method, &route);
        return caller_gate(caller, matched.as_deref(), request, next).await;
    }
    if trust.mode == trust::AssertionMode::Off {
        request.extensions_mut().insert(trust::ActorBinding::off());
        return next.run(request).await;
    }
    let path = request.uri().path().to_string();
    let route = format!("{method} {}", matched.as_deref().unwrap_or(path.as_str()));
    let log_route = matched.as_deref().unwrap_or(UNMATCHED_ROUTE).to_string();
    let credential = if principal == trust::Principal::Dev { "dev" } else { "bff" };
    let query = request.uri().query().unwrap_or("").to_string();
    let trust::Evaluation { verdict, would_refuse: soft, query_unbound } =
        trust.evaluate_full(principal, &method, request_target(request.uri()), request.headers(), now);
    // Every line of this request, a refusal's included, names the account.
    if let trust::Verdict::Actor(actor) = &verdict {
        tracing::Span::current().record("account", actor.username.as_str());
    }
    if query_unbound {
        state.observability.metrics.assertions_without_query.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    // #4422/#4424: what the current IDENTITY_MODE let through (a higher one
    // already turned these into a Deny above).
    for soft in &soft {
        would_refuse(identity_mode, soft.level, soft.reason, credential, &method, &log_route);
    }
    // #4422: an admin-only read needs a verified operator. Under log mode
    // nothing is refused, so it is reported like every other log-mode line.
    let unverified_admin = trust::unverified_admin_read(&method, matched.as_deref(), &path, &query, &verdict)
        && !matches!(verdict, trust::Verdict::Deny(..));
    let admin_reason = "verified identity required: admin-only read without a verified admin assertion";
    if unverified_admin && (trust.mode == trust::AssertionMode::Log || !identity_mode.enforces()) {
        would_refuse(identity_mode, "enforce", admin_reason, credential, &method, &log_route);
    }
    // #4424: a request on the bearer alone (no verified user assertion; a
    // machine call signs its own service identity instead). `strict` refuses
    // it below; every lower mode logs it, which is the observe window.
    let bearer_only = matches!(verdict, trust::Verdict::Anonymous);
    if bearer_only && (trust.mode == trust::AssertionMode::Log || !identity_mode.strict()) {
        would_refuse(identity_mode, "strict", service_identity::BEARER_ONLY_REASON, credential, &method, &log_route);
    }
    if trust.mode == trust::AssertionMode::Log {
        match &verdict {
            trust::Verdict::Deny(status, reason) => tracing::warn!(
                %method, route = matched.as_deref().unwrap_or(path.as_str()), status = status.as_u16(),
                "[E-ACTOR-ASSERTION] log mode: enforce would refuse this request: {reason}"
            ),
            trust::Verdict::Actor(actor) => {
                let claimed = request
                    .headers()
                    .get(trust::ACTOR_USERNAME_HEADER)
                    .and_then(|value| value.to_str().ok());
                if claimed.is_some_and(|claimed| claimed != actor.username) {
                    tracing::warn!(
                        %method, route = matched.as_deref().unwrap_or(path.as_str()),
                        "[E-ACTOR-ASSERTION] log mode: x-actor-username differs from the assertion; \
                         enforce will use the assertion's username"
                    );
                }
            }
            trust::Verdict::Anonymous => {}
        }
        if trust::admin_read_refusal(&method, matched.as_deref(), &path, &verdict).is_some() {
            tracing::warn!(
                %method, route = matched.as_deref().unwrap_or(path.as_str()),
                "[E-ACTOR-ASSERTION] log mode: enforce would refuse this admin-only read to a viewer"
            );
        }
        let (actor, refused) = match verdict {
            trust::Verdict::Actor(actor) => (Some(actor), false),
            trust::Verdict::Deny(..) => (None, true),
            trust::Verdict::Anonymous => (None, false),
        };
        request.extensions_mut().insert(trust::ActorBinding::new(trust.mode, actor, refused, route));
        return next.run(request).await;
    }
    if let trust::Verdict::Deny(status, reason) = &verdict {
        return refuse(*status, reason.clone(), credential, &method, &log_route);
    }
    // #4422: under IDENTITY_MODE=enforce, an admin-only read with no
    // verified operator is refused.
    if unverified_admin && identity_mode.enforces() {
        return refuse(StatusCode::UNAUTHORIZED, admin_reason.into(), credential, &method, &log_route);
    }
    // #4424: under IDENTITY_MODE=strict, nothing passes on the bearer alone.
    if bearer_only && identity_mode.strict() {
        return refuse(StatusCode::UNAUTHORIZED, service_identity::BEARER_ONLY_REASON.into(), credential, &method, &log_route);
    }
    // #3976: the admin-only reads, refused to a verified viewer.
    if let Some((status, reason)) = trust::admin_read_refusal_with_query(&method, matched.as_deref(), &path, &query, &verdict) {
        return refuse(status, reason, credential, &method, &log_route);
    }
    // #3976: a verified viewer (and a share-link open, which has no operator
    // behind it) sees accounts only: no password and no username/password
    // pair, at the source and on the way out (`credential_view`).
    let share_open = method == axum::http::Method::POST && trust::is_share_open(&path);
    let accounts_only = match &verdict {
        // A share link answers its redacted view whoever opens it (#4424:
        // a signed-in admin's open now carries the admin's assertion).
        trust::Verdict::Actor(actor) => actor.role != trust::Role::Admin || share_open,
        trust::Verdict::Anonymous => share_open,
        trust::Verdict::Deny(..) => false,
    };
    let headers = request.headers_mut();
    headers.remove(trust::ACTOR_USERNAME_HEADER);
    headers.remove(trust::ACTOR_ROLE_HEADER);
    match verdict {
        trust::Verdict::Deny(status, reason) => return (status, reason).into_response(),
        trust::Verdict::Anonymous => {
            request.extensions_mut().insert(trust::ActorBinding::new(trust.mode, None, false, route));
        }
        trust::Verdict::Actor(actor) => {
            // from_bytes, not from_str: a non-ASCII name is still the
            // verified name, and handlers that need text read it with
            // to_str() exactly as they did the BFF's header.
            if let Ok(value) = axum::http::HeaderValue::from_bytes(actor.username.as_bytes()) {
                headers.insert(trust::ACTOR_USERNAME_HEADER, value);
            }
            headers.insert(
                trust::ACTOR_ROLE_HEADER,
                axum::http::HeaderValue::from_static(actor.role.as_str()),
            );
            request
                .extensions_mut()
                .insert(trust::ActorBinding::new(trust.mode, Some(actor.clone()), false, route));
            request.extensions_mut().insert(actor);
        }
    }
    if !accounts_only {
        return next.run(request).await;
    }
    let response = credential_view::scope(true, next.run(request)).await;
    credential_view::redact_response(response).await
}


/// #4235: a scoped machine caller, in every assertion mode. It carries no
/// actor, so an assertion or an `x-actor-*` header is a 403 and never read;
/// outside its route set (`trust::caller_may`) it is a 403 before any
/// handler runs; a handler that binds an actor from its input sees an
/// `enforce` binding with no actor, so a named one is a 401; and its answer
/// is redacted exactly as a viewer's (`credential_view`). It is never an
/// operator and never an admin read.
async fn caller_gate(
    caller: trust::Caller,
    matched: Option<&str>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let query = request.uri().query().unwrap_or("").to_string();
    let headers = request.headers();
    let route = matched.unwrap_or(UNMATCHED_ROUTE).to_string();
    if service_identity::carries_actor(headers) {
        return refuse(StatusCode::FORBIDDEN, format!("the {} credential carries no actor", caller.name()), caller.name(), &method, &route);
    }
    if !trust::caller_may(caller, &method, matched, &path, &query) {
        return refuse(
            StatusCode::FORBIDDEN,
            format!("the {} credential only calls {}", caller.name(), caller.describe_routes()),
            caller.name(),
            &method,
            &route,
        );
    }
    tracing::Span::current().record("credential", caller.name());
    let route = format!("{method} {}", matched.unwrap_or(path.as_str()));
    request
        .extensions_mut()
        .insert(trust::ActorBinding::new(trust::AssertionMode::Enforce, None, false, route));
    let response = credential_view::scope(true, next.run(request)).await;
    credential_view::redact_response(response).await
}

/// Which part of this binary a process runs (#4235). `api` (the default)
/// serves `/api/v1` behind the credential gate and runs whatever
/// `WORKER_LOOPS` names. `worker` runs its loops and serves only the public
/// probes and metrics: no `/api/v1` route exists on its listener, so it needs
/// no service token, and it refuses to boot if it is handed one, so the BFF
/// credential cannot drift back into a loop-only container (#4235: four
/// workers carried it only to pass the #2183 gate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendRole {
    Api,
    Worker,
}

/// The credentials a worker-role process must not hold (#4235): every bearer
/// the API gate accepts, in both the plain and the `_FILE` form.
pub const WORKER_FORBIDDEN_CREDENTIALS: &[&str] = &[
    "SERVICE_TOKEN",
    "SERVICE_TOKEN_PREVIOUS",
    // Retired in #4424 (an API listener refuses to boot with it), and still
    // never something a worker may hold.
    "EXPORT_TOKEN",
    "EXPORT_TOKEN_PREVIOUS",
    "DEV_SERVICE_TOKEN",
    "DIAGNOSTICS_TOKEN",
    "DIAGNOSTICS_TOKEN_PREVIOUS",
];

/// A worker-role boot refusal. Names, never values.
#[derive(Debug)]
pub struct WorkerRoleRefusal(pub String);

impl std::fmt::Display for WorkerRoleRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[E-WORKER-ROLE] refusing to start: {} (#4235, see docs/BACKEND-TRUST-BOUNDARY.md)", self.0)
    }
}

impl std::error::Error for WorkerRoleRefusal {}

/// `BACKEND_ROLE`, and for `worker` the checks above: at least one loop, and
/// no API credential in the environment (an empty value counts as unset, the
/// same as everywhere else). Pure over an env lookup, so its truth table is
/// tested without touching the process environment.
pub fn backend_role_from_env(env: &dyn Fn(&str) -> Option<String>) -> Result<BackendRole, WorkerRoleRefusal> {
    let set = |name: &str| env(name).is_some_and(|value| !value.trim().is_empty());
    match env("BACKEND_ROLE").as_deref().map(str::trim) {
        None | Some("") | Some("api") => Ok(BackendRole::Api),
        Some("worker") => {
            if !set("WORKER_LOOPS") {
                return Err(WorkerRoleRefusal("BACKEND_ROLE=worker needs WORKER_LOOPS".into()));
            }
            let held: Vec<String> = WORKER_FORBIDDEN_CREDENTIALS
                .iter()
                .flat_map(|name| [name.to_string(), format!("{name}_FILE")])
                .filter(|name| set(name))
                .collect();
            if !held.is_empty() {
                return Err(WorkerRoleRefusal(format!(
                    "BACKEND_ROLE=worker serves no /api/v1 and calls none, so it holds no API credential; remove {}",
                    held.join(", ")
                )));
            }
            Ok(BackendRole::Worker)
        }
        Some(other) => Err(WorkerRoleRefusal(format!("BACKEND_ROLE={other:?}; use api or worker"))),
    }
}

/// The worker role's whole surface (#4235): the public probes and the
/// metrics scrape, with the same observability wrapper as [`router`], and no
/// `/api/v1` route at all, so no credential is needed and none is accepted.
pub fn worker_router(state: AppState) -> Router {
    let app: ContractRouter = ContractRouter::default()
        .merge(public_router())
        .layer(middleware::from_fn_with_state(state.clone(), obs::observe))
        .layer(tower_http::trace::TraceLayer::new_for_http());
    app.with_state(state).into()
}

/// When this binary was compiled, as RFC 3339, or "unknown".
///
/// Set by build.rs. `option_env!` rather than `env!` on purpose: the first
/// attempt at this used `env!` and broke the image build outright, because
/// the Dockerfile copies Cargo.toml and src but did not copy build.rs, so
/// cargo never ran it. That is fixed, but the failure mode should not be a
/// dead build for a diagnostic field -- and it must not be a lie either, so
/// an absent stamp reads as "unknown" rather than as a plausible time.
pub fn build_stamp() -> String {
    let Some(raw) = option_env!("APIARY_BUILD_EPOCH") else {
        return "unknown".to_string();
    };
    match raw.parse::<i64>() {
        Ok(epoch) => chrono::DateTime::from_timestamp(epoch, 0)
            .map(|when| when.to_rfc3339())
            .unwrap_or_else(|| raw.to_string()),
        Err(_) => raw.to_string(),
    }
}

/// The honest answer when no revision was baked in. Same word build_stamp
/// uses, deliberately: a value that reads as a plausible time or a plausible
/// object name is worse than one that says nothing.
pub const REVISION_UNKNOWN: &str = "unknown";

/// A git object name is 7-64 hex characters, optionally `sha256:`-prefixed
/// (git's own object-format naming) — anything else is not a revision.
///
/// This is a filter, not a format preference. `APIARY_GIT_SHA` arrives from a
/// `docker build --build-arg`, and a value that is not an object name is
/// either a mistake or something injected; either way it must not be echoed
/// back out of /healthz verbatim and read as "this is the deployed commit".
/// Case is normalized because GitHub, `git rev-parse` and the OCI label
/// convention each spell it differently, and a spelling difference must not
/// read as a deployed-revision mismatch.
pub fn normalize_revision(raw: &str) -> String {
    let candidate = raw.strip_prefix("sha256:").unwrap_or(raw);
    if (7..=64).contains(&candidate.len()) && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
        candidate.to_ascii_lowercase()
    } else {
        REVISION_UNKNOWN.to_string()
    }
}

/// The revision this binary was compiled from, as the image build supplied it.
///
/// `option_env!` for the same reason build_stamp() uses it: a missing stamp is
/// a diagnostic field, not a reason to fail a build. It is set unconditionally
/// by build.rs (an absent GIT_SHA becomes the empty string), so the None arm
/// only fires for a crate built by some path that skipped build.rs entirely —
/// which must read as "unknown", never as a guess.
pub fn git_revision() -> String {
    match option_env!("APIARY_GIT_SHA") {
        Some(raw) => normalize_revision(raw),
        None => REVISION_UNKNOWN.to_string(),
    }
}

// The route table lives here rather than in `main.rs` for the same reason
// the modules do: `utoipa-axum` derives the OpenAPI document from the very
// same `Router` the service serves, so a second binary cannot reach a
// route table that only `main.rs` can see. `main.rs` still owns state
// construction and the listener.

/// The builder the route table is written in: an `axum::Router` that also
/// carries each route's OpenAPI operation.
///
/// # Why the table names handlers and not paths
///
/// This used to be `Router::new().route("/api/v1/events", get(events::list))`
/// -- 128 calls that each spelled out a path, a method and a handler. With
/// `ContractRouter` the path and the method live on the handler's
/// `#[utoipa::path]`, and `utoipa_axum::routes!(events::list)` reads them
/// from there to register the route in *both* the served router and the
/// #3325 document.
///
/// So this table is now an index of the surface rather than a second copy of
/// it, which is the point: a table that spells the path out beside the
/// handler is a second thing to update, and the direction that rots is the
/// one where a new route never reaches it. Reading `events::list` should get
/// you to the path, and it does -- the annotation is on the handler, in
/// `events.rs`, next to the code that answers it. `contract_covers_every_`
/// `router_route` in `openapi.rs` is what keeps the index honest.
pub type ContractRouter = utoipa_axum::router::OpenApiRouter<AppState>;

/// The /api/v1 surface: every route behind the BFF's service token.
///
/// `state` is not a parameter because nothing here needs it: the token
/// middleware is layered on by [`router`] below, so the same table serves
/// the process and the contract generator.
pub fn api_router() -> ContractRouter {
    ContractRouter::default()
        .routes(utoipa_axum::routes!(overview::kpis))
        // apiary-dashboard#578: the overview's live view, one region per call, composed and written out here.
        .routes(utoipa_axum::routes!(overview_page::page))
        .routes(utoipa_axum::routes!(dashboard::dashboard))
        .routes(utoipa_axum::routes!(dashboard::credential_pairs))
        .routes(utoipa_axum::routes!(events::list))
        .routes(utoipa_axum::routes!(exports::events_csv))
        .routes(utoipa_axum::routes!(exports::commands_csv))
        .routes(utoipa_axum::routes!(exports::ips_csv))
        .routes(utoipa_axum::routes!(exports::campaigns_csv))
        .routes(utoipa_axum::routes!(exports::clusters_csv))
        .routes(utoipa_axum::routes!(exports::history_json))
        .routes(utoipa_axum::routes!(live::stream))
        .routes(utoipa_axum::routes!(mail::get))
        .routes(utoipa_axum::routes!(ml_health::list))
        .routes(utoipa_axum::routes!(gpu_queue::list))
        // apiary-dashboard#578: the queue paged, counted and formatted here.
        .routes(utoipa_axum::routes!(gpu_queue::page))
        .routes(utoipa_axum::routes!(gpu_queue::abort))
        .routes(utoipa_axum::routes!(aggregates::sources))
        // #578: the attack sources list, filtered, totalled and paged here.
        .routes(utoipa_axum::routes!(sources_list::page))
        .routes(utoipa_axum::routes!(aggregates::filter_values))
        .routes(utoipa_axum::routes!(investigate::ip))
        .routes(utoipa_axum::routes!(investigate::cidr))
        .routes(utoipa_axum::routes!(investigate::cluster))
        .routes(utoipa_axum::routes!(health::source_health))
        // apiary-dashboard#578: the shell's one read per page.
        .merge(
            ContractRouter::default()
                .routes(utoipa_axum::routes!(shell_summary::summary))
                .layer(axum::Extension(shell_summary::HealthCache::default())),
        )
        // #3330: the alert fan-out's own delivery outcomes. Also a field on
        // /api/v1/source-health; this route is what the Settings card
        // reads, so the operations page's one-snapshot design is not the
        // only way to get at it.
        .routes(utoipa_axum::routes!(webhook_delivery::health))
        .routes(utoipa_axum::routes!(event_page::get))
        // #2047: materialized cross-sensor correlations — the event page's
        // same-flow summary and the re-used-wordlist edges.
        .routes(utoipa_axum::routes!(correlations::event_connections))
        .routes(utoipa_axum::routes!(correlations::flow_by_id))
        .routes(utoipa_axum::routes!(correlations::cred_reuse))
        .routes(utoipa_axum::routes!(sensors::detail))
        // #1856: /catalog is registered before /{sensor} so the literal
        // segment is not swallowed by the capture. A sensor genuinely
        // named "catalog" would be shadowed; none is, and the alternative
        // is a query parameter that reads worse for the common case.
        .routes(utoipa_axum::routes!(sensors::catalog))
        .routes(utoipa_axum::routes!(sensors::events))
        .routes(utoipa_axum::routes!(sensors::overview))
        .routes(utoipa_axum::routes!(session::detail))
        .routes(utoipa_axum::routes!(search::search))
        .routes(utoipa_axum::routes!(topology::topology))
        .routes(utoipa_axum::routes!(health::storage))
        .routes(utoipa_axum::routes!(config::get_config))
        .routes(utoipa_axum::routes!(config::put_presentation))
        .routes(utoipa_axum::routes!(config::put_config_section))
        .routes(utoipa_axum::routes!(config::history))
        .routes(utoipa_axum::routes!(config::rollback))
        .routes(utoipa_axum::routes!(config::validate))
        .routes(utoipa_axum::routes!(config::users))
        .routes(utoipa_axum::routes!(audit::list))
        .routes(utoipa_axum::routes!(preferences::get, preferences::put))
        .routes(utoipa_axum::routes!(preferences::reset))
        .routes(utoipa_axum::routes!(reporter_stats::stats))
        .routes(utoipa_axum::routes!(services_control::list))
        .routes(utoipa_axum::routes!(services_control::logs))
        .routes(utoipa_axum::routes!(services_control::action))
        .routes(utoipa_axum::routes!(llm_search::search))
        .routes(utoipa_axum::routes!(vault_rag::ask))
        .routes(utoipa_axum::routes!(ip_block::set_block))
        .routes(utoipa_axum::routes!(ip_block::get_block))
        .routes(utoipa_axum::routes!(ip_block::export))
        .routes(utoipa_axum::routes!(detail::sandbox_run))
        .routes(utoipa_axum::routes!(detail::ghidra_run))
        .routes(utoipa_axum::routes!(detail::ghidra_callgraph))
        .routes(utoipa_axum::routes!(detail::revdeck_run))
        .routes(utoipa_axum::routes!(detail::cape_run))
        .routes(utoipa_axum::routes!(detail::cape_raw))
        // #4146: the run report's local-LLM summary and Sigma rules (GPU queue jobs).
        .routes(utoipa_axum::routes!(run_report_llm::get))
        .routes(utoipa_axum::routes!(run_report_llm::request))
        // APIARY#4560: a run's whole data as one zip, built here.
        .routes(utoipa_axum::routes!(run_zip::zip))
        // apiary-dashboard#727: one export of a run, as the archive carries it.
        .routes(utoipa_axum::routes!(run_zip::export))
        .routes(utoipa_axum::routes!(detail::github_analysis_run))
        .routes(utoipa_axum::routes!(detail::attackers_graph))
        .routes(utoipa_axum::routes!(detail::attack_vectors))
        .routes(utoipa_axum::routes!(detail::ml_anomaly_ack))
        .routes(utoipa_axum::routes!(detail::ml_anomaly_ack_all))
        .routes(utoipa_axum::routes!(detail::ml_anomaly_acks))
        .routes(utoipa_axum::routes!(detail::ml_anomaly_stats))
        .routes(utoipa_axum::routes!(detail::ml_anomaly_disposition))
        .routes(utoipa_axum::routes!(reports::pdf))
        // #1612 phase 4: Reports studio — template/element catalog,
        // definitions CRUD, and on-demand generate. See reports_store.rs's
        // module doc comment for the sandbox/payload/ghidra scope decision.
        .routes(utoipa_axum::routes!(reports_api::templates))
        // apiary-dashboard#578: the reports page, its three reads composed and shaped here.
        .routes(utoipa_axum::routes!(reports_api::page))
        .routes(utoipa_axum::routes!(reports_api::history))
        // apiary-dashboard#578 PR 9: pages that made several reads, composed here.
        .routes(utoipa_axum::routes!(page_compose::settings_page))
        .routes(utoipa_axum::routes!(page_compose::campaigns_page))
        .routes(utoipa_axum::routes!(page_compose::auth_events_page))
        .routes(utoipa_axum::routes!(page_compose::ml_anomaly_page))
        .routes(utoipa_axum::routes!(page_compose::recording_page))
        .routes(utoipa_axum::routes!(page_compose::campaign_page))
        .routes(utoipa_axum::routes!(page_compose::payload_delivery_page))
        .routes(utoipa_axum::routes!(page_compose::ip_page))
        .routes(utoipa_axum::routes!(page_compose::sensor_page))
        .routes(utoipa_axum::routes!(page_compose::topology_page))
        .routes(utoipa_axum::routes!(page_compose::ml_anomalies_page))
        .routes(utoipa_axum::routes!(page_compose::overview_views))
        .routes(utoipa_axum::routes!(reports_api::list_definitions, reports_api::create_definition))
        .routes(utoipa_axum::routes!(reports_api::get_definition, reports_api::replace_definition, reports_api::delete_definition))
        .routes(utoipa_axum::routes!(reports_api::preview))
        .routes(utoipa_axum::routes!(reports_api::generate))
        // #3524: counted value lists for the filter pickers.
        .routes(utoipa_axum::routes!(facets::get))
        .routes(utoipa_axum::routes!(reports_api::delete_generated))
        .routes(utoipa_axum::routes!(artifacts::list))
        .routes(utoipa_axum::routes!(artifacts::download))
        .routes(utoipa_axum::routes!(kill_chain::sankey))
        .routes(utoipa_axum::routes!(kill_chain::attck_coverage))
        .routes(utoipa_axum::routes!(kill_chain::campaign_timeline))
        // apiary-dashboard#578: the kill-chain page, its three charts composed and shaped here.
        .routes(utoipa_axum::routes!(kill_chain::page))
        .routes(utoipa_axum::routes!(charts::ml_backlog))
        .routes(utoipa_axum::routes!(charts::netflow_bytes))
        .routes(utoipa_axum::routes!(charts::netflow_packets))
        .routes(utoipa_axum::routes!(charts::anomaly_trend))
        .routes(utoipa_axum::routes!(charts::dionaea_cves))
        .routes(utoipa_axum::routes!(charts::os_distribution))
        // #1727 §7: JA4T stack clusters, the successor to the p0f OS chart above.
        .routes(utoipa_axum::routes!(charts::tcp_stack_clusters))
        // #1736/#1739: two surfaces for data that currently has no view at all.
        .routes(utoipa_axum::routes!(charts::ics_functions))
        .routes(utoipa_axum::routes!(charts::decoy_requests))
        // #1765: the wire-tuple join in use -- Traefik requests meeting the
        // ClientHello fingerprints only the passive sniffer can see.
        .routes(utoipa_axum::routes!(charts::decoy_client_fingerprints))
        // #1729: the rest of the JA4+ family Zeek produces.
        .routes(utoipa_axum::routes!(charts::ja4h_fingerprints))
        .routes(utoipa_axum::routes!(charts::ja4x_fingerprints))
        .routes(utoipa_axum::routes!(charts::ja4l_fingerprints))
        .routes(utoipa_axum::routes!(charts::tls_fingerprints))
        .routes(utoipa_axum::routes!(charts::ssh_fingerprints))
        .routes(utoipa_axum::routes!(charts::endlessh_histogram))
        .routes(utoipa_axum::routes!(charts::ml_anomaly_scores))
        .routes(utoipa_axum::routes!(fusion::fusion))
        .routes(utoipa_axum::routes!(stores::campaigns))
        .routes(utoipa_axum::routes!(stores::clusters))
        .routes(utoipa_axum::routes!(stores::attackers))
        // #578: the attacker identities list, one formatted page at a time.
        .routes(utoipa_axum::routes!(attackers_page::page))
        // #2045: the raw evidence behind an attacker entity.
        .routes(utoipa_axum::routes!(attacker_identity::entity_events))
        .routes(utoipa_axum::routes!(stores::recordings))
        .routes(utoipa_axum::routes!(replay::replay))
        // #1711: the two download forms the Go tier served at
        // /tty/<shasum>.cast and .raw, which the port dropped.
        .routes(utoipa_axum::routes!(replay::replay_cast))
        .routes(utoipa_axum::routes!(replay::replay_raw))
        .routes(utoipa_axum::routes!(stores::alerts))
        .routes(utoipa_axum::routes!(stores::acknowledge))
        .routes(utoipa_axum::routes!(stores::acknowledge_all))
        .routes(utoipa_axum::routes!(canarytokens::types))
        // apiary-dashboard#578: the canarytokens page, its three reads composed and shaped here.
        .routes(utoipa_axum::routes!(canarytokens::page))
        .routes(utoipa_axum::routes!(canarytokens::list, canarytokens::create))
        .routes(utoipa_axum::routes!(canarytokens::download))
        // APIARY#4522: the canarytoken benchmark's self-test fires and the retirement of its tokens.
        .routes(utoipa_axum::routes!(canarytokens::self_tests))
        .routes(utoipa_axum::routes!(canarytokens::retire))
        // #1612 misc write paths: honeyfs-implant credential provisioning/
        // rotation (credentials_manager.go/credentials_api.go). Plain HTTP
        // to a WireGuard-reachable URL, no host mount — same tier as
        // canarytokens.rs above, not the mounted-worker-role service.
        .routes(utoipa_axum::routes!(credentials::list, credentials::create))
        // apiary-dashboard#578: the credentials page, its two reads composed and shaped here (admin only).
        .routes(utoipa_axum::routes!(credentials::page))
        .routes(utoipa_axum::routes!(credentials::rotate))
        .routes(utoipa_axum::routes!(credentials::link_token))
        .routes(utoipa_axum::routes!(stores::payloads))
        // apiary-dashboard#578: the payloads list, paged, filtered and written out here.
        .routes(utoipa_axum::routes!(payloads_page::page))
        .routes(utoipa_axum::routes!(payload_detail::detail))
        .routes(utoipa_axum::routes!(payload_detail::raw))
        // apiary-dashboard#596: the Static tab's whole static analysis, one read.
        .routes(utoipa_axum::routes!(payload_static::static_analysis))
        // #4668: payloads signed with one certificate.
        .routes(utoipa_axum::routes!(payload_signers::by_signer))
        // apiary-dashboard#596/#580: the payload's run view, its runs and the selected one.
        .routes(utoipa_axum::routes!(payload_runs::runs))
        // apiary-dashboard#579: the payload analysis page's sub-pages, one read each.
        .routes(utoipa_axum::routes!(payload_analysis::summary))
        .routes(utoipa_axum::routes!(payload_analysis::indicators))
        .routes(utoipa_axum::routes!(payload_analysis::history))
        // #474 one-click payload PDF (hp-payload-report.js): ephemeral
        // payload-scoped report into the generated store, no saved
        // definition. See reports_api::generate_payload_report.
        .routes(utoipa_axum::routes!(reports_api::generate_payload_report))
        .routes(utoipa_axum::routes!(stores::generic, stores::generic_delete))
        .routes(utoipa_axum::routes!(entity_details::store_detail))
        .routes(utoipa_axum::routes!(entity_details::source_events))
        .routes(utoipa_axum::routes!(entity_details::source_sessions))
        .routes(utoipa_axum::routes!(entity_details::source_timeline))
        .routes(utoipa_axum::routes!(entity_details::source_network))
        .routes(utoipa_axum::routes!(entity_details::source_identities))
        .routes(utoipa_axum::routes!(entity_details::asn))
        .routes(utoipa_axum::routes!(entity_details::campaign))
        .routes(utoipa_axum::routes!(entity_details::identity))
        .routes(utoipa_axum::routes!(entity_details::session_summary))
        .routes(utoipa_axum::routes!(entity_details::blocked_ips))
        .routes(utoipa_axum::routes!(entity_details::ioc_catalog))
        .routes(utoipa_axum::routes!(entity_details::ioc))
        // apiary-dashboard#634: an indicator's addresses, profiled, for its Sources tab.
        .routes(utoipa_axum::routes!(entity_details::ioc_members))
        .routes(utoipa_axum::routes!(exploits::exploits))
        .routes(utoipa_axum::routes!(exploits::techniques))
        .routes(utoipa_axum::routes!(feeds::feeds))
        .routes(utoipa_axum::routes!(domain_intel::rdap))
        .routes(utoipa_axum::routes!(reputation::reputation))
        .routes(utoipa_axum::routes!(detections::detections))
        .routes(utoipa_axum::routes!(entity_details::entity_timeline))
        .routes(utoipa_axum::routes!(entity_details::entity_related))
        .routes(utoipa_axum::routes!(entity_details::payload_delivery))
        .routes(utoipa_axum::routes!(entity_details::replay_detail))
        .routes(utoipa_axum::routes!(problem_reports::submit))
        .routes(utoipa_axum::routes!(problem_reports::patch_status))
        // #1612 mounted worker role (phase 3a): sandbox/ghidra/github-
        // analysis submission + golden-image status. Registered in the
        // same shared route table as everything else — which container
        // these are actually reachable/useful on depends entirely on
        // which compose service has the spool-dir mounts (backend-service-
        // mounted), not on route registration here.
        .routes(utoipa_axum::routes!(sandbox_submit::submit))
        .routes(utoipa_axum::routes!(sandbox_submit::golden_image_status))
        .routes(utoipa_axum::routes!(sandbox_submit::vnc_status))
        .routes(utoipa_axum::routes!(ghidra_submit::submit))
        // #4338 part C: interactive Rev·Deck actions, written to the same spool.
        .routes(utoipa_axum::routes!(revdeck_actions::post_action))
        .routes(utoipa_axum::routes!(github_analysis_submit::submit))
        // #1612 phase 3b: Payload Workbench orchestrator (recipes, run
        // creation/reconciliation, child cancel/retry). Same
        // shared-route-table posture as phase 3a — only useful on
        // backend-service-mounted, which has the write-capable spool mounts.
        .routes(utoipa_axum::routes!(workbench_api::analyzers))
        .routes(utoipa_axum::routes!(workbench_api::list_runs, workbench_api::create_run))
        // apiary-dashboard#578: every analysis path's runs, merged, paged and formatted here.
        .routes(utoipa_axum::routes!(analysis_runs::list))
        .routes(utoipa_axum::routes!(analysis_runs::counts))
        // apiary-dashboard#579: one payload's analysis paths, each with its newest run.
        .routes(utoipa_axum::routes!(analysis_runs::paths))
        .routes(utoipa_axum::routes!(workbench_api::get_run))
        .routes(utoipa_axum::routes!(workbench_api::child_action))
        // apiary-dashboard#607: archive and restore runs.
        .routes(utoipa_axum::routes!(workbench_api::archive_runs))
        .routes(utoipa_axum::routes!(workbench_api::list_recipes, workbench_api::save_recipe))
        // apiary-dashboard#578: the new-run dialog's sample picker, as it shows it.
        .routes(utoipa_axum::routes!(workbench_targets::targets))
        .routes(utoipa_axum::routes!(workbench_api::list_presets, workbench_api::create_preset))
        .routes(utoipa_axum::routes!(workbench_api::update_preset, workbench_api::delete_preset))
        .routes(utoipa_axum::routes!(workbench_api::set_preset_prefs))
        .routes(utoipa_axum::routes!(workbench_api::create_run_share))
        .routes(utoipa_axum::routes!(workbench_api::revoke_run_share, workbench_api::view_run_share))
        .routes(utoipa_axum::routes!(workbench_api::open_run_share))
        // apiary-dashboard#578: the same open, by the link's token, checked here.
        .routes(utoipa_axum::routes!(workbench_api::open_share_link))
        .routes(utoipa_axum::routes!(workbench_api::run_share_access))
        // #4220: live view tokens and screen recordings of sandbox children.
        .routes(utoipa_axum::routes!(live_view::create_live_session))
        .routes(utoipa_axum::routes!(live_view::recording))
        .routes(utoipa_axum::routes!(live_view::create_feed_session))
        .routes(utoipa_axum::routes!(live_view::create_control_token))
        .routes(utoipa_axum::routes!(live_view::artifact))
        // apiary-dashboard#683: a run repeated with exactly its settings.
        .routes(utoipa_axum::routes!(run_again::run_again))
        // #4182: what a sandbox analyzer of a run recorded, for the run view.
        .routes(utoipa_axum::routes!(run_records::records))
        // apiary-dashboard#612: the sandbox run viewer's shell and Results menu.
        .routes(utoipa_axum::routes!(run_viewer::viewer))
        .routes(utoipa_axum::routes!(run_viewer::results))
        .routes(utoipa_axum::routes!(run_viewer_processes::processes))
        .routes(utoipa_axum::routes!(run_viewer_processes::process))
        .routes(utoipa_axum::routes!(run_viewer_process_detail::detail))
        .routes(utoipa_axum::routes!(run_viewer_process_detail::events))
        .routes(utoipa_axum::routes!(run_viewer_process_detail::behaviour))
        .routes(utoipa_axum::routes!(run_viewer_rows::row))
        .routes(utoipa_axum::routes!(run_viewer_network::network))
        .routes(utoipa_axum::routes!(run_viewer_records::files))
        .routes(utoipa_axum::routes!(run_viewer_records::debug))
        .routes(utoipa_axum::routes!(run_viewer_pages::pages))
        .routes(utoipa_axum::routes!(run_viewer_pages::behaviours))
        .routes(utoipa_axum::routes!(workbench_api::list_automation_profiles, workbench_api::create_automation_profile))
        .routes(utoipa_axum::routes!(workbench_api::update_automation_profile, workbench_api::delete_automation_profile))
        // #4222/#4223: operator uploads (admin only, streamed to disk).
        .routes(utoipa_axum::routes!(payload_upload::upload_sample))
        .routes(utoipa_axum::routes!(payload_upload::upload_tool))
}

/// The unauthenticated routes: the two liveness names, readiness, and the
/// #1972 metrics scrape. They are a separate builder from [`api_router`]
/// because they are the only routes the token middleware does not cover.
pub fn public_router() -> ContractRouter {
    ContractRouter::default()
        .routes(utoipa_axum::routes!(livez))
        .routes(utoipa_axum::routes!(healthz))
        .routes(utoipa_axum::routes!(readyz))
        // #1972: same listener, same internal-network posture as /healthz.
        .routes(utoipa_axum::routes!(obs::metrics_route))
}

/// The whole service surface: the public routes, the token-gated /api
/// table, and the observability wrapper. This is what `main.rs` serves,
/// and its shape is unchanged from the one binary had before the move.
pub fn router(state: AppState) -> Router {
    let api = api_router()
        .layer(middleware::from_fn_with_state(state.clone(), require_service_token));

    let app: ContractRouter = ContractRouter::default()
        // The public routes are declared first, exactly as `main.rs`
        // declared them before the move; the token-gated /api table is
        // merged in behind them.
        .merge(public_router())
        .merge(api)
        // #1972 observability wraps EVERYTHING above it — health probe,
        // metrics scrape, and every /api/v1 route get a request id echoed
        // in x-request-id, metrics recorded per family/status/latency, and
        // one durable JSONL line when DASHBOARD_LOG_FILE is set. observe()
        // reads its Obs handle via State<AppState>, so this must be the
        // _with_state form (plain from_fn builds FromFn<(), ..> whose
        // Service bound never matches a state-taking extractor).
        .layer(middleware::from_fn_with_state(state.clone(), obs::observe))
        .layer(tower_http::trace::TraceLayer::new_for_http());
    // The process serves a plain `axum::Router`. The OpenAPI half of
    // `ContractRouter` is what `openapi::document()` reads instead, from
    // the same two builders merged the same way; nothing here throws it
    // away, because the serving router and the document are the same
    // registration and there is no second one to keep in step.
    app.with_state(state).into()
}

#[cfg(test)]
mod build_stamp_tests {
    use super::{build_stamp, git_revision, normalize_revision, REVISION_UNKNOWN};

    #[test]
    fn build_stamp_is_a_real_recent_timestamp() {
        // The stamp exists to answer "is the running binary newer than the
        // merge", so a value that does not parse, or that sits in 1970,
        // would be worse than none: it reads as an answer.
        let stamp = build_stamp();
        // "unknown" is an acceptable answer -- it is the honest one when the
        // build script did not run. Anything else has to be a real time.
        if stamp == "unknown" {
            return;
        }
        let parsed = chrono::DateTime::parse_from_rfc3339(&stamp)
            .unwrap_or_else(|error| panic!("build stamp {stamp:?} is not RFC 3339: {error}"));

        let now = chrono::Utc::now();
        let age = now.signed_duration_since(parsed.with_timezone(&chrono::Utc));
        assert!(
            age.num_days() < 3650 && age.num_seconds() > -3600,
            "build stamp {stamp} is not a plausible build time (age {age})",
        );
    }

    // ---- #3315: the revision /healthz reports (lib.rs's `revision` field) ----

    #[test]
    fn a_full_object_name_survives_verbatim() {
        assert_eq!(normalize_revision("3dca4457f1b2c0d4e5a69788796a5b4c3d2e1f0ab"),
                   "3dca4457f1b2c0d4e5a69788796a5b4c3d2e1f0ab");
    }

    /// The table is a file rather than a literal list so that another
    /// implementation of this rule can be driven from exactly the same cases.
    /// The JavaScript one (dashboard-next's normalizeRevision) left with
    /// frontend-next in #3749; `scripts/tests/test_3315_image_revision.py`
    /// still checks the file's shape.
    /// Written inline, the two lists would drift the first time either gained
    /// a case, and the failure would be a deploy disagreement that is not one:
    /// two tiers stamping different strings for the same build, which
    /// scripts/verify-deploy.sh would report as a mismatch.
    #[test]
    fn the_shared_corpus_normalizes_as_the_other_tier_does() {
        let corpus: serde_json::Value =
            serde_json::from_str(include_str!("revision-corpus.json")).expect("corpus is valid JSON");
        let unknown = corpus["unknown"].as_str().expect("corpus names its unknown value");
        let cases = corpus["cases"].as_array().expect("corpus carries a cases array");
        assert!(!cases.is_empty(), "the corpus is empty, so this test proves nothing");
        for case in cases {
            let pair = case.as_array().expect("each case is a [input, expected] pair");
            let (raw, expected) = (
                pair[0].as_str().expect("case input is a string"),
                pair[1].as_str().expect("case expectation is a string"),
            );
            assert_eq!(
                &normalize_revision(raw),
                expected,
                "normalize_revision({raw:?}) disagrees with the shared corpus"
            );
        }
        // The one value the whole design turns on: a build with no revision
        // says so rather than reporting something that reads as an answer.
        assert_eq!(normalize_revision(""), unknown);
    }

    #[test]
    fn this_test_binary_reports_a_revision_or_says_unknown() {
        // A `cargo test` run has GIT_SHA unset unless the caller exported it,
        // so the honest value here is "unknown" -- and both are acceptable.
        // What must never happen is a third thing: a revision that does not
        // look like an object name coming out of the real accessor.
        let revision = git_revision();
        assert!(!revision.is_empty(), "the revision field must never be empty");
        if revision != REVISION_UNKNOWN {
            assert_eq!(
                revision,
                normalize_revision(&revision),
                "git_revision() returned {revision:?}, which its own normalizer would not accept"
            );
        }
    }
}

#[cfg(test)]
mod service_token_tests {
    use super::{allow_unauth_dev_from_env, resolve_service_token};

    #[test]
    fn unset_token_without_override_refuses() {
        // #2183's whole point: the default posture for a copied/partial
        // compose or a bare `cargo run` used to be "open, quietly". It must
        // be a refusal carrying the code and the remedy instead.
        let err = resolve_service_token(None, false).expect_err("unset token must refuse");
        assert!(err.to_string().contains("E-SERVICE-TOKEN"), "{err}");
        assert!(err.to_string().contains("SERVICE_TOKEN"), "{err}");
        assert!(
            err.to_string().contains("APIARY_ALLOW_UNAUTH_DEV=1"),
            "{err}"
        );
    }

    #[test]
    fn empty_token_counts_as_unset() {
        // compose ships `${DASHBOARD_SERVICE_TOKEN:-}`; a copied/partial
        // env produces exactly this empty string, not an absent variable.
        // The filter lives inside the decision, so that state can't slip
        // past it if main()'s own pre-filter ever moves.
        let err = resolve_service_token(Some(""), false).expect_err("empty token must refuse");
        assert!(err.to_string().contains("E-SERVICE-TOKEN"), "{err}");
    }

    #[test]
    fn override_with_unset_token_is_sanctioned_dev() {
        let resolved = resolve_service_token(None, true).expect("override must boot");
        assert_eq!(resolved, None);
    }

    #[test]
    fn override_accepts_the_bare_literal_one_only() {
        // "1", not a truthiness zoo: a future `APIARY_ALLOW_UNAUTH_DEV=0`
        // must read as refusal, and `=true` as a typo to fix, not consent.
        assert!(!allow_unauth_dev_from_env(Some("")));
        assert!(!allow_unauth_dev_from_env(Some("0")));
        assert!(!allow_unauth_dev_from_env(Some("true")));
        assert!(!allow_unauth_dev_from_env(Some("yes")));
        assert!(allow_unauth_dev_from_env(Some("1")));
    }

    #[test]
    fn present_token_boots_without_override() {
        let resolved = resolve_service_token(Some("s3cret"), false).expect("token must boot");
        assert_eq!(resolved, Some("s3cret"));
    }

    #[test]
    fn override_never_weakens_a_present_token() {
        // Both set: the middleware enforces the real token. The override
        // exists only to sanction the token's absence, never to disable
        // enforcement alongside it.
        let resolved = resolve_service_token(Some("s3cret"), true).expect("must boot");
        assert_eq!(resolved, Some("s3cret"));
    }
}

#[cfg(test)]
mod readiness_tests {
    use super::readiness_verdict;

    fn blocked(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn a_reachable_unblocked_cluster_is_ready() {
        let readiness = readiness_verdict(Ok("green".into()), Ok(vec![]));
        assert!(readiness.ready);
        assert_eq!(readiness.reason, None, "a ready verdict carries no reason");
        // Still reported when ready: yellow is the ordinary shape of a
        // replicated cluster, and a probe that only ever printed green
        // would be no better than the constant #3317 replaced.
        assert_eq!(readiness.cluster, "green");
        assert!(readiness.write_blocked.is_empty());
    }

    #[test]
    fn yellow_stays_ready() {
        // Yellow is unassigned *replicas*, which costs this tier nothing.
        // Gating on it would take the backend not-ready on every rolling
        // restart and every replica relocation.
        assert!(readiness_verdict(Ok("yellow".into()), Ok(vec![])).ready);
    }

    #[test]
    fn an_unreachable_cluster_is_not_ready_and_says_why() {
        // The bug in #3317's report, in the shape it took there: a backend
        // that cannot reach Elasticsearch still answering healthy.
        let readiness = readiness_verdict(Err(anyhow::anyhow!("connection refused")), Ok(vec![]));
        assert!(!readiness.ready);
        assert_eq!(readiness.cluster, "unreachable");
        let reason = readiness.reason.expect("not-ready must carry a reason");
        assert!(reason.contains("unreachable"), "{reason}");
        // #4192: this probe is public, and the client error text carries the
        // cluster URL; it goes to the log, the answer keeps only the fact.
        assert!(!reason.contains("connection refused"), "{reason}");
    }

    #[test]
    fn unreachable_outranks_a_write_block_report() {
        // A block reading taken against a cluster we could not reach is not
        // a fact about that cluster. Reporting it as the cause would be a
        // guess, and it would be the wrong one to send an operator after.
        let readiness = readiness_verdict(
            Err(anyhow::anyhow!("no route to host")),
            Ok(blocked(&["dashboard-config-v1"])),
        );
        assert!(!readiness.ready);
        assert!(
            readiness.write_blocked.is_empty(),
            "an unreachable cluster has no block state to report, got {:?}",
            readiness.write_blocked
        );
        assert!(readiness.reason.unwrap().contains("unreachable"));
    }

    #[test]
    fn a_write_block_is_not_ready_and_names_the_indices() {
        // The disk-flood-stage / operator-block case: ES answers health
        // fine and the block is the only evidence there is. Names rather
        // than counts, because the point is to be actionable.
        let readiness = readiness_verdict(
            Ok("green".into()),
            Ok(blocked(&["dashboard-config-v1", "dashboard-users-v1"])),
        );
        assert!(!readiness.ready, "a green cluster is not the same as a writable one");
        assert_eq!(readiness.cluster, "green");
        assert_eq!(readiness.write_blocked, blocked(&["dashboard-config-v1", "dashboard-users-v1"]));
        let reason = readiness.reason.expect("not-ready must carry a reason");
        assert!(reason.contains("dashboard-config-v1"), "{reason}");
        assert!(reason.contains("dashboard-users-v1"), "{reason}");
        assert!(
            reason.contains("_cat/allocation"),
            "the reason has to point at the two causes it cannot tell apart: {reason}"
        );
    }

    #[test]
    fn red_is_not_ready_even_with_nothing_blocked() {
        let readiness = readiness_verdict(Ok("red".into()), Ok(vec![]));
        assert!(!readiness.ready);
        assert!(readiness.reason.unwrap().contains("red"));
    }

    #[test]
    fn a_probe_refused_itself_is_not_ready() {
        // Reachable enough to answer health, but the settings call itself
        // failed. "Ready" would be an answer this endpoint has no basis
        // for -- it asked whether writes are permitted and was not told.
        let readiness =
            readiness_verdict(Ok("green".into()), Err(anyhow::anyhow!("403 forbidden")));
        assert!(!readiness.ready);
        let reason = readiness.reason.unwrap();
        assert!(reason.contains("refused the readiness probe"), "{reason}");
        assert!(!reason.contains("403 forbidden"), "{reason}"); // #4192: the error text stays in the log
    }

    #[test]
    fn an_unknown_color_is_not_treated_as_red_or_green() {
        // Neither branch claims it. The verdict is ready because no
        // condition was met -- but `cluster` carries the honest "unknown"
        // for the reader, rather than the endpoint inventing a color it
        // was not told.
        let readiness = readiness_verdict(Ok("unknown".into()), Ok(vec![]));
        assert!(readiness.ready);
        assert_eq!(readiness.cluster, "unknown");
    }
}

#[cfg(test)]
mod worker_role_tests {
    use super::{backend_role_from_env, BackendRole, WorkerRoleRefusal, WORKER_FORBIDDEN_CREDENTIALS};

    // ---- #4235: the worker role holds no API credential ----------------------

    fn role(pairs: &[(&str, &str)]) -> Result<BackendRole, WorkerRoleRefusal> {
        let env: std::collections::HashMap<String, String> =
            pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        backend_role_from_env(&|key| env.get(key).cloned())
    }

    #[test]
    fn the_api_role_is_the_default_and_unchanged() {
        assert_eq!(role(&[]).unwrap(), BackendRole::Api);
        assert_eq!(role(&[("BACKEND_ROLE", "api"), ("SERVICE_TOKEN", "bff")]).unwrap(), BackendRole::Api);
        assert_eq!(role(&[("BACKEND_ROLE", ""), ("WORKER_LOOPS", "correlator")]).unwrap(), BackendRole::Api);
        assert!(role(&[("BACKEND_ROLE", "Worker")]).unwrap_err().to_string().contains("use api or worker"));
    }

    #[test]
    fn the_worker_role_boots_without_and_refuses_any_api_credential() {
        let loops = ("WORKER_LOOPS", "correlator,dashboard-rollups");
        assert_eq!(role(&[("BACKEND_ROLE", "worker"), loops]).unwrap(), BackendRole::Worker);
        // Compose forwards `${X:-}`: an empty value is unset, as for every secret.
        assert_eq!(role(&[("BACKEND_ROLE", "worker"), loops, ("SERVICE_TOKEN", ""), ("APIARY_ALLOW_UNAUTH_DEV", "")]).unwrap(), BackendRole::Worker);
        for name in WORKER_FORBIDDEN_CREDENTIALS.iter().flat_map(|n| [n.to_string(), format!("{n}_FILE")]) {
            let message = role(&[("BACKEND_ROLE", "worker"), loops, (name.as_str(), "the-secret-value")]).unwrap_err().to_string();
            assert!(message.contains("E-WORKER-ROLE") && message.contains(&name), "{name}: {message}");
            assert!(!message.contains("the-secret-value"), "a value leaked: {message}");
        }
        assert!(role(&[("BACKEND_ROLE", "worker")]).unwrap_err().to_string().contains("needs WORKER_LOOPS"));
        assert!(role(&[("BACKEND_ROLE", "worker"), ("WORKER_LOOPS", " ")]).is_err());
    }
}
