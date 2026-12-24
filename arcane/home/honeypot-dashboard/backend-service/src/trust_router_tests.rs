//! #3577 through the served router: the same `router(state)` main serves,
//! driven with `oneshot`, so these prove what a caller on the listener
//! sees rather than what the pure functions in trust.rs decide.
//!
//! Elasticsearch points at a closed port and no services adapter socket is
//! configured, so a request that gets past the trust middleware reaches its
//! handler and fails there (502/503) without touching anything real. The
//! tests therefore read "not 401 and not 403" as "the boundary let it in".

use crate::trust::testkit::Signer;
use crate::trust::{AssertionMode, DevCredential, Rotating, Trust, VerifiedActor};
use crate::{audit, config_history, es, obs, AppState};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::post;
use axum::{middleware, Extension, Router};
use chrono::{DateTime, Utc};
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;

const BFF: &str = "bff-token-for-tests";
const EXPORT: &str = "export-token-for-tests";

fn audit_path(test: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("apiary-3577-{}-{test}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

fn state(trust: Trust, audit_file: PathBuf) -> AppState {
    let es = es::Es::connect("http://127.0.0.1:9").expect("client");
    crate::canary_values::seed(&es);
    AppState {
        es: Arc::new(es),
        trust: Arc::new(trust),
        audit: Arc::new(audit::AuditLogger::new(audit_file)),
        config_history: Arc::new(config_history::ConfigHistory::new(std::env::temp_dir().join("apiary-3577-history.jsonl"))),
        observability: Arc::new(obs::Obs::new(String::new())),
    }
}

fn trust(signer: &Signer, mode: AssertionMode) -> Trust {
    Trust {
        bff: Some(Rotating::new(BFF.into())),
        mode,
        keys: Some(Rotating::new(signer.public())),
        dev: None,
        callers: Vec::new(),
        identity: crate::service_identity::Identity::default(),
    }
}

async fn call(app: Router, method: &str, uri: &str, headers: &[(&str, &str)]) -> (StatusCode, String) {
    let mut request = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = app.oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn let_in(status: StatusCode) -> bool {
    status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN
}

fn now() -> i64 {
    Utc::now().timestamp()
}

const SERVICES: &str = "/api/v1/services/cowrie/restart";

// ---- the retired export credential (#4424) -------------------------------

#[tokio::test]
async fn the_retired_export_header_is_no_credential_anywhere() {
    let signer = Signer::generate();
    for mode in [AssertionMode::Off, AssertionMode::Log, AssertionMode::Enforce] {
        let app = crate::router(state(trust(&signer, mode), audit_path("export")));
        let export = [("x-export-token", EXPORT)];
        for (method, uri) in [
            ("GET", "/api/v1/ip-block-export"),
            ("POST", SERVICES),
            ("GET", "/api/v1/events"),
            ("GET", "/api/v1/credentials"),
        ] {
            let (status, body) = call(app.clone(), method, uri, &export).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{mode:?}: the export bearer reached {method} {uri}: {body}");
        }
        // Not in the BFF header either.
        let (status, _) = call(app.clone(), "GET", "/api/v1/ip-block-export", &[("x-service-token", EXPORT)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{mode:?}");
    }
}

// ---- off and log keep today's behaviour ----------------------------------

#[tokio::test]
async fn off_and_log_modes_let_the_current_dashboard_through_unchanged() {
    let signer = Signer::generate();
    for mode in [AssertionMode::Off, AssertionMode::Log] {
        let app = crate::router(state(trust(&signer, mode), audit_path("compat")));
        // What the live dashboard sends today: the token, plain actor
        // headers or query labels, and no assertion.
        let (status, body) = call(app.clone(), "POST",
            &format!("{SERVICES}?actor_subject=s&actor_username=alice"), &[("x-service-token", BFF)]).await;
        assert!(let_in(status), "{mode:?}: {status} {body}");
        let (status, body) = call(app.clone(), "GET", "/api/v1/workbench/runs",
            &[("x-service-token", BFF), ("x-actor-username", "alice"), ("x-actor-role", "admin")]).await;
        assert!(let_in(status), "{mode:?}: {status} {body}");
        // A broken assertion is reported, not acted on, in log mode.
        let (status, _) = call(app.clone(), "POST", SERVICES,
            &[("x-service-token", BFF), ("x-actor-assertion", "not.a.jws")]).await;
        assert!(let_in(status), "{mode:?}: {status}");
        let (status, _) = call(app, "POST", SERVICES, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

// ---- enforce -------------------------------------------------------------

#[tokio::test]
async fn enforce_refuses_forged_missing_expired_and_foreign_assertions() {
    let signer = Signer::generate();
    let app = crate::router(state(trust(&signer, AssertionMode::Enforce), audit_path("enforce")));
    let bff = ("x-service-token", BFF);

    let forged = [bff, ("x-actor-username", "root"), ("x-actor-role", "admin")];
    let (status, _) = call(app.clone(), "POST", SERVICES, &forged).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "forged headers on an action");
    let (status, _) = call(app.clone(), "GET", "/api/v1/workbench/runs", &forged).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "forged headers on an owner-scoped read");

    let (status, _) = call(app.clone(), "POST", SERVICES, &[bff]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no assertion on an action");

    let expired = signer.mint("admin", "POST", SERVICES, now() - 600);
    let (status, body) = call(app.clone(), "POST", SERVICES, &[bff, ("x-actor-assertion", &expired)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.contains("expired"), "{body}");

    let foreign = Signer::generate().mint("admin", "POST", SERVICES, now());
    let (status, body) = call(app.clone(), "POST", SERVICES, &[bff, ("x-actor-assertion", &foreign)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    // A valid assertion is still worthless without the bearer credential.
    let valid = signer.mint("admin", "POST", SERVICES, now());
    let (status, _) = call(app.clone(), "POST", SERVICES, &[("x-actor-assertion", &valid)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Plain reads keep working on the token alone.
    let (status, _) = call(app, "GET", "/api/v1/events", &[bff]).await;
    assert!(let_in(status), "{status}");
}

#[tokio::test]
async fn enforce_refuses_a_viewer_whatever_the_role_header_says() {
    let signer = Signer::generate();
    let app = crate::router(state(trust(&signer, AssertionMode::Enforce), audit_path("viewer")));
    let viewer = signer.mint("viewer", "POST", SERVICES, now());
    let (status, body) = call(app.clone(), "POST", SERVICES,
        &[("x-service-token", BFF), ("x-actor-assertion", &viewer), ("x-actor-role", "admin"), ("x-actor-username", "root")]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // Viewers are read-only (#3857): the mutations the dashboard once let
    // viewers make are refused too, alert reopen (ack with `ack: false`)
    // included, while an admin still gets past the boundary.
    for (method, uri) in [
        ("POST", "/api/v1/alerts/k1/ack"),
        ("POST", "/api/v1/alerts/ack-all"),
        ("POST", "/api/v1/canarytokens"),
        ("POST", "/api/v1/config/validate"),
        ("PUT", "/api/v1/preferences"),
        ("POST", "/api/v1/preferences/reset"),
        ("POST", "/api/v1/problem-reports"),
        ("POST", "/api/v1/reports/preview"),
    ] {
        let viewer = signer.mint("viewer", method, uri, now());
        let (status, body) = call(app.clone(), method, uri, &[("x-service-token", BFF), ("x-actor-assertion", &viewer)]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "viewer {method} {uri}: {body}");
        let admin = signer.mint("admin", method, uri, now());
        let (status, body) = call(app.clone(), method, uri, &[("x-service-token", BFF), ("x-actor-assertion", &admin)]).await;
        assert!(let_in(status), "admin {method} {uri}: {status} {body}");
    }
}

#[tokio::test]
async fn enforce_audits_the_verified_admin_not_the_query_labels() {
    let signer = Signer::generate();
    let audit_file = audit_path("audit");
    let app = crate::router(state(trust(&signer, AssertionMode::Enforce), audit_file.clone()));
    let admin = signer.mint("admin", "POST", SERVICES, now());
    let (status, body) = call(app, "POST", &format!("{SERVICES}?actor_subject=forged&actor_username=mallory"),
        &[("x-service-token", BFF), ("x-actor-assertion", &admin)]).await;
    // Past the boundary: the handler answers that no adapter is configured.
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let line = std::fs::read_to_string(&audit_file).expect("the action was audited");
    let event: serde_json::Value = serde_json::from_str(line.lines().last().unwrap()).unwrap();
    assert_eq!(event["actor_username"], "alice", "{line}");
    assert_eq!(event["actor_subject"], "sub-alice", "{line}");
    assert!(!line.contains("mallory"), "{line}");
    let _ = std::fs::remove_file(audit_file);
}

#[tokio::test]
async fn enforce_hands_handlers_the_verified_identity_only() {
    // A probe route behind the same middleware, to read what a handler
    // receives: the rewritten headers and the extension.
    async fn probe(headers: axum::http::HeaderMap, actor: Option<Extension<VerifiedActor>>) -> String {
        format!(
            "{}|{}|{}",
            headers.get("x-actor-username").and_then(|v| v.to_str().ok()).unwrap_or("-"),
            headers.get("x-actor-role").and_then(|v| v.to_str().ok()).unwrap_or("-"),
            actor.map(|Extension(a)| a.subject).unwrap_or_else(|| "-".into()),
        )
    }
    let signer = Signer::generate();
    let state = state(trust(&signer, AssertionMode::Enforce), audit_path("probe"));
    let app = Router::new()
        .route("/api/v1/probe", post(probe).get(probe))
        .layer(middleware::from_fn_with_state(state.clone(), crate::require_service_token))
        .with_state(state);

    let admin = signer.mint("admin", "POST", "/api/v1/probe", now());
    let (status, body) = call(app.clone(), "POST", "/api/v1/probe",
        &[("x-service-token", BFF), ("x-actor-assertion", &admin), ("x-actor-username", "root"), ("x-actor-role", "viewer")]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "alice|admin|sub-alice"));

    // A viewer on an admin mutation never reaches the handler.
    let viewer = signer.mint("viewer", "POST", "/api/v1/probe", now());
    let (status, _) = call(app.clone(), "POST", "/api/v1/probe", &[("x-service-token", BFF), ("x-actor-assertion", &viewer)]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // An anonymous read reaches it with no identity at all.
    let (status, body) = call(app, "GET", "/api/v1/probe", &[("x-service-token", BFF)]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "-|-|-"));
}

// ---- rotation ------------------------------------------------------------

#[tokio::test]
async fn a_rotated_out_token_works_during_the_overlap_and_fails_after() {
    let signer = Signer::generate();
    let rotated = |until: DateTime<Utc>| Trust {
        bff: Some(Rotating { current: "new-token".into(), previous: Some((BFF.into(), until)) }),
        ..trust(&signer, AssertionMode::Off)
    };
    let open = crate::router(state(rotated(Utc::now() + chrono::Duration::minutes(5)), audit_path("rot1")));
    let closed = crate::router(state(rotated(Utc::now() - chrono::Duration::seconds(1)), audit_path("rot2")));
    for (app, previous_ok) in [(open, true), (closed, false)] {
        let (status, _) = call(app.clone(), "GET", "/api/v1/events", &[("x-service-token", BFF)]).await;
        assert_eq!(let_in(status), previous_ok, "previous token: {status}");
        let (status, _) = call(app, "GET", "/api/v1/events", &[("x-service-token", "new-token")]).await;
        assert!(let_in(status), "current token: {status}");
    }
}

// ---- what stays public ---------------------------------------------------

#[tokio::test]
async fn probes_and_metrics_stay_public_under_enforce() {
    let signer = Signer::generate();
    let app = crate::router(state(trust(&signer, AssertionMode::Enforce), audit_path("public")));
    for uri in ["/healthz", "/livez", "/metrics"] {
        let (status, _) = call(app.clone(), "GET", uri, &[]).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
    }
    // /readyz answers without a credential too; 503 here only because the
    // test's Elasticsearch is a closed port.
    let (status, _) = call(app, "GET", "/readyz", &[]).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

// ---- actors named in bodies and queries (#3577) ---------------------------
//
// Here the request has to get past the handler's own store reads, so the
// handlers talk to a loopback stand-in for Elasticsearch (and, where a route
// needs one, the honeyfs implant and the canarytokens platform) that records
// every request. What a handler wrote is then read back off that record or
// off the audit file. The client always names "bob"; the assertion is always
// alice's (trust::testkit::Signer::mint).

#[derive(Clone, Default)]
struct Upstream {
    url: String,
    seen: Arc<std::sync::Mutex<Vec<(String, String, serde_json::Value)>>>,
}

impl Upstream {
    async fn start() -> Self {
        let mut upstream = Upstream::default();
        let seen = upstream.seen.clone();
        let app = Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri, body: String| {
            let seen = seen.clone();
            async move {
                let path = uri.path().to_string();
                let parsed = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
                seen.lock().unwrap().push((method.to_string(), path.clone(), parsed));
                let (status, answer) = upstream_answer(method.as_str(), &path);
                (
                    status,
                    [("content-type", "application/json"), ("x-elastic-product", "Elasticsearch")],
                    answer.to_string(),
                )
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
        upstream.url = format!("http://{}", listener.local_addr().expect("upstream addr"));
        tokio::spawn(async move { axum::serve(listener, app).await.expect("upstream serves") });
        upstream
    }

    /// Bodies of the requests whose method matches and whose path starts
    /// with `prefix`, oldest first.
    fn bodies(&self, method: &str, prefix: &str) -> Vec<serde_json::Value> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, path, _)| m == method && path.starts_with(prefix))
            .map(|(_, _, body)| body.clone())
            .collect()
    }

    fn last(&self, method: &str, prefix: &str) -> serde_json::Value {
        self.bodies(method, prefix).pop().unwrap_or_else(|| {
            let seen: Vec<String> = self.seen.lock().unwrap().iter().map(|(m, p, _)| format!("{m} {p}")).collect();
            panic!("no {method} {prefix}* reached the upstream; it saw {seen:?}")
        })
    }
}

/// Two operators with distinguishable preferences.
fn users_doc() -> serde_json::Value {
    let user = |subject: &str, username: &str, theme: &str| {
        serde_json::json!({
            "subject": subject, "last_username": username, "role_snapshot": "viewer",
            "preferences_revision": 0, "preferences": {"theme": theme, "rows_per_page": 25},
        })
    };
    serde_json::json!({"schema_version": 4, "revision": 1, "payload": {"users": [
        user("sub-alice", "alice", "light"), user("sub-bob", "bob", "system"),
    ]}})
}

fn upstream_answer(method: &str, path: &str) -> (StatusCode, serde_json::Value) {
    use serde_json::json;
    let doc = |source: serde_json::Value| json!({"found": true, "_seq_no": 1, "_primary_term": 1, "_source": source});
    match (method, path) {
        ("GET", "/dashboard-users-v1/_doc/users") => (StatusCode::OK, doc(users_doc())),
        ("GET", "/dashboard-config-v1/_doc/config") => (
            StatusCode::OK,
            doc(json!({"schema_version": 4, "revision": 1, "payload": {"behavior": {"show_problem_report_button": true}}})),
        ),
        ("GET", "/dashboard-credentials-v1/_doc/cred-1") => (
            StatusCode::OK,
            doc(json!({"id": "cred-1", "path": "home/root/.creds", "username": "svc", "password": "old", "memo": "m"})),
        ),
        ("POST", "/implant") => (StatusCode::OK, json!({"ok": true, "path": "home/root/.creds", "bytes_written": 1})),
        ("POST", p) if p.ends_with("/generate") => (
            StatusCode::OK,
            json!({"token": "tok-1", "auth_token": "auth-1", "hostname": "t1.canary.apiary.test", "token_url": "http://t1.canary.apiary.test/x"}),
        ),
        (_, "/ml-anomalies/_search") => (StatusCode::OK, json!({"hits": {"total": {"value": 1}, "hits": [{"_id": "anomaly-1"}]}})),
        (_, p) if p.ends_with("/_search") => (StatusCode::OK, json!({"hits": {"total": {"value": 0}, "hits": []}})),
        ("GET", "/dashboard-alert-state-v1/_field_caps") => {
            (StatusCode::OK, json!({"fields": {"Key": {"keyword": {"type": "keyword", "searchable": true}}}}))
        }
        (_, p) if p.ends_with("/_field_caps") => {
            let field = |kind: &str| json!({kind: {"type": kind, "searchable": true}});
            (StatusCode::OK, json!({"fields": {
                "event.sensor": field("keyword"), "user.name": field("keyword"), "user.password": field("keyword"),
                "honeypot": field("flattened"), "ip": field("keyword"), "credentials": field("text"),
            }}))
        }
        ("GET", _) => (StatusCode::NOT_FOUND, json!({"found": false})),
        _ => (StatusCode::OK, json!({"result": "created", "_seq_no": 2, "_primary_term": 1})),
    }
}

struct Bound {
    app: Router,
    signer: Signer,
    audit: PathBuf,
    upstream: Upstream,
}

async fn bound(mode: AssertionMode, test: &str) -> Bound {
    let signer = Signer::generate();
    let upstream = Upstream::start().await;
    let audit = audit_path(&format!("{test}-{}", mode.as_str()));
    let history = audit_path(&format!("{test}-{}-history", mode.as_str()));
    let state = AppState {
        es: Arc::new(es::Es::connect(&upstream.url).expect("client")),
        trust: Arc::new(trust(&signer, mode)),
        audit: Arc::new(audit::AuditLogger::new(audit.clone())),
        config_history: Arc::new(config_history::ConfigHistory::new(history)),
        observability: Arc::new(obs::Obs::new(String::new())),
    };
    Bound { app: crate::router(state), signer, audit, upstream }
}

impl Bound {
    /// One BFF call as the signing dashboard makes it: the token, plus
    /// alice's assertion in `role` for this method and path (no query).
    async fn send(&self, role: Option<&str>, method: &str, uri: &str, body: Option<serde_json::Value>) -> (StatusCode, String) {
        let mut request = Request::builder().method(method).uri(uri).header("x-service-token", BFF);
        if let Some(role) = role {
            let path = uri.split('?').next().unwrap();
            request = request.header("x-actor-assertion", self.signer.mint(role, method, path, now()));
        }
        let body = match body {
            Some(json) => {
                request = request.header("content-type", "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let response = self.app.clone().oneshot(request.body(body).unwrap()).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// The last audit entry for `action`.
    fn audited(&self, action: &str) -> serde_json::Value {
        let text = std::fs::read_to_string(&self.audit).unwrap_or_default();
        text.lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .rfind(|event| event["action"] == action)
            .unwrap_or_else(|| panic!("no {action} audit entry in {text}"))
    }
}

/// Who a handler should have recorded: the client's "bob" in `off` and
/// `log` (unchanged behaviour), the asserted alice under `enforce`.
fn expected(mode: AssertionMode) -> (&'static str, &'static str) {
    if mode == AssertionMode::Enforce { ("sub-alice", "alice") } else { ("sub-bob", "bob") }
}

#[tokio::test]
async fn audited_actor_fields_are_the_verified_admin_under_enforce_only() {
    use serde_json::json;
    for mode in [AssertionMode::Off, AssertionMode::Log, AssertionMode::Enforce] {
        let b = bound(mode, "audited").await;
        let (subject, username) = expected(mode);
        let bob = "actor_subject=sub-bob&actor_username=bob";
        let bob_body = |mut body: serde_json::Value| {
            body["actor_subject"] = json!("sub-bob");
            body["actor_username"] = json!("bob");
            body
        };
        let calls: [(&str, String, Option<serde_json::Value>, &str); 5] = [
            ("PUT", format!("/api/v1/config/behavior?{bob}"), Some(json!({"default_time_window": "24h"})), "config.update"),
            // The PUT above made revision 2 (the stand-in's document is at 1).
            ("POST", "/api/v1/config/rollback".into(), Some(bob_body(json!({"revision": 2}))), "config.rollback"),
            ("POST", "/api/v1/credentials/cred-1/link-token".into(), Some(bob_body(json!({"token_id": ""}))), "credentials.unlink-token"),
            ("POST", "/api/v1/github-analysis/submit".into(), Some(bob_body(json!({"hash": "a".repeat(64)}))), "github_analysis.submit"),
            ("POST", format!("{SERVICES}?{bob}"), None, "services.restart"),
        ];
        for (method, uri, body, action) in calls {
            let (status, text) = b.send(Some("admin"), method, &uri, body).await;
            assert!(let_in(status), "{mode:?} {method} {uri}: {status} {text}");
            let event = b.audited(action);
            assert_eq!((event["actor_subject"].as_str(), event["actor_username"].as_str()), (Some(subject), Some(username)),
                "{mode:?} {method} {uri}: {event}");
        }
    }
}

#[tokio::test]
async fn stamped_attribution_is_the_verified_operator_under_enforce_only() {
    use serde_json::json;
    for mode in [AssertionMode::Off, AssertionMode::Log, AssertionMode::Enforce] {
        let b = bound(mode, "stamped").await;
        let (subject, username) = expected(mode);

        let (status, text) = b.send(Some("admin"), "POST", "/api/v1/ml-anomalies/ack", Some(json!({"key": "anomaly-1", "ack": true, "actor": "bob"}))).await;
        assert!(let_in(status), "{mode:?}: {status} {text}");
        assert_eq!(b.upstream.last("POST", "/dashboard-ml-anomaly-ack-v1/_doc/anomaly-1")["AckedBy"], username, "{mode:?} ack");

        b.upstream.seen.lock().unwrap().clear();
        let (status, text) = b.send(Some("admin"), "POST", "/api/v1/ml-anomalies/ack-all", Some(json!({"actor": "bob"}))).await;
        assert!(let_in(status), "{mode:?}: {status} {text}");
        assert_eq!(b.upstream.last("POST", "/dashboard-ml-anomaly-ack-v1/_doc/anomaly-1")["AckedBy"], username, "{mode:?} ack-all");

        let (status, text) = b.send(Some("admin"), "POST", "/api/v1/ml-anomalies/disposition",
            Some(json!({"key": "anomaly-1", "status": "false_positive", "actor": "bob"}))).await;
        assert!(let_in(status), "{mode:?}: {status} {text}");
        assert_eq!(b.upstream.last("POST", "/ml-anomalies/_update/anomaly-1")["doc"]["disposition_by"], username, "{mode:?} disposition");

        let (status, text) = b.send(Some("admin"), "POST", "/api/v1/ip-block", Some(json!({"ip": "192.0.2.9", "blocked": true, "expires_days": 7, "actor": "bob"}))).await;
        assert!(let_in(status), "{mode:?}: {status} {text}");
        assert_eq!(b.upstream.last("POST", "/dashboard-ip-block-v1/_doc/192.0.2.9")["BlockedBy"], username, "{mode:?} ip-block");
        // #3525: a block without a duration is refused before it is written.
        let (status, text) = b.send(Some("admin"), "POST", "/api/v1/ip-block", Some(json!({"ip": "192.0.2.10", "blocked": true}))).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{mode:?}: {text}");
        assert!(text.contains("expires_days"), "{mode:?}: {text}");

        // A problem report (admin-only since #3857): the display name the
        // client supplied cannot be verified, so enforce drops it and the
        // record falls back to the asserted username.
        let (status, text) = b.send(Some("admin"), "POST",
            "/api/v1/problem-reports?actor_subject=sub-bob&actor_username=bob&actor_display_name=Bob",
            Some(json!({"expected": "it works"}))).await;
        assert!(let_in(status), "{mode:?}: {status} {text}");
        let report = b.upstream.last("POST", "/dashboard-problem-reports-v1/");
        let name = if mode == AssertionMode::Enforce { "alice" } else { "Bob" };
        assert_eq!((report["submitted_by"].as_str(), report["submitted_by_name"].as_str()), (Some(subject), Some(name)), "{mode:?}: {report}");
    }
}

#[tokio::test]
async fn enforce_binds_preferences_to_the_verified_operator() {
    use serde_json::json;
    for mode in [AssertionMode::Off, AssertionMode::Log, AssertionMode::Enforce] {
        // A viewer naming bob, and an admin doing the same: nothing in the
        // dashboard edits another operator's preferences, so admin is bound
        // too. Under enforce a viewer may not write at all (#3857), so only
        // its read is bound.
        for role in ["viewer", "admin"] {
            let b = bound(mode, &format!("prefs-{role}")).await;
            let (subject, username) = expected(mode);
            let mine = |doc: &serde_json::Value, who: &str| {
                doc["payload"]["users"].as_array().unwrap().iter().find(|u| u["subject"] == who).cloned().unwrap()
            };

            if role == "viewer" && mode == AssertionMode::Enforce {
                let (status, text) = b.send(Some(role), "PUT", "/api/v1/preferences",
                    Some(json!({"subject": "sub-bob", "username": "bob", "patch": {"theme": "dark"}}))).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
                let (status, text) = b.send(Some(role), "POST", "/api/v1/preferences/reset",
                    Some(json!({"subject": "sub-bob", "username": "bob"}))).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
                assert!(b.upstream.bodies("POST", "/dashboard-users-v1/_doc/users").is_empty(), "a refused write reached the store");
            } else {
                let (status, text) = b.send(Some(role), "PUT", "/api/v1/preferences",
                    Some(json!({"subject": "sub-bob", "username": "bob", "patch": {"theme": "dark"}}))).await;
                assert_eq!(status, StatusCode::OK, "{mode:?} {role}: {text}");
                let written = b.upstream.last("POST", "/dashboard-users-v1/_doc/users");
                let other = if subject == "sub-alice" { "sub-bob" } else { "sub-alice" };
                let untouched = if other == "sub-alice" { "light" } else { "system" };
                assert_eq!(mine(&written, subject)["preferences"]["theme"], "dark", "{mode:?} {role}: {written}");
                assert_eq!(mine(&written, other)["preferences"]["theme"], untouched, "{mode:?} {role}: {written}");
                let event = b.audited("preferences.update");
                assert_eq!((event["actor_subject"].as_str(), event["actor_username"].as_str()), (Some(subject), Some(username)));

                let (status, text) = b.send(Some(role), "POST", "/api/v1/preferences/reset",
                    Some(json!({"subject": "sub-bob", "username": "bob"}))).await;
                assert_eq!(status, StatusCode::OK, "{mode:?} {role}: {text}");
                let written = b.upstream.last("POST", "/dashboard-users-v1/_doc/users");
                assert_eq!(mine(&written, subject)["preferences_revision"], 1, "{mode:?} {role}: reset hit the wrong operator: {written}");
                assert_eq!(mine(&written, other)["preferences_revision"], 0, "{mode:?} {role}: {written}");
            }

            // A read is bound the same way: naming bob reads alice's own
            // preferences under enforce, bob's otherwise.
            let (status, text) = b.send(Some(role), "GET", "/api/v1/preferences?subject=sub-bob&username=bob&role=admin", None).await;
            assert_eq!(status, StatusCode::OK, "{mode:?} {role}: {text}");
            let theme = if mode == AssertionMode::Enforce { "light" } else { "system" };
            assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap()["preferences"]["theme"], theme, "{mode:?} {role}: {text}");
        }
    }
}

#[tokio::test]
async fn enforce_refuses_an_actor_field_with_no_assertion_behind_it() {
    for mode in [AssertionMode::Off, AssertionMode::Log, AssertionMode::Enforce] {
        let b = bound(mode, "anon").await;
        // A plain read on the token alone passes the middleware under
        // enforce; naming an operator in its query is what it may not do.
        let (status, text) = b.send(None, "GET", "/api/v1/preferences?subject=sub-bob&role=admin", None).await;
        if mode == AssertionMode::Enforce {
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
            assert!(text.contains("subject names an actor"), "{text}");
        } else {
            assert_eq!(status, StatusCode::OK, "{mode:?}: {text}");
        }
    }
}

#[tokio::test]
async fn enforce_refuses_a_viewer_naming_anyone_on_an_admin_route() {
    use serde_json::json;
    let b = bound(AssertionMode::Enforce, "viewer-admin").await;
    let bob = json!({"actor_subject": "sub-bob", "actor_username": "bob", "actor": "bob"});
    let with = |extra: serde_json::Value| {
        let mut body = bob.clone();
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        body
    };
    let calls = [
        ("PUT", "/api/v1/config/behavior?actor_subject=sub-bob&actor_username=bob", Some(json!({}))),
        ("POST", "/api/v1/config/rollback", Some(with(json!({"revision": 1})))),
        ("POST", "/api/v1/credentials/cred-1/link-token", Some(with(json!({"token_id": ""})))),
        ("POST", "/api/v1/credentials/cred-1/rotate", Some(bob.clone())),
        ("POST", "/api/v1/credentials", Some(bob.clone())),
        ("POST", "/api/v1/ml-anomalies/ack", Some(with(json!({"key": "anomaly-1", "ack": true})))),
        ("POST", "/api/v1/ml-anomalies/ack-all", Some(bob.clone())),
        ("POST", "/api/v1/ml-anomalies/disposition", Some(with(json!({"key": "anomaly-1", "status": "true_positive"})))),
        ("POST", "/api/v1/ip-block", Some(with(json!({"ip": "192.0.2.9", "blocked": true})))),
        ("POST", "/api/v1/github-analysis/submit", Some(with(json!({"hash": "a".repeat(64)})))),
    ];
    for (method, uri, body) in calls {
        let (status, text) = b.send(Some("viewer"), method, uri, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {text}");
    }
    assert!(b.upstream.bodies("PUT", "/").is_empty() && b.upstream.bodies("POST", "/").is_empty(), "a refused request reached the store");
}

/// The three routes that need an external service configured by
/// environment: the honeyfs implant (credential create/rotate) and the
/// canarytokens platform. Only this test sets those variables.
#[tokio::test]
async fn attribution_on_routes_with_external_dependencies() {
    use serde_json::json;
    for mode in [AssertionMode::Off, AssertionMode::Enforce] {
        let b = bound(mode, "external").await;
        std::env::set_var("HONEYFS_IMPLANT_URL", &b.upstream.url);
        std::env::set_var("CANARYTOKENS_API_URL", &b.upstream.url);
        std::env::set_var("CANARYTOKENS_ADAPTER_WEBHOOK_URL", "https://adapter.apiary.test/hook");
        // #3979: token creation refuses without a key to seal the management credential.
        std::env::set_var("CANARY_SECRET_KEY", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 32]));
        let (subject, username) = expected(mode);
        let bob = |mut body: serde_json::Value| {
            body["actor_subject"] = json!("sub-bob");
            body["actor_username"] = json!("bob");
            body
        };

        let (status, text) = b.send(Some("admin"), "POST", "/api/v1/credentials",
            Some(bob(json!({"path": "home/root/.creds", "username": "svc", "password": "p", "memo": "m"})))).await;
        assert_eq!(status, StatusCode::OK, "{mode:?}: {text}");
        let event = b.audited("credentials.create");
        assert_eq!((event["actor_subject"].as_str(), event["actor_username"].as_str()), (Some(subject), Some(username)));
        assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap()["created_by"], username, "{mode:?}");

        let (status, text) = b.send(Some("admin"), "POST", "/api/v1/credentials/cred-1/rotate", Some(bob(json!({})))).await;
        assert_eq!(status, StatusCode::OK, "{mode:?}: {text}");
        let event = b.audited("credentials.rotate");
        assert_eq!((event["actor_subject"].as_str(), event["actor_username"].as_str()), (Some(subject), Some(username)));
        assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap()["rotated_by"], username, "{mode:?}");

        // Canarytoken creation (admin-only since #3857); `created_by` was
        // the client's display name until #3577.
        let (status, text) = b.send(Some("admin"), "POST", "/api/v1/canarytokens",
            Some(json!({"token_type": "adobe_pdf", "memo": "m", "created_by": "Bob Display"}))).await;
        assert_eq!(status, StatusCode::OK, "{mode:?}: {text}");
        let created = if mode == AssertionMode::Enforce { "alice" } else { "Bob Display" };
        assert_eq!(b.upstream.last("POST", "/dashboard-canarytokens-v1/_doc/tok-1")["created_by"], created, "{mode:?}");
    }
}

// ---- the dev credential pair (#3866) ---------------------------------------
//
// One instance trusting both pairs, with the durable request log on, so a test
// can read what the audit trail and the request log say about each request.
// The dev pair only exists under `enforce` (a boot refusal otherwise, tested
// in trust.rs), so that is the only mode these run in.

const DEV: &str = "dev-token-for-tests";

struct Dev {
    app: Router,
    prod: Signer,
    dev: Signer,
    audit: PathBuf,
    log: PathBuf,
}

fn dev_state(mode: AssertionMode, test: &str, with_pair: bool) -> Dev {
    let (prod, dev) = (Signer::generate(), Signer::generate());
    let audit = audit_path(&format!("dev-{test}-{}", mode.as_str()));
    let log = audit_path(&format!("dev-{test}-{}-requests", mode.as_str()));
    let mut trust = trust(&prod, mode);
    if with_pair {
        trust.dev = Some(DevCredential { token: Rotating::new(DEV.into()), key: Rotating::new(dev.public()) });
    }
    let state = AppState {
        es: Arc::new(es::Es::connect("http://127.0.0.1:9").expect("client")),
        trust: Arc::new(trust),
        audit: Arc::new(audit::AuditLogger::new(audit.clone())),
        config_history: Arc::new(config_history::ConfigHistory::new(std::env::temp_dir().join("apiary-3866-history.jsonl"))),
        observability: Arc::new(obs::Obs::new(log.to_string_lossy().into_owned())),
    };
    Dev { app: crate::router(state), prod, dev, audit, log }
}

impl Dev {
    /// One call with a request id of its own, so its line in the request log
    /// can be found again.
    async fn send(&self, id: &str, method: &str, uri: &str, headers: &[(&str, &str)]) -> (StatusCode, String) {
        let mut all = headers.to_vec();
        all.push(("x-request-id", id));
        call(self.app.clone(), method, uri, &all).await
    }

    /// The request log line for `id`. The line is appended from a spawned
    /// task after the response, so wait for it.
    async fn logged(&self, id: &str) -> serde_json::Value {
        for _ in 0..200 {
            let text = std::fs::read_to_string(&self.log).unwrap_or_default();
            let found = text
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .find(|line| line["request.id"] == id);
            if let Some(found) = found {
                return found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        panic!("no request log line for {id}");
    }

    fn last_audit(&self) -> serde_json::Value {
        let text = std::fs::read_to_string(&self.audit).expect("the action was audited");
        serde_json::from_str(text.lines().last().unwrap()).unwrap()
    }
}

#[tokio::test]
async fn dev_requests_are_marked_in_the_audit_trail_and_the_request_log_and_production_ones_are_not() {
    let d = dev_state(AssertionMode::Enforce, "marker", true);

    let dev_admin = d.dev.mint("admin", "POST", SERVICES, now());
    let (status, body) = d.send("dev-write", "POST", &format!("{SERVICES}?actor_subject=forged&actor_username=mallory"),
        &[("x-service-token", DEV), ("x-actor-assertion", &dev_admin)]).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "past the boundary: {body}");
    let event = d.last_audit();
    assert_eq!((event["actor_username"].as_str(), event["actor_subject"].as_str()), (Some("dev:alice"), Some("dev:sub-alice")), "{event}");
    assert_eq!(d.logged("dev-write").await["credential"], "dev");

    let prod_admin = d.prod.mint("admin", "POST", SERVICES, now());
    let (status, body) = d.send("prod-write", "POST", SERVICES, &[("x-service-token", BFF), ("x-actor-assertion", &prod_admin)]).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let event = d.last_audit();
    assert_eq!((event["actor_username"].as_str(), event["actor_subject"].as_str()), (Some("alice"), Some("sub-alice")), "{event}");
    let line = d.logged("prod-write").await;
    assert!(line.get("credential").is_none(), "a production line carries no marker: {line}");

    // A dev request that is refused is still a dev request.
    let (status, _) = d.send("dev-refused", "POST", SERVICES, &[("x-service-token", DEV)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(d.logged("dev-refused").await["credential"], "dev");
    // An unknown token is not a dev request, and not marked.
    let (status, _) = d.send("stranger", "GET", "/api/v1/events", &[("x-service-token", "nope")]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(d.logged("stranger").await.get("credential").is_none());
    // The marker is on the response's extension only: nothing is sent to the caller.
    let response = d.app.clone().oneshot(
        Request::builder().uri("/api/v1/events").header("x-service-token", DEV).body(Body::empty()).unwrap()).await.unwrap();
    assert!(!response.headers().keys().any(|name| name.as_str().contains("dev")), "{:?}", response.headers());
}

#[tokio::test]
async fn the_dev_pair_is_accepted_and_each_mixed_pair_is_refused() {
    let d = dev_state(AssertionMode::Enforce, "pair", true);
    let sign = |signer: &Signer, role: &str, method: &str, path: &str| signer.mint(role, method, path, now());

    let ok = sign(&d.dev, "admin", "GET", "/api/v1/events");
    let (status, body) = d.send("pair-ok", "GET", "/api/v1/events", &[("x-service-token", DEV), ("x-actor-assertion", &ok)]).await;
    assert!(let_in(status), "the dev pair: {status} {body}");

    let prod_signed = sign(&d.prod, "admin", "GET", "/api/v1/events");
    let (status, body) = d.send("pair-mixed-1", "GET", "/api/v1/events", &[("x-service-token", DEV), ("x-actor-assertion", &prod_signed)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "dev token + production assertion: {body}");
    let dev_signed = sign(&d.dev, "admin", "GET", "/api/v1/events");
    let (status, body) = d.send("pair-mixed-2", "GET", "/api/v1/events", &[("x-service-token", BFF), ("x-actor-assertion", &dev_signed)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "production token + dev assertion: {body}");
    // Mutations too, where a refusal also means nothing was audited.
    let dev_write = sign(&d.dev, "admin", "POST", SERVICES);
    let (status, _) = d.send("pair-mixed-3", "POST", SERVICES, &[("x-service-token", BFF), ("x-actor-assertion", &dev_write)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!d.audit.exists(), "a refused request was audited");

    // The bare token acts as the production token does without an assertion:
    // a read passes (marked dev, no actor), a write or an actor claim is a 401.
    for (id, token) in [("bare-dev", DEV), ("bare-bff", BFF)] {
        let (status, body) = d.send(&format!("{id}-read"), "GET", "/api/v1/events", &[("x-service-token", token)]).await;
        assert!(let_in(status), "{id} read: {status} {body}");
        let (status, _) = d.send(&format!("{id}-write"), "POST", SERVICES, &[("x-service-token", token)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{id} write");
        let (status, _) = d.send(&format!("{id}-claim"), "GET", "/api/v1/events",
            &[("x-service-token", token), ("x-actor-username", "root")]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{id} actor claim");
    }
    assert_eq!(d.logged("bare-dev-read").await["credential"], "dev");
    assert!(d.logged("bare-bff-read").await.get("credential").is_none());
    assert!(!d.audit.exists(), "a bare read or a refused write was audited");
}

#[tokio::test]
async fn unsetting_the_dev_pair_revokes_it_and_touches_nothing_else() {
    let d = dev_state(AssertionMode::Enforce, "unset", false);
    let dev_signed = d.dev.mint("admin", "GET", "/api/v1/events", now());
    let (status, body) = d.send("unset-dev", "GET", "/api/v1/events", &[("x-service-token", DEV), ("x-actor-assertion", &dev_signed)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, "service token required");
    let prod = d.prod.mint("admin", "GET", "/api/v1/events", now());
    let (status, body) = d.send("unset-prod", "GET", "/api/v1/events", &[("x-service-token", BFF), ("x-actor-assertion", &prod)]).await;
    assert!(let_in(status), "production after the dev pair is gone: {status} {body}");
    let (status, _) = d.send("unset-export", "GET", "/api/v1/ip-block-export", &[("x-export-token", EXPORT)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the export bearer is retired (#4424)");
}

#[tokio::test]
async fn a_dev_viewer_is_refused_a_write_and_a_dev_admin_gets_through() {
    let d = dev_state(AssertionMode::Enforce, "roles", true);
    for (n, (method, uri)) in [
        ("POST", SERVICES),
        ("PUT", "/api/v1/preferences"),
        ("POST", "/api/v1/canarytokens"),
        ("POST", "/api/v1/alerts/k1/ack"),
    ].into_iter().enumerate() {
        let viewer = d.dev.mint("viewer", method, uri, now());
        let (status, body) = d.send(&format!("role-v{n}"), method, uri, &[("x-service-token", DEV), ("x-actor-assertion", &viewer)]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "dev viewer {method} {uri}: {body}");
        assert_eq!(d.logged(&format!("role-v{n}")).await["credential"], "dev");
        let admin = d.dev.mint("admin", method, uri, now());
        let (status, body) = d.send(&format!("role-a{n}"), method, uri, &[("x-service-token", DEV), ("x-actor-assertion", &admin)]).await;
        assert!(let_in(status), "dev admin {method} {uri}: {status} {body}");
    }
    // The role is the assertion's, never a header's.
    let viewer = d.dev.mint("viewer", "POST", SERVICES, now());
    let (status, _) = d.send("role-header", "POST", SERVICES,
        &[("x-service-token", DEV), ("x-actor-assertion", &viewer), ("x-actor-role", "admin")]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Reads stay open to a dev viewer.
    let viewer = d.dev.mint("viewer", "GET", "/api/v1/events", now());
    let (status, _) = d.send("role-read", "GET", "/api/v1/events", &[("x-service-token", DEV), ("x-actor-assertion", &viewer)]).await;
    assert!(let_in(status), "{status}");
}

// ---- #3976: viewers get analytics only -----------------------------------

/// Every admin-only read, through the served router: a verified viewer is
/// refused, a verified admin and a machine read with no caller get in, and an
/// ordinary analytics read stays open to the viewer. The store name is read
/// the way axum hands it to the handler, so a percent-encoded name is no way
/// round the list.
#[tokio::test]
async fn enforce_keeps_the_admin_only_reads_from_a_viewer() {
    let signer = Signer::generate();
    let app = crate::router(state(trust(&signer, AssertionMode::Enforce), audit_path("admin-reads")));
    let bff = ("x-service-token", BFF);
    for uri in [
        "/api/v1/overview/credential-pairs",
        "/api/v1/sandbox/vnc",
        "/api/v1/credentials",
        "/api/v1/cred-reuse",
        "/api/v1/gpu-queue",
        "/api/v1/mail/session-1",
        "/api/v1/artifacts/malware/run-1",
        "/api/v1/artifacts/malware/run-1/report.html",
        "/api/v1/config/history",
        "/api/v1/store/dead-letters",
        "/api/v1/store/dead-letters/doc-1",
        "/api/v1/store/problem-reports",
        "/api/v1/store/dead%2Dletters",
        "/api/v1/store/problem%2dreports",
        "/api/v1/canarytokens",
        "/api/v1/canarytokens/none/download",
        "/api/v1/canarytokens/self-tests",
        "/api/v1/store/canarytokens",
        "/api/v1/store/canarytokens/doc-1",
        "/api/v1/store/canary%74okens",
    ] {
        let viewer = signer.mint("viewer", "GET", uri, now());
        let (status, body) = call(app.clone(), "GET", uri, &[bff, ("x-actor-assertion", &viewer)]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "viewer read {uri}: {body}");
        let admin = signer.mint("admin", "GET", uri, now());
        let (status, body) = call(app.clone(), "GET", uri, &[bff, ("x-actor-assertion", &admin)]).await;
        assert!(let_in(status), "admin refused {uri}: {status} {body}");
        let (status, body) = call(app.clone(), "GET", uri, &[bff]).await;
        assert!(let_in(status), "machine read refused {uri}: {status} {body}");
    }
    for uri in ["/api/v1/events", "/api/v1/gpu-queue/page", "/api/v1/store/ml-anomalies", "/api/v1/overview/kpis", "/api/v1/store/agent-campaigns/doc-1", "/api/v1/canarytokens/types", "/api/v1/canarytokens/page"] {
        let viewer = signer.mint("viewer", "GET", uri, now());
        let (status, body) = call(app.clone(), "GET", uri, &[bff, ("x-actor-assertion", &viewer)]).await;
        assert!(let_in(status), "viewer refused analytics read {uri}: {status} {body}");
    }
}

// ---- #3976: viewers get accounts, never passwords --------------------------

const PASSWORD: &str = "Sentinel-Pa55-3976";

/// One body for every Elasticsearch call: search hits carrying a cowrie login
/// with its password in every place the ingest writes one, and a `_source`
/// (a document read) shaped like an attacker identity with a pair list.
async fn credential_es() -> String {
    use serde_json::json;
    let event = json!({
        "@timestamp": "2026-12-01T10:00:00.000Z",
        "event": {"sensor": "cowrie", "kind": "event"},
        "source": {"ip": "192.0.2.10"},
        "user": {"name": "admin", "password": PASSWORD},
        "honeypot": {
            "eventid": "cowrie.login.failed", "session": "s3976", "src_ip": "192.0.2.10",
            "username": "admin", "password": PASSWORD, "canonical_user": "admin", "canonical_pass": PASSWORD,
            "message": format!("login attempt [admin/{PASSWORD}] failed")
        }
    });
    let body = json!({
        "took": 1, "timed_out": false,
        "_shards": {"total": 1, "successful": 1, "failed": 0},
        "hits": {"total": {"value": 1, "relation": "eq"}, "hits": [{"_index": "honeypot-v2", "_id": "e3976", "_source": event, "sort": [1]}]},
        "aggregations": {},
        "found": true, "_index": "attackers-v1", "_id": "id-3976", "id": "pit-3976", "pit_id": "pit-3976",
        "_source": {"id": "id-3976", "ips": ["192.0.2.10"], "credentials": [format!("admin / {PASSWORD}")], "fingerprints": [], "payloads": [], "sensors": ["cowrie"]}
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
    let url = format!("http://{}", listener.local_addr().expect("stub addr"));
    let app = Router::new().fallback(move || {
        let body = body.clone();
        async move { axum::Json(body) }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    url
}

#[tokio::test]
async fn a_viewer_reads_accounts_and_an_admin_reads_passwords() {
    let signer = Signer::generate();
    let url = credential_es().await;
    let mut app_state = state(trust(&signer, AssertionMode::Enforce), audit_path("credential-view"));
    app_state.es = Arc::new(es::Es::connect(&url).expect("client"));
    let app = crate::router(app_state);
    let bff = ("x-service-token", BFF);
    for uri in ["/api/v1/events", "/api/v1/investigate/identity/id-3976", "/api/v1/export/events.csv", "/api/v1/sessions/s3976"] {
        let viewer = signer.mint("viewer", "GET", uri, now());
        let (status, body) = call(app.clone(), "GET", uri, &[bff, ("x-actor-assertion", &viewer)]).await;
        assert!(let_in(status), "viewer refused {uri}: {status} {body}");
        assert!(!body.contains(PASSWORD), "a viewer read a password through {uri}: {body}");
        let admin = signer.mint("admin", "GET", uri, now());
        let (status, body) = call(app.clone(), "GET", uri, &[bff, ("x-actor-assertion", &admin)]).await;
        assert_eq!(status, StatusCode::OK, "admin {uri}: {body}");
        assert!(body.contains(PASSWORD), "an admin should read the captured password through {uri}: {body}");
    }
    // The account half stays for the viewer.
    let uri = "/api/v1/investigate/identity/id-3976";
    let viewer = signer.mint("viewer", "GET", uri, now());
    let (_, body) = call(app.clone(), "GET", uri, &[bff, ("x-actor-assertion", &viewer)]).await;
    assert!(body.contains("admin / [redacted]"), "{body}");
    // A pivot that names a password is refused outright.
    for uri in ["/api/v1/ioc/password/toor", "/api/v1/ioc/credential/root%3Atoor", "/api/v1/entities/ioc%3Acredential%3Aroot%3Atoor/related"] {
        let viewer = signer.mint("viewer", "GET", uri, now());
        let (status, body) = call(app.clone(), "GET", uri, &[bff, ("x-actor-assertion", &viewer)]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "viewer pivot {uri}: {body}");
    }
}

/// A firing in the event reads: the viewer keeps the story (that a token
/// fired, its kind and memo, when and from where), the administrator also gets
/// the token's id and its management link.
#[tokio::test]
async fn a_viewer_reads_a_canarytoken_firing_without_the_token_s_id() {
    use serde_json::json;
    const TOKEN: &str = "exampletoken0123456789abc";
    let hit = json!({"_index": "honeypot-v2", "_id": "fire-1", "sort": [1], "_source": {
        "@timestamp": "2026-12-14T05:20:37.000Z",
        "event": {"sensor": "canarytokens", "kind": "event"},
        "source": {"ip": "192.0.2.7"},
        "honeypot": {
            "sensor": "canarytokens", "token": TOKEN, "token_type": "ms_word", "channel": "HTTP", "memo": "payroll share",
            "src_ip": "192.0.2.7", "manage_url": format!("http://canary.example/manage?token={TOKEN}&auth=0a1b2c"),
            "public_domain": "canary.example", "src_data": {"useragent": format!("ms-office {TOKEN}")},
            "additional_data": {"location": format!("http://canary.example/{TOKEN}/x.gif")}
        }
    }});
    let body = json!({
        "took": 1, "timed_out": false, "_shards": {"total": 1, "successful": 1, "failed": 0},
        "hits": {"total": {"value": 1, "relation": "eq"}, "hits": [hit]}, "aggregations": {}
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
    let url = format!("http://{}", listener.local_addr().expect("stub addr"));
    let stub = Router::new().fallback(move || {
        let body = body.clone();
        async move { axum::Json(body) }
    });
    tokio::spawn(async move { axum::serve(listener, stub).await.ok() });

    let signer = Signer::generate();
    let mut app_state = state(trust(&signer, AssertionMode::Enforce), audit_path("canary-view"));
    app_state.es = Arc::new(es::Es::connect(&url).expect("client"));
    let app = crate::router(app_state);
    let bff = ("x-service-token", BFF);
    for uri in ["/api/v1/events", "/api/v1/event/fire-1", "/api/v1/canarytokens/page"] {
        let viewer = signer.mint("viewer", "GET", uri, now());
        let (status, body) = call(app.clone(), "GET", uri, &[bff, ("x-actor-assertion", &viewer)]).await;
        assert_eq!(status, StatusCode::OK, "viewer {uri}: {body}");
        assert!(!body.contains(TOKEN) && !body.contains("0a1b2c"), "a viewer read a token id through {uri}: {body}");
        // The page lists the types a token can have, which says nothing of this one.
        assert!(!body.contains("payroll share") && (uri.ends_with("/page") || !body.contains("ms_word")), "a viewer read what the decoy is through {uri}: {body}");
        assert!(uri.ends_with("/page") || (body.contains("token fired") && body.contains("192.0.2.7")), "the firing stays an event: {body}");
        assert!(!body.contains("canary.example") && !body.contains("ms-office"), "a viewer read the firing's names through {uri}: {body}");
        let admin = signer.mint("admin", "GET", uri, now());
        let (status, body) = call(app.clone(), "GET", uri, &[bff, ("x-actor-assertion", &admin)]).await;
        assert_eq!(status, StatusCode::OK, "admin {uri}: {body}");
        assert!(body.contains(TOKEN), "an admin reads the token's id through {uri}: {body}");
    }

    // The canarytokens page: the types, and that the rest is an administrator's.
    let uri = "/api/v1/canarytokens/page";
    let page = |role: &'static str| {
        let (app, token) = (app.clone(), signer.mint(role, "GET", uri, now()));
        async move {
            let (_, body) = call(app, "GET", uri, &[bff, ("x-actor-assertion", &token)]).await;
            serde_json::from_str::<serde_json::Value>(&body).unwrap()
        }
    };
    let (viewer, admin) = (page("viewer").await, page("admin").await);
    assert_eq!((&viewer["tokens"], &viewer["tokensRestricted"]), (&json!([]), &json!(true)));
    assert_eq!((&viewer["triggers"], &viewer["triggersRestricted"]), (&json!([]), &json!(true)));
    assert_eq!(viewer["types"], admin["types"]);
    assert_eq!(admin["triggers"].as_array().map(Vec::len), Some(2), "the firing and the self-test one: {admin}");
    assert_eq!(admin["tokens"].as_array().map(Vec::len), Some(1));
    assert!(admin.get("tokensRestricted").is_none());
    assert_eq!(admin["triggers"][0]["tokenId"], TOKEN);
}

/// Retiring a token leaves an audit line with who did it and to which.
#[tokio::test]
async fn retiring_a_canarytoken_is_audited() {
    let record = serde_json::json!({"_index": "dashboard-canarytokens-v1", "_id": "t1", "found": true, "_seq_no": 1, "_primary_term": 1,
        "_source": {"id": "t1", "self_test": true, "retired_at": "2026-12-01T00:00:00Z"}});
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
    let url = format!("http://{}", listener.local_addr().expect("stub addr"));
    let stub = Router::new().fallback(move || {
        let record = record.clone();
        async move { axum::Json(record) }
    });
    tokio::spawn(async move { axum::serve(listener, stub).await.ok() });

    let signer = Signer::generate();
    let mut app_state = state(trust(&signer, AssertionMode::Enforce), audit_path("canary-retire"));
    app_state.es = Arc::new(es::Es::connect(&url).expect("client"));
    let audit = app_state.audit.clone();
    let uri = "/api/v1/canarytokens/t1/retire";
    let admin = signer.mint("admin", "POST", uri, now());
    let (status, body) = call(crate::router(app_state), "POST", uri, &[("x-service-token", BFF), ("x-actor-assertion", &admin)]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let line = audit.read(1).remove(0);
    assert_eq!(
        (&line["action"], &line["actor_username"], &line["fields"], &line["result"]),
        (&serde_json::json!("canarytokens.retire"), &serde_json::json!("alice"), &serde_json::json!(["t1"]), &serde_json::json!("success"))
    );
}

// ---- scoped machine callers and the worker role (#4235) ------------------
//
// Each caller in `trust::Caller` holds its own token and reaches exactly its
// routes; nothing it presents makes it an operator. The worker role serves no
// /api/v1 at all, so no token reaches anything there.

const DIAGNOSTICS: &str = "diagnostics-token-for-tests-0123456789abcdef";

fn with_callers(signer: &Signer, mode: AssertionMode) -> Trust {
    Trust {
        callers: vec![(crate::trust::Caller::Diagnostics, Rotating::new(DIAGNOSTICS.into()))],
        ..trust(signer, mode)
    }
}

#[tokio::test]
async fn the_diagnostics_caller_reads_source_health_and_nothing_else() {
    let signer = Signer::generate();
    for mode in [AssertionMode::Off, AssertionMode::Log, AssertionMode::Enforce] {
        let app = crate::router(state(with_callers(&signer, mode), audit_path("caller-diag")));
        let diag = [("x-service-token", DIAGNOSTICS)];
        // Allowed: its one read (502/503 from the closed test ES, past the gate).
        let (status, body) = call(app.clone(), "GET", "/api/v1/source-health", &diag).await;
        assert!(let_in(status), "{mode:?}: source-health refused with {status}: {body}");

        // Refused: every other read, the admin-only ones and the secret
        // pivots included, and every mutation.
        for (method, uri) in [
            ("GET", "/api/v1/events"),
            ("GET", "/api/v1/workbench/runs"),
            ("GET", "/api/v1/credentials"),
            ("GET", "/api/v1/cred-reuse"),
            ("GET", "/api/v1/overview/credential-pairs"),
            ("GET", "/api/v1/config/history"),
            ("GET", "/api/v1/store/dead-letters"),
            ("GET", "/api/v1/store/problem-reports"),
            ("GET", "/api/v1/ioc/password/toor"),
            ("GET", "/api/v1/ip-block-export"),
            ("POST", "/api/v1/source-health"),
            ("POST", SERVICES),
            ("PUT", "/api/v1/preferences"),
            ("POST", "/api/v1/ip-block"),
            ("PUT", "/api/v1/config/behavior"),
        ] {
            let (status, body) = call(app.clone(), method, uri, &diag).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{mode:?}: diagnostics reached {method} {uri}: {body}");
        }

        // It never carries an operator: an admin assertion minted by the
        // real key, or plain actor headers, riding along is a 403, on its
        // own route as well.
        for (method, uri) in [("GET", "/api/v1/source-health"), ("POST", SERVICES), ("GET", "/api/v1/credentials")] {
            let admin = signer.mint("admin", method, uri, now());
            let (status, _) = call(app.clone(), method, uri, &[("x-service-token", DIAGNOSTICS), ("x-actor-assertion", &admin)]).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{mode:?}: assertion on {method} {uri}");
            let (status, _) = call(app.clone(), method, uri,
                &[("x-service-token", DIAGNOSTICS), ("x-actor-username", "root"), ("x-actor-role", "admin")]).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{mode:?}: actor headers on {method} {uri}");
        }

        // Not an export credential either, and the BFF token is unaffected.
        let (status, _) = call(app.clone(), "GET", "/api/v1/ip-block-export", &[("x-export-token", DIAGNOSTICS)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{mode:?}");
        let (status, _) = call(app.clone(), "GET", "/api/v1/events", &[("x-service-token", BFF)]).await;
        assert!(let_in(status), "{mode:?}: BFF read refused with {status}");
    }
}

#[tokio::test]
async fn a_caller_answer_is_redacted_like_a_viewers() {
    // A stand-in for the caller's route that answers a password: the
    // caller gate must strip it on the way out, as it would for a viewer.
    async fn leaky() -> axum::Json<serde_json::Value> {
        axum::Json(serde_json::json!({"sensors": [{"sensor": "cowrie", "password": "toor", "username": "root"}]}))
    }
    let signer = Signer::generate();
    let state = state(with_callers(&signer, AssertionMode::Enforce), audit_path("caller-redact"));
    let app = Router::new()
        .route("/api/v1/source-health", axum::routing::get(leaky))
        .layer(middleware::from_fn_with_state(state.clone(), crate::require_service_token))
        .with_state(state);
    let (status, body) = call(app.clone(), "GET", "/api/v1/source-health", &[("x-service-token", DIAGNOSTICS)]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.contains("toor"), "caller answer not redacted: {body}");
    assert!(body.contains("root"), "the account half stays: {body}");
    // The BFF's machine read on the same stand-in is unchanged (the
    // dashboard's own reads are not this credential's business).
    let (_, body) = call(app, "GET", "/api/v1/source-health", &[("x-service-token", BFF)]).await;
    assert!(body.contains("toor"), "{body}");
}

#[tokio::test]
async fn a_rotated_out_caller_token_fails_after_its_window() {
    let signer = Signer::generate();
    let rotated = |until: DateTime<Utc>| Trust {
        callers: vec![(
            crate::trust::Caller::Diagnostics,
            Rotating { current: "diagnostics-new-token-0123456789abcdef".into(), previous: Some((DIAGNOSTICS.into(), until)) },
        )],
        ..trust(&signer, AssertionMode::Enforce)
    };
    let open = crate::router(state(rotated(Utc::now() + chrono::Duration::minutes(5)), audit_path("caller-rot1")));
    let closed = crate::router(state(rotated(Utc::now() - chrono::Duration::seconds(1)), audit_path("caller-rot2")));
    let (status, _) = call(open, "GET", "/api/v1/source-health", &[("x-service-token", DIAGNOSTICS)]).await;
    assert!(let_in(status), "inside the window: {status}");
    let (status, _) = call(closed.clone(), "GET", "/api/v1/source-health", &[("x-service-token", DIAGNOSTICS)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(closed, "GET", "/api/v1/source-health", &[("x-service-token", "diagnostics-new-token-0123456789abcdef")]).await;
    assert!(let_in(status), "new token: {status}");
}

#[tokio::test]
async fn the_worker_role_serves_probes_and_no_api_route() {
    let app = crate::worker_router(state(Trust::closed(), audit_path("worker-role")));
    for uri in ["/healthz", "/livez", "/metrics"] {
        let (status, _) = call(app.clone(), "GET", uri, &[]).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
    }
    // No /api/v1 route exists there, whatever is presented.
    for token in [BFF, DIAGNOSTICS, ""] {
        for (method, uri) in [("GET", "/api/v1/events"), ("GET", "/api/v1/credentials"), ("GET", "/api/v1/source-health"), ("POST", SERVICES)] {
            let (status, _) = call(app.clone(), method, uri, &[("x-service-token", token)]).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "worker role answered {method} {uri} with {status}");
        }
    }
    // And its trust, were a route ever mounted on it, lets nothing in.
    let closed = Trust::closed();
    for token in [BFF, "", " "] {
        let mut headers = axum::http::HeaderMap::new();
        if let Ok(value) = axum::http::HeaderValue::from_str(token) {
            headers.insert("x-service-token", value);
        }
        assert_eq!(closed.principal(&headers, Utc::now()), None, "{token:?}");
    }
}

/// apiary-dashboard#429: the first call of the bulk acknowledge only counts;
/// the second changes the alerts last seen up to the moment of the count.
#[tokio::test]
async fn acknowledging_every_alert_counts_first_and_then_takes_only_those() {
    use serde_json::json;
    let b = bound(AssertionMode::Enforce, "ack-all").await;
    let path = "/api/v1/alerts/ack-all";
    let (status, text) = b.send(Some("admin"), "POST", path, Some(json!({"since": "7d"}))).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let count: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(count["matching"], 0);
    assert!(b.upstream.bodies("POST", "/dashboard-alert-state-v1/_update_by_query").is_empty(), "the count writes nothing");

    let (status, text) = b.send(Some("admin"), "POST", path, Some(json!({"since": "7d", "as_of": count["as_of"]}))).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let changed = b.upstream.last("POST", "/dashboard-alert-state-v1/_update_by_query");
    assert_eq!(changed["query"]["bool"]["filter"][1]["range"]["LastSeen"]["lte"], count["as_of"]);

    let (status, _) = b.send(Some("admin"), "POST", path, Some(json!({"as_of": "yesterday"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// apiary-dashboard#846: the alert list is narrowed by text and state before
/// it is paged, and the counts are the store's, not the page's.
#[tokio::test]
async fn the_alert_list_is_filtered_and_counted_by_the_store() {
    let b = bound(AssertionMode::Enforce, "alert-list").await;
    let search = "/dashboard-alert-state-v1/_search";
    let get = |query: &'static str| b.send(Some("viewer"), "GET", query, None);

    let (status, text) = get("/api/v1/alerts?size=100&since=7d&text=ghidra%20flagged&state=new&aggs=counts").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let answer: serde_json::Value = serde_json::from_str(&text).unwrap();
    for block in ["counts", "matching"] {
        assert_eq!(answer[block], serde_json::json!({"all": 0, "new": 0, "acknowledged": 0}), "{block}");
    }
    let bodies = b.upstream.bodies("POST", search);
    let list = bodies.iter().find(|body| body.get("aggs").is_none()).expect("the list");
    let clauses = list["query"]["bool"]["filter"].as_array().unwrap();
    assert!(clauses[0]["range"]["LastSeen"]["gte"].is_string(), "{list}");
    assert_eq!(clauses[1]["bool"]["must_not"][0]["term"]["Acknowledged"], true);
    assert_eq!(clauses[2]["bool"]["should"][0]["term"]["Key"]["value"], "ghidra flagged", "a viewer's text is whole");
    assert_eq!(clauses[2]["bool"]["should"][1]["match_phrase"]["Message"], "ghidra flagged");
    assert!(list["runtime_mappings"].is_object());
    let counts = bodies.iter().find(|body| body.get("aggs").is_some()).expect("the counts");
    assert_eq!(counts["query"]["bool"]["filter"].as_array().map(Vec::len), Some(1), "the window alone");
    assert!(counts["query"]["bool"]["filter"][0]["range"]["LastSeen"]["gte"].is_string());
    assert!(counts["aggs"]["matching"]["filter"].is_object());

    // The request today's dashboard sends is the search it always was.
    let (status, text) = get("/api/v1/alerts?size=1&q=Key%3A%22cape%3Afailed%22").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let answer: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(answer.get("counts").is_none() && answer.get("matching").is_none());
    let list = b.upstream.last("POST", search);
    assert_eq!(list["query"]["bool"]["filter"][0]["query_string"]["query"], "Key:\"cape:failed\"");
    assert!(list.get("runtime_mappings").is_none() && list.get("aggs").is_none());

    for refused in ["/api/v1/alerts?state=open", "/api/v1/alerts?since=soon", "/api/v1/alerts?paging=cursor&after=x"] {
        let (status, text) = get(refused).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}: {text}");
    }
}

/// An assertion that names its query opens that query and no other; one that
/// names none still passes, and `/metrics` counts it.
#[tokio::test]
async fn an_assertion_opens_the_query_it_names() {
    let signer = Signer::generate();
    let app = crate::router(state(trust(&signer, AssertionMode::Enforce), audit_path("query-binding")));
    let path = "/api/v1/events";
    let query = "q=honeypot.session%3A%22a%20b%22&size=5";
    let target = format!("{path}?{query}");
    let get = |uri: String, assertion: String| {
        let app = app.clone();
        async move { call(app, "GET", &uri, &[("x-service-token", BFF), ("x-actor-assertion", &assertion)]).await }
    };
    let (status, body) = get(target.clone(), signer.mint_for_query("viewer", "GET", path, query, now())).await;
    assert!(status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN, "{status} {body}");
    for other in [format!("{path}?size=5"), path.to_string()] {
        let (status, body) = get(other.clone(), signer.mint_for_query("viewer", "GET", path, query, now())).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{other}");
        assert!(body.contains("different query"), "{body}");
    }
    let count = || {
        let app = app.clone();
        async move {
            let (_, text) = call(app, "GET", "/metrics", &[]).await;
            text.lines().find_map(|line| line.strip_prefix("apiary_backend_assertions_without_query_total ").map(str::to_string)).expect("the counter")
        }
    };
    assert_eq!(count().await, "0");
    let (status, _) = get(target, signer.mint("viewer", "GET", path, now())).await;
    assert_ne!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(count().await, "1");
}

/// An operator's search text on every route that takes one: a viewer's runs
/// over the fields a viewer is shown, an administrator's is sent as typed.
#[tokio::test]
async fn a_search_text_runs_over_what_the_role_is_shown() {
    let b = bound(AssertionMode::Enforce, "search-by-role").await;
    let routes = [
        ("/api/v1/events?since=7d", false), ("/api/v1/events?since=7d&paging=cursor", false), ("/api/v1/facets/events?since=7d", false),
        ("/api/v1/export/events.csv?since=7d", false), ("/api/v1/export/commands.csv?since=7d", false), ("/api/v1/export/history.json?since=7d", false),
        ("/api/v1/attackers?size=5", true), ("/api/v1/store/cape?size=5", true),
    ];
    for (route, all_words) in routes {
        b.upstream.seen.lock().unwrap().clear();
        let (status, text) = b.send(Some("viewer"), "GET", &format!("{route}&q=amber"), None).await;
        assert_eq!(status, StatusCode::OK, "{route}: {text}");
        let asked = |upstream: &Upstream| upstream.bodies("POST", "/").iter().map(|body| body.to_string()).collect::<String>();
        let viewer = asked(&b.upstream);
        assert!(viewer.contains(r#""query":"amber""#), "{route}: the text is searched: {viewer}");
        assert!(viewer.contains("shown_values."), "{route}: over what is shown: {viewer}");
        assert!(viewer.contains(r#""runtime_mappings""#), "{route}");
        assert!(!viewer.contains(r#""user.password""#) && !viewer.contains(r#""user.*""#), "{route}: {viewer}");

        // Named, a withheld field is refused before anything is searched.
        b.upstream.seen.lock().unwrap().clear();
        let (status, text) = b.send(Some("viewer"), "GET", &format!("{route}&q=honeypot.password:amber"), None).await;
        assert_eq!((status, text.as_str()), (StatusCode::FORBIDDEN, "administrator role required to search in honeypot.password"), "{route}");
        assert!(!asked(&b.upstream).contains("amber"), "{route}");

        b.upstream.seen.lock().unwrap().clear();
        let (status, text) = b.send(Some("admin"), "GET", &format!("{route}&q=honeypot.password:amber"), None).await;
        assert_eq!(status, StatusCode::OK, "{route}: {text}");
        let admin = asked(&b.upstream);
        let typed = if all_words {
            r#"{"query_string":{"default_operator":"AND","query":"honeypot.password:amber"}}"#
        } else {
            r#"{"query_string":{"lenient":true,"query":"honeypot.password:amber"}}"#
        };
        assert!(admin.contains(typed), "{route}: as typed: {admin}");
        assert!(!admin.contains("shown_values."), "{route}");
    }
}
