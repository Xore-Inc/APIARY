//! #4422 through the served router: verified identities on admin-only reads,
//! signed service identities, unsigned scoped bearers, and refusal logs that
//! carry no token. Same harness as `trust_router_tests.rs`: Elasticsearch is a
//! closed port, so "not 401 and not 403" means the boundary let it in.

use crate::service_identity::testkit::ServiceSigner;
use crate::service_identity::{Denylist, Identity, IdentityMode, Registry};
use crate::trust::testkit::Signer;
use crate::trust::{AssertionMode, Caller, Rotating, Trust};
use crate::{audit, config_history, es, obs, AppState};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use chrono::Utc;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const BFF: &str = "bff-token-for-identity-tests";
const DIAGNOSTICS: &str = "diagnostics-token-for-identity-tests-0123456789";

fn state(trust: Trust) -> AppState {
    let tmp = std::env::temp_dir();
    let es = es::Es::connect("http://127.0.0.1:9").expect("client");
    crate::canary_values::seed(&es);
    AppState {
        es: Arc::new(es),
        trust: Arc::new(trust),
        audit: Arc::new(audit::AuditLogger::new(tmp.join(format!("apiary-4422-audit-{}.jsonl", std::process::id())))),
        config_history: Arc::new(config_history::ConfigHistory::new(tmp.join("apiary-4422-history.jsonl"))),
        observability: Arc::new(obs::Obs::new(String::new())),
    }
}

fn trust(user: &Signer, mode: IdentityMode, services: &[&ServiceSigner], deny: &[&str]) -> Trust {
    Trust {
        bff: Some(Rotating::new(BFF.into())),
        mode: AssertionMode::Enforce,
        keys: Some(Rotating::new(user.public())),
        dev: None,
        callers: vec![(Caller::Diagnostics, Rotating::new(DIAGNOSTICS.into()))],
        identity: Identity::fixed(
            mode,
            Registry { keys: services.iter().map(|s| s.registered()).collect() },
            Denylist { entries: deny.iter().map(|s| s.to_string()).collect() },
        ),
    }
}

async fn call(app: Router, method: &str, uri: &str, headers: &[(&str, &str)]) -> (StatusCode, String) {
    let mut request = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = app.oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
    let status = response.status();
    // A let-in on the live stream (#4424) is an endless SSE body: the status
    // is all a test needs there. Every other body is read in full.
    let stream = response.headers().get("content-type").and_then(|v| v.to_str().ok()).is_some_and(|v| v.starts_with("text/event-stream"));
    if stream {
        return (status, String::new());
    }
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn let_in(status: StatusCode) -> bool {
    status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN
}

fn now() -> i64 {
    Utc::now().timestamp()
}

fn jti() -> String {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).unwrap();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every admin-only read with a concrete path.
const ADMIN_READS: &[&str] = &[
    "/api/v1/sandbox/vnc",
    "/api/v1/overview/credential-pairs",
    "/api/v1/credentials",
    "/api/v1/cred-reuse",
    "/api/v1/gpu-queue",
    "/api/v1/mail/session-1",
    "/api/v1/artifacts/sandbox/job-1",
    "/api/v1/artifacts/sandbox/job-1/job-1.host.pcap",
    "/api/v1/config/history",
    "/api/v1/store/dead-letters",
    "/api/v1/store/problem-reports",
    "/api/v1/store/canarytokens",
    "/api/v1/canarytokens",
    "/api/v1/canarytokens/none/download",
    "/api/v1/ioc/password/toor",
];

#[tokio::test]
async fn enforce_admin_reads_need_a_verified_admin_viewer_403_none_401() {
    let user = Signer::generate();
    let app = crate::router(state(trust(&user, IdentityMode::Enforce, &[], &[])));
    for path in ADMIN_READS {
        let (status, body) = call(app.clone(), "GET", path, &[("x-service-token", BFF)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "no assertion reached {path}: {body}");
        let viewer = user.mint_full("viewer", "GET", path, now());
        let (status, body) = call(app.clone(), "GET", path, &[("x-service-token", BFF), ("x-actor-assertion", &viewer)]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "viewer reached {path}: {body}");
        let admin = user.mint_full("admin", "GET", path, now());
        let (status, body) = call(app.clone(), "GET", path, &[("x-service-token", BFF), ("x-actor-assertion", &admin)]).await;
        assert!(let_in(status), "admin refused {path} with {status}: {body}");
    }
    // A plain analytics read still passes on the bearer alone.
    let (status, body) = call(app.clone(), "GET", "/api/v1/events", &[("x-service-token", BFF)]).await;
    assert!(let_in(status), "plain read refused with {status}: {body}");
    // No credential at all is a 401.
    let (status, _) = call(app, "GET", "/api/v1/credentials", &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn observe_lets_the_same_requests_through() {
    let user = Signer::generate();
    let app = crate::router(state(trust(&user, IdentityMode::Observe, &[], &[])));
    for path in ADMIN_READS {
        let (status, body) = call(app.clone(), "GET", path, &[("x-service-token", BFF)]).await;
        assert!(let_in(status), "observe refused {path} with {status}: {body}");
    }
    // A legacy assertion (no iss/nbf/jti) passes, and so does its replay.
    let legacy = user.mint("admin", "GET", "/api/v1/credentials", now());
    for _ in 0..2 {
        let (status, body) = call(app.clone(), "GET", "/api/v1/credentials", &[("x-service-token", BFF), ("x-actor-assertion", &legacy)]).await;
        assert!(let_in(status), "observe refused a legacy assertion with {status}: {body}");
    }
    // The diagnostics bearer still reads source-health.
    let (status, body) = call(app, "GET", "/api/v1/source-health", &[("x-service-token", DIAGNOSTICS)]).await;
    assert!(let_in(status), "observe refused the diagnostics bearer with {status}: {body}");
}

#[tokio::test]
async fn enforce_refuses_forged_wrong_key_alg_none_expired_wrong_aud_replayed_and_edited_role() {
    use base64::Engine;
    let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let user = Signer::generate();
    let app = crate::router(state(trust(&user, IdentityMode::Enforce, &[], &[])));
    let path = "/api/v1/credentials";
    let send = |assertion: String| {
        let app = app.clone();
        async move { call(app, "GET", path, &[("x-service-token", BFF), ("x-actor-assertion", &assertion)]).await.0 }
    };
    let good = user.mint_full("admin", "GET", path, now());
    let (input, _) = good.rsplit_once('.').unwrap();
    assert_eq!(send(format!("{input}.{}", enc.encode([1u8; 64]))).await, StatusCode::UNAUTHORIZED, "forged signature");
    assert_eq!(send(Signer::generate().mint_full("admin", "GET", path, now())).await, StatusCode::UNAUTHORIZED, "wrong key");
    let claims = serde_json::json!({"sub": "s", "username": "u", "role": "admin", "aud": "apiary-backend", "iat": now(), "exp": now() + 60,
        "htm": "GET", "htu": path, "iss": "apiary-dashboard", "nbf": now(), "jti": jti()});
    assert_eq!(send(format!("{}.{}.", enc.encode(r#"{"alg":"none","typ":"JWT"}"#), enc.encode(claims.to_string()))).await, StatusCode::UNAUTHORIZED, "alg none");
    assert_eq!(send(user.sign_raw(r#"{"alg":"HS256","typ":"JWT"}"#, &claims)).await, StatusCode::UNAUTHORIZED, "alg switch");
    assert_eq!(send(user.mint_full("admin", "GET", path, now() - 200)).await, StatusCode::UNAUTHORIZED, "expired");
    let mut wrong_aud = claims.clone();
    wrong_aud["aud"] = "another-service".into();
    wrong_aud["jti"] = jti().into();
    assert_eq!(send(user.sign_claims(&wrong_aud)).await, StatusCode::UNAUTHORIZED, "wrong aud");
    // Replay: first use passes, the second is refused.
    let once = user.mint_full("admin", "GET", path, now());
    assert!(let_in(send(once.clone()).await), "first use");
    assert_eq!(send(once).await, StatusCode::UNAUTHORIZED, "replayed jti");
    // A viewer's assertion with its role claim edited to admin.
    let viewer = user.mint_full("viewer", "GET", path, now());
    let parts: Vec<&str> = viewer.split('.').collect();
    let mut edited: serde_json::Value = serde_json::from_slice(&enc.decode(parts[1]).unwrap()).unwrap();
    edited["role"] = "admin".into();
    assert_eq!(send(format!("{}.{}.{}", parts[0], enc.encode(edited.to_string()), parts[2])).await, StatusCode::UNAUTHORIZED, "edited role");
    // A legacy assertion without iss/nbf/jti.
    assert_eq!(send(user.mint("admin", "GET", path, now())).await, StatusCode::UNAUTHORIZED, "legacy claims");
}

#[tokio::test]
async fn a_service_identity_reaches_its_allow_list_only_and_never_acts_as_a_user() {
    let user = Signer::generate();
    let diag = ServiceSigner::generate("diag-test-1", Caller::Diagnostics);
    for mode in [IdentityMode::Observe, IdentityMode::Enforce] {
        let app = crate::router(state(trust(&user, mode, &[&diag], &[])));
        let ok = diag.mint("GET", "/api/v1/source-health", now(), &jti());
        let (status, body) = call(app.clone(), "GET", "/api/v1/source-health", &[("x-service-assertion", &ok)]).await;
        assert!(let_in(status), "{mode:?}: source-health refused with {status}: {body}");
        // Off its allow-list: every other read, admin-only included, and every mutation.
        for (method, path) in [
            ("GET", "/api/v1/events"),
            ("GET", "/api/v1/credentials"),
            ("GET", "/api/v1/artifacts/sandbox/job-1/job-1.host.pcap"),
            ("GET", "/api/v1/config/history"),
            ("POST", "/api/v1/source-health"),
            ("POST", "/api/v1/services/cowrie/restart"),
        ] {
            let token = diag.mint(method, path, now(), &jti());
            let (status, body) = call(app.clone(), method, path, &[("x-service-assertion", &token)]).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{mode:?}: diagnostics reached {method} {path}: {body}");
        }
        // Never a user: an operator header or a user assertion alongside is a 403.
        let admin = user.mint_full("admin", "GET", "/api/v1/source-health", now());
        for extra in [("x-actor-assertion", admin.as_str()), ("x-actor-role", "admin"), ("x-actor-username", "root")] {
            let token = diag.mint("GET", "/api/v1/source-health", now(), &jti());
            let (status, _) = call(app.clone(), "GET", "/api/v1/source-health", &[("x-service-assertion", &token), extra]).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{mode:?}: {} rode along", extra.0);
        }
        // One credential per request: with a bearer too it is a 401.
        let token = diag.mint("GET", "/api/v1/source-health", now(), &jti());
        let (status, _) = call(app.clone(), "GET", "/api/v1/source-health", &[("x-service-assertion", &token), ("x-service-token", BFF)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{mode:?}: assertion plus bearer");
        // Replay, expiry, audience, alg none, unknown kid: 401 in both modes.
        let token = diag.mint("GET", "/api/v1/source-health", now(), &jti());
        assert!(let_in(call(app.clone(), "GET", "/api/v1/source-health", &[("x-service-assertion", &token)]).await.0));
        let (status, _) = call(app.clone(), "GET", "/api/v1/source-health", &[("x-service-assertion", &token)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{mode:?}: replayed");
        let expired = diag.mint("GET", "/api/v1/source-health", now() - 200, &jti());
        assert_eq!(call(app.clone(), "GET", "/api/v1/source-health", &[("x-service-assertion", &expired)]).await.0, StatusCode::UNAUTHORIZED);
        let mut claims = diag.claims("GET", "/api/v1/source-health", now(), &jti());
        claims["aud"] = "elsewhere".into();
        let wrong_aud = diag.sign_raw(&diag.header(), &claims);
        assert_eq!(call(app.clone(), "GET", "/api/v1/source-health", &[("x-service-assertion", &wrong_aud)]).await.0, StatusCode::UNAUTHORIZED);
        let none = diag.sign_raw(&serde_json::json!({"alg": "none", "kid": diag.kid}), &diag.claims("GET", "/api/v1/source-health", now(), &jti()));
        assert_eq!(call(app.clone(), "GET", "/api/v1/source-health", &[("x-service-assertion", &none)]).await.0, StatusCode::UNAUTHORIZED);
        let stranger = ServiceSigner::generate("diag-test-1", Caller::Diagnostics).mint("GET", "/api/v1/source-health", now(), &jti());
        assert_eq!(call(app, "GET", "/api/v1/source-health", &[("x-service-assertion", &stranger)]).await.0, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn a_revoked_service_key_and_the_unsigned_bearer_are_refused_under_enforce() {
    let user = Signer::generate();
    let diag = ServiceSigner::generate("diag-test-1", Caller::Diagnostics);
    let app = crate::router(state(trust(&user, IdentityMode::Enforce, &[&diag], &["diag-test-1"])));
    let token = diag.mint("GET", "/api/v1/source-health", now(), &jti());
    assert_eq!(call(app.clone(), "GET", "/api/v1/source-health", &[("x-service-assertion", &token)]).await.0, StatusCode::UNAUTHORIZED);
    let (status, _) = call(app, "GET", "/api/v1/source-health", &[("x-service-token", DIAGNOSTICS)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "unsigned scoped bearer under enforce");
}

/// A `MakeWriter` into a shared buffer, to read what the gate logged.
#[derive(Clone, Default)]
pub(crate) struct Captured(pub(crate) Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// One process-wide subscriber writing into one buffer. A scoped (per-thread)
/// subscriber misses events whose callsite interest another test thread
/// cached first, so the capture is global and each probe is found by its own
/// request id instead.
pub(crate) fn captured() -> &'static Captured {
    static CAPTURED: std::sync::OnceLock<Captured> = std::sync::OnceLock::new();
    CAPTURED.get_or_init(|| {
        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt().with_writer(captured.clone()).with_ansi(false).finish();
        tracing::subscriber::set_global_default(subscriber).expect("no other global subscriber in the test binary");
        captured
    })
}

#[tokio::test]
async fn every_refusal_is_logged_without_the_token() {
    use base64::Engine;
    let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let captured = captured();
    let user = Signer::generate();
    let diag = ServiceSigner::generate("diag-test-1", Caller::Diagnostics);
    let app = crate::router(state(trust(&user, IdentityMode::Enforce, &[&diag], &[])));
    let viewer = user.mint_full("viewer", "GET", "/api/v1/credentials", now());
    let parts: Vec<&str> = viewer.split('.').collect();
    let mut edited: serde_json::Value = serde_json::from_slice(&enc.decode(parts[1]).unwrap()).unwrap();
    edited["role"] = "admin".into();
    let forged = format!("{}.{}.{}", parts[0], enc.encode(edited.to_string()), parts[2]);
    let off_list = diag.mint("GET", "/api/v1/credentials", now(), &jti());
    let mut probes: Vec<(String, Vec<(&str, String)>)> = vec![
        ("/api/v1/credentials".into(), vec![("x-service-token", BFF.into()), ("x-actor-assertion", forged.clone())]),
        ("/api/v1/credentials".into(), vec![("x-service-token", BFF.into())]),
        ("/api/v1/credentials".into(), vec![("x-service-assertion", off_list.clone())]),
        ("/api/v1/credentials".into(), vec![("x-service-token", "wrong-bearer-value-123".into())]),
        ("/api/v1/source-health".into(), vec![("x-service-token", DIAGNOSTICS.into())]),
    ];
    let ids: Vec<String> = (0..probes.len()).map(|n| format!("test-4422-refusal-{}-{n}", std::process::id())).collect();
    for ((path, headers), id) in probes.drain(..).zip(&ids) {
        let mut pairs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        pairs.push(("x-request-id", id.as_str()));
        let (status, _) = call(app.clone(), "GET", &path, &pairs).await;
        assert!(!let_in(status), "{path} let in");
    }
    let log = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
    for id in &ids {
        assert!(
            log.lines().any(|line| line.contains(id.as_str()) && line.contains("[E-IDENTITY] refused")),
            "no refusal logged for {id}"
        );
    }
    for secret in [forged.as_str(), parts[2], off_list.as_str(), off_list.rsplit('.').next().unwrap(), BFF, DIAGNOSTICS, "wrong-bearer-value-123"] {
        assert!(!log.contains(secret), "a token value reached the log");
    }
}

/// A refused request says whose it was, and a canarytoken's id is not written
/// into the log with it.
#[tokio::test]
async fn a_refusal_names_the_account_and_no_token() {
    const ID: &str = "exampletoken0123456789abc";
    let captured = captured();
    let user = Signer::generate();
    let app = crate::router(state(trust(&user, IdentityMode::Enforce, &[], &[])));
    let path = format!("/api/v1/canarytokens/{ID}/download");
    let viewer = user.mint_full("viewer", "GET", &path, now());
    let request = format!("test-5291-account-{}", std::process::id());
    let (status, _) = call(app, "GET", &path, &[("x-service-token", BFF), ("x-actor-assertion", &viewer), ("x-request-id", &request)]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let log = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
    let lines: Vec<&str> = log.lines().filter(|line| line.contains(&request)).collect();
    assert!(lines.iter().any(|line| line.contains("refused") && line.contains("alice")), "{lines:?}");
    assert!(lines.iter().all(|line| !line.contains(ID)), "{lines:?}");
}

// ---- #4424: strict mode, the dashboard identity, per-instance audience -------

const API_AUD: &str = "apiary-backend:api";
const MOUNTED_AUD: &str = "apiary-backend:mounted";
const SHARE_OPEN: &str = "/api/v1/workbench/runs/run_4424/shares/share_4424/open";

/// [`trust`] with this instance's own audience.
fn trust_at(user: &Signer, mode: IdentityMode, services: &[&ServiceSigner], audience: &str) -> Trust {
    let mut trust = trust(user, mode, services, &[]);
    trust.identity.audience = Some(audience.to_string());
    trust
}

async fn call_json(app: Router, method: &str, uri: &str, headers: &[(&str, &str)], body: serde_json::Value) -> (StatusCode, String) {
    let mut request = Request::builder().method(method).uri(uri).header("content-type", "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = app.oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// Every route the BFF reached on its bearer alone before #4424.
const FORMER_BEARER_ONLY: &[(&str, &str)] = &[
    ("GET", "/api/v1/live"),
    ("GET", "/api/v1/ip-block-export"),
    ("GET", "/api/v1/events"),
    ("GET", "/api/v1/source-health"),
    ("GET", "/api/v1/overview/summary"),
    ("GET", "/api/v1/sources"),
];

#[tokio::test]
async fn strict_refuses_the_bearer_alone_on_every_former_bearer_only_route() {
    let user = Signer::generate();
    let strict = crate::router(state(trust_at(&user, IdentityMode::Strict, &[], API_AUD)));
    let enforce = crate::router(state(trust_at(&user, IdentityMode::Enforce, &[], API_AUD)));
    for (method, path) in FORMER_BEARER_ONLY {
        let (status, body) = call(strict.clone(), method, path, &[("x-service-token", BFF)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "strict: the bearer alone reached {method} {path}: {body}");
        assert!(body.contains("bearer-only"), "{body}");
        // Enforce still lets it through (it is logged as strict would refuse).
        let (status, body) = call(enforce.clone(), method, path, &[("x-service-token", BFF)]).await;
        assert!(let_in(status), "enforce refused {method} {path} with {status}: {body}");
        // With the user's own assertion for this instance it passes under strict.
        let admin = user.mint_for(API_AUD, "admin", method, path, now());
        let (status, body) = call(strict.clone(), method, path, &[("x-service-token", BFF), ("x-actor-assertion", &admin)]).await;
        assert!(let_in(status), "strict refused a verified admin on {method} {path} with {status}: {body}");
    }
    // The share-link open on the bearer alone, as the BFF sent it before.
    let (status, _) = call_json(strict.clone(), "POST", SHARE_OPEN, &[("x-service-token", BFF)], serde_json::json!({"code": "123456"})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "strict: bearer-only share open");
}

#[tokio::test]
async fn an_assertion_for_one_instance_is_refused_at_the_other() {
    let user = Signer::generate();
    let dash = ServiceSigner::generate("dashboard-test-1", Caller::Dashboard);
    for mode in [IdentityMode::Enforce, IdentityMode::Strict] {
        let api = crate::router(state(trust_at(&user, mode, &[&dash], API_AUD)));
        let mounted = crate::router(state(trust_at(&user, mode, &[&dash], MOUNTED_AUD)));
        let path = "/api/v1/events";
        // A user assertion minted for the api instance, replayed at mounted.
        let for_api = user.mint_for(API_AUD, "admin", "GET", path, now());
        let (status, body) = call(mounted.clone(), "GET", path, &[("x-service-token", BFF), ("x-actor-assertion", &for_api)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{mode:?}: a cross-instance replay got in: {body}");
        assert!(body.contains("aud does not name this instance"), "{body}");
        let (status, body) = call(api.clone(), "GET", path, &[("x-service-token", BFF), ("x-actor-assertion", &for_api)]).await;
        assert!(let_in(status), "{mode:?}: the right instance refused it with {status}: {body}");
        // The same for a service assertion.
        let live = dash.mint_for(API_AUD, "GET", "/api/v1/live", now(), &jti());
        let (status, _) = call(mounted.clone(), "GET", "/api/v1/live", &[("x-service-assertion", &live)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{mode:?}: a cross-instance service replay got in");
        // The generic audience: logged under enforce, refused under strict.
        let generic = user.mint_full("admin", "GET", path, now());
        let (status, _) = call(api.clone(), "GET", path, &[("x-service-token", BFF), ("x-actor-assertion", &generic)]).await;
        assert_eq!(let_in(status), mode == IdentityMode::Enforce, "{mode:?}: generic user audience gave {status}");
        let generic = dash.mint("GET", "/api/v1/live", now(), &jti());
        let (status, _) = call(api.clone(), "GET", "/api/v1/live", &[("x-service-assertion", &generic)]).await;
        assert_eq!(let_in(status), mode == IdentityMode::Enforce, "{mode:?}: generic service audience gave {status}");
    }
}

#[tokio::test]
async fn the_dashboard_identity_reaches_its_calls_and_never_an_admin_read_a_mutation_or_a_user() {
    let user = Signer::generate();
    let dash = ServiceSigner::generate("dashboard-test-1", Caller::Dashboard);
    let app = crate::router(state(trust_at(&user, IdentityMode::Strict, &[&dash], API_AUD)));
    let mint = |method: &str, path: &str| dash.mint_for(API_AUD, method, path, now(), &jti());
    for path in ["/api/v1/live", "/api/v1/ip-block-export"] {
        let (status, body) = call(app.clone(), "GET", path, &[("x-service-assertion", &mint("GET", path))]).await;
        assert!(let_in(status), "the dashboard identity was refused {path} with {status}: {body}");
    }
    // A code holder's share-link open: allowed, with no viewer named.
    let (status, body) = call_json(app.clone(), "POST", SHARE_OPEN, &[("x-service-assertion", &mint("POST", SHARE_OPEN))],
        serde_json::json!({"viewer": "", "code": "123456", "client": "198.51.100.0/24", "user_agent": "t"})).await;
    assert!(let_in(status), "a code holder's open was refused with {status}: {body}");
    // Naming a viewer would be the service acting as a user.
    let (status, body) = call_json(app.clone(), "POST", SHARE_OPEN, &[("x-service-assertion", &mint("POST", SHARE_OPEN))],
        serde_json::json!({"viewer": "admin", "code": ""})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a service identity named a viewer: {body}");
    // The same open by the link's token (apiary-dashboard#578): let in (this
    // test backend has no share secret, so the handler answers 503 itself).
    let link = "/api/v1/workbench/shares/open";
    let (status, body) = call_json(app.clone(), "POST", link, &[("x-service-assertion", &mint("POST", link))],
        serde_json::json!({"token": "a.b", "code": "123456", "client": "198.51.100.0/24", "user_agent": "t"})).await;
    assert!(let_in(status), "a code holder's open by token was refused with {status}: {body}");
    // Every admin-only read, a mutation and an ordinary read off its list.
    for (method, path) in ADMIN_READS.iter().map(|p| ("GET", *p)).chain([
        ("POST", "/api/v1/workbench/runs"),
        ("POST", "/api/v1/services/cowrie/restart"),
        ("GET", "/api/v1/events"),
        ("GET", "/api/v1/source-health"),
    ]) {
        let (status, body) = call(app.clone(), method, path, &[("x-service-assertion", &mint(method, path))]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "the dashboard identity reached {method} {path}: {body}");
    }
    // Never a user, never with the bearer.
    let admin = user.mint_for(API_AUD, "admin", "GET", "/api/v1/live", now());
    for extra in [("x-actor-assertion", admin.as_str()), ("x-actor-role", "admin"), ("x-actor-username", "root")] {
        let (status, _) = call(app.clone(), "GET", "/api/v1/live", &[("x-service-assertion", &mint("GET", "/api/v1/live")), extra]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{} rode along", extra.0);
    }
    let (status, _) = call(app.clone(), "GET", "/api/v1/live", &[("x-service-assertion", &mint("GET", "/api/v1/live")), ("x-service-token", BFF)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "assertion plus bearer");
    // The retired export bearer next to it is two credentials too.
    let (status, _) = call(app.clone(), "GET", "/api/v1/ip-block-export", &[("x-service-assertion", &mint("GET", "/api/v1/ip-block-export")), ("x-export-token", "x")]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "assertion plus export header");
}

#[tokio::test]
async fn forged_alg_none_expired_and_wrong_key_dashboard_assertions_are_refused() {
    use base64::Engine;
    let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let user = Signer::generate();
    let dash = ServiceSigner::generate("dashboard-test-1", Caller::Dashboard);
    let app = crate::router(state(trust_at(&user, IdentityMode::Strict, &[&dash], API_AUD)));
    let path = "/api/v1/live";
    let send = |token: String| {
        let app = app.clone();
        async move { call(app, "GET", path, &[("x-service-assertion", &token)]).await.0 }
    };
    let good = dash.mint_for(API_AUD, "GET", path, now(), &jti());
    let (input, _) = good.rsplit_once('.').unwrap();
    assert_eq!(send(format!("{input}.{}", enc.encode([3u8; 64]))).await, StatusCode::UNAUTHORIZED, "forged signature");
    let impostor = ServiceSigner::generate("dashboard-test-1", Caller::Dashboard);
    assert_eq!(send(impostor.mint_for(API_AUD, "GET", path, now(), &jti())).await, StatusCode::UNAUTHORIZED, "wrong key, same kid");
    let mut claims = dash.claims("GET", path, now(), &jti());
    claims["aud"] = API_AUD.into();
    assert_eq!(send(format!("{}.{}.", enc.encode(r#"{"alg":"none","typ":"JWT","kid":"dashboard-test-1"}"#), enc.encode(claims.to_string()))).await, StatusCode::UNAUTHORIZED, "alg none");
    assert_eq!(send(dash.sign_raw(&serde_json::json!({"alg": "HS256", "typ": "JWT", "kid": "dashboard-test-1"}), &claims)).await, StatusCode::UNAUTHORIZED, "alg switch");
    assert_eq!(send(dash.mint_for(API_AUD, "GET", path, now() - 200, &jti())).await, StatusCode::UNAUTHORIZED, "expired");
    // Signed by the user-assertion key under the dashboard's kid.
    let mut as_user = claims.clone();
    as_user["jti"] = jti().into();
    let header = enc.encode(r#"{"alg":"EdDSA","typ":"JWT","kid":"dashboard-test-1"}"#);
    let input = format!("{header}.{}", enc.encode(as_user.to_string()));
    let user_signed = user.sign_raw(r#"{"alg":"EdDSA","typ":"JWT","kid":"dashboard-test-1"}"#, &as_user);
    assert!(user_signed.starts_with(&input));
    assert_eq!(send(user_signed).await, StatusCode::UNAUTHORIZED, "signed with the user key");
    // A good one still works, once.
    assert!(let_in(send(good.clone()).await));
    assert_eq!(send(good).await, StatusCode::UNAUTHORIZED, "replayed");
}

#[tokio::test]
async fn a_verified_viewer_may_open_a_share_link_under_strict() {
    let user = Signer::generate();
    let app = crate::router(state(trust_at(&user, IdentityMode::Strict, &[], API_AUD)));
    let viewer = user.mint_for(API_AUD, "viewer", "POST", SHARE_OPEN, now());
    let (status, body) = call_json(app.clone(), "POST", SHARE_OPEN, &[("x-service-token", BFF), ("x-actor-assertion", &viewer)],
        serde_json::json!({"viewer": "someone-else", "code": ""})).await;
    assert!(let_in(status), "a verified viewer's share open was refused with {status}: {body}");
    // Still not any other POST.
    let other = "/api/v1/workbench/runs/run_4424/shares";
    let viewer = user.mint_for(API_AUD, "viewer", "POST", other, now());
    let (status, _) = call_json(app, "POST", other, &[("x-service-token", BFF), ("x-actor-assertion", &viewer)], serde_json::json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a viewer created a share");
}

#[tokio::test]
async fn enforce_logs_what_strict_would_refuse_without_the_token() {
    let captured = captured();
    let user = Signer::generate();
    let app = crate::router(state(trust_at(&user, IdentityMode::Enforce, &[], API_AUD)));
    let id = format!("test-4424-observe-{}", std::process::id());
    let (status, _) = call(app.clone(), "GET", "/api/v1/live", &[("x-service-token", BFF), ("x-request-id", &id)]).await;
    assert!(let_in(status));
    let generic = user.mint_full("admin", "GET", "/api/v1/events", now());
    let id2 = format!("test-4424-observe-aud-{}", std::process::id());
    let (status, _) = call(app.clone(), "GET", "/api/v1/events", &[("x-service-token", BFF), ("x-actor-assertion", &generic), ("x-request-id", &id2)]).await;
    assert!(let_in(status));
    let strict = crate::router(state(trust_at(&user, IdentityMode::Strict, &[], API_AUD)));
    let id3 = format!("test-4424-strict-{}", std::process::id());
    let (status, _) = call(strict, "GET", "/api/v1/live", &[("x-service-token", BFF), ("x-request-id", &id3)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let log = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
    assert!(log.lines().any(|l| l.contains(&id) && l.contains("[E-IDENTITY] enforce mode: strict would refuse this request: bearer-only")), "no observe line for the bearer");
    assert!(log.lines().any(|l| l.contains(&id2) && l.contains("strict would refuse this request: assertion aud is the generic")), "no observe line for the audience");
    assert!(log.lines().any(|l| l.contains(&id3) && l.contains("[E-IDENTITY] refused: bearer-only")), "no refusal line under strict");
    assert!(!log.contains(BFF) && !log.contains(generic.as_str()) && !log.contains(generic.rsplit('.').next().unwrap()), "a token reached the log");
}
