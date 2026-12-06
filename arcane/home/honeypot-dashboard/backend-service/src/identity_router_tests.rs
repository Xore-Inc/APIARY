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
    AppState {
        es: Arc::new(es::Es::connect("http://127.0.0.1:9").expect("client")),
        trust: Arc::new(trust),
        audit: Arc::new(audit::AuditLogger::new(tmp.join(format!("apiary-4422-audit-{}.jsonl", std::process::id())))),
        config_history: Arc::new(config_history::ConfigHistory::new(tmp.join("apiary-4422-history.jsonl"))),
        observability: Arc::new(obs::Obs::new(String::new())),
    }
}

fn trust(user: &Signer, mode: IdentityMode, services: &[&ServiceSigner], deny: &[&str]) -> Trust {
    Trust {
        bff: Some(Rotating::new(BFF.into())),
        export: None,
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
    "/api/v1/mail/session-1",
    "/api/v1/artifacts/sandbox/job-1",
    "/api/v1/artifacts/sandbox/job-1/job-1.host.pcap",
    "/api/v1/config/history",
    "/api/v1/store/dead-letters",
    "/api/v1/store/problem-reports",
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
struct Captured(Arc<Mutex<Vec<u8>>>);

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
fn captured() -> &'static Captured {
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
