//! Sandbox live view and screen recordings (#4220, epic #4102 phase 4).
//!
//! **Live view.** `POST /api/v1/workbench/runs/{id}/live` issues a per-run,
//! short-lived token for one run's running sandbox child, to the run's owner
//! or a verified administrator; a verified viewer gets none. The token is an
//! HMAC-SHA256 over its payload with `LIVE_VIEW_KEY` (or `_FILE`), the same key
//! the sandbox host's live bridge holds (`sandbox/live/live_common.py` checks
//! it): it names the run, the route, the actor and the mode, opens one
//! connection within `CONNECT_WINDOW` seconds, and its session ends at the
//! latest after the run's duration plus its watchdog. The mode is `interact`
//! only when asked for AND the run was started with interactivity `live`;
//! otherwise `view`, which the bridge enforces by dropping every input event.
//! The bridge also requires that the run is the one its route is running right
//! now; this side never learns or hands out where the guest's display is.
//!
//! **Recordings.** `GET /api/v1/workbench/runs/{id}/recording/{analyzer_id}`
//! streams the child's screen recording (`<job>.screen.webm`, CAPE
//! `<sha>.screen.webm`) from the route's export directory, in the same scope as
//! reading the run, with single-range support so the report's player can seek.
//! The file is never read into memory (#4209): tower-http's ServeFile streams
//! it and answers Range, If-Range and HEAD. Only the local file seam serves it;
//! through a host gateway the answer is 501.
//!
//! **Live workspace (#4338).** `GET .../runs/{id}/live/feed` mints a feed token
//! (kind `apiary-feed`, mode `read`) for anyone who may read the run (a
//! verified viewer only their own runs, per the run scope); the dashboard
//! relays the host's live data feed and per-connection streams with it.
//! `POST .../runs/{id}/live/control` mints a single-use control token (kind
//! `apiary-ctl`) carrying one action -- take control, hand back, add time, stop
//! -- for the run's owner or a verified admin, never a viewer, and only for a
//! manual or hybrid run whose child is still running. The host's live bridge
//! checks it and queues the action for the runner (sandbox/live/live_control.py).
//! `GET .../runs/{id}/artifacts/{analyzer_id}/{kind}` streams the run's PCAP or
//! TLS key log, like the recording (ServeFile, never a whole read).

use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::host_fs::{self, HostFs, Root};
use crate::run_options::{CAPE_ROUTE, LINUX_ROUTE, WINDOWS_ROUTE};
use crate::trust::{Role, VerifiedActor};
use crate::workbench_domain::{self, WorkbenchChild, WorkbenchRun};
use crate::workbench_es;
use crate::AppState;

/// Routes with a live view and recordings.
pub const LIVE_ROUTES: &[&str] = &[WINDOWS_ROUTE, LINUX_ROUTE, CAPE_ROUTE];
/// Seconds a token may wait before it is used (the host refuses more than 300).
pub const CONNECT_WINDOW: i64 = 60;
/// Upper bound of one session, whatever the run's duration.
pub const SESSION_MAX: i64 = 3600;
/// The runners' watchdog after the run's duration, plus slack.
const SESSION_SLACK: i64 = 1200;
const KEY_MIN: usize = 32;

fn error(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error": message.into()})))
}

/// The shared key, or None when this backend has no live view configured.
pub fn live_key() -> Option<Vec<u8>> {
    let env = |name: &str| std::env::var(name).ok();
    let read = |path: &str| std::fs::read_to_string(path);
    match crate::trust::secret(&env, &read, "LIVE_VIEW_KEY") {
        Ok(Some(key)) if key.len() >= KEY_MIN => Some(key.into_bytes()),
        Ok(Some(_)) => {
            tracing::warn!("LIVE_VIEW_KEY is shorter than {KEY_MIN} characters; live view disabled");
            None
        }
        _ => None,
    }
}

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// `<base64url(payload)>.<base64url(HMAC-SHA256(key, first part))>`.
pub fn sign_token(payload: &Value, key: &[u8]) -> String {
    let body = b64url(payload.to_string().as_bytes());
    let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), body.as_bytes());
    format!("{body}.{}", b64url(mac.as_ref()))
}

/// The live-capable sandbox child of a run for one analyzer.
pub fn live_child<'a>(run: &'a WorkbenchRun, analyzer_id: &str) -> Option<&'a WorkbenchChild> {
    run.children
        .iter()
        .find(|child| child.analyzer_id == analyzer_id && LIVE_ROUTES.contains(&child.analyzer_id.as_str()))
}

/// The token payload for one child, or the reason there is none. Pure.
pub fn token_payload(
    run: &WorkbenchRun,
    child: &WorkbenchChild,
    actor: &str,
    want_interact: bool,
    now: i64,
    nonce: &str,
) -> Result<Value, String> {
    let options = child.run_options.clone().unwrap_or_default();
    if !options.live_video {
        return Err("this run was not started with live video".into());
    }
    if workbench_domain::is_terminal_state(&child.state) {
        return Err(format!("this analysis is {}; there is nothing live to watch", child.state));
    }
    let interact = want_interact && options.interactivity == "live";
    let session = (i64::from(options.duration_seconds) + SESSION_SLACK).min(SESSION_MAX);
    Ok(json!({
        "v": 1,
        "kind": "apiary-live",
        "run": run.id,
        "route": child.analyzer_id,
        "actor": actor,
        "mode": if interact { "interact" } else { "view" },
        "iat": now,
        "exp": now + CONNECT_WINDOW,
        "sess": now + session,
        "nonce": nonce,
    }))
}

fn nonce() -> Result<String, ()> {
    let mut raw = [0u8; 16];
    SystemRandom::new().fill(&mut raw).map_err(|_| ())?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

fn rfc3339(epoch: i64) -> String {
    chrono::DateTime::from_timestamp(epoch, 0).map(|t| t.to_rfc3339()).unwrap_or_default()
}

/// #4338: one control action and its bounds, checked before a token is minted. Pure.
pub fn control_payload(
    run: &WorkbenchRun,
    child: &WorkbenchChild,
    actor: &str,
    action: &str,
    seconds: u32,
    now: i64,
    nonce: &str,
) -> Result<Value, String> {
    let options = child.run_options.clone().unwrap_or_default();
    if workbench_domain::is_terminal_state(&child.state) {
        return Err(format!("this analysis is {}; there is nothing live to control", child.state));
    }
    if !matches!(options.control_mode.as_str(), "manual" | "hybrid") {
        return Err("this run is automatic; only manual and hybrid runs can be controlled live".into());
    }
    let fixed_end = crate::run_options::fixed_end_reason(&child.analyzer_id);
    if !fixed_end.is_empty() && matches!(action, "extend" | "stop") {
        return Err(fixed_end.into());
    }
    let seconds = match action {
        "extend" => {
            if seconds == 0 || seconds > options.extend_max_seconds.min(600) {
                return Err(format!("add between 1 and {} seconds", options.extend_max_seconds.min(600)));
            }
            seconds
        }
        "stop" | "take" | "release" => 0,
        other => return Err(format!("unknown control action {other}")),
    };
    if matches!(action, "take" | "release") && options.interactivity != "live" {
        return Err("this run was not started with analyst control".into());
    }
    Ok(json!({
        "v": 1, "kind": "apiary-ctl", "run": run.id, "route": child.analyzer_id, "actor": actor, "mode": "control",
        "action": action, "seconds": seconds, "iat": now, "exp": now + CONNECT_WINDOW, "sess": now + CONNECT_WINDOW + 60,
        "nonce": nonce,
    }))
}

/// #4338: the feed token's payload. Pure.
pub fn feed_payload(run: &WorkbenchRun, child: &WorkbenchChild, actor: &str, now: i64, nonce: &str) -> Result<Value, String> {
    let options = child.run_options.clone().unwrap_or_default();
    if !options.live_video {
        return Err("this run was not started with live video, so it has no live workspace".into());
    }
    if workbench_domain::is_terminal_state(&child.state) {
        return Err(format!("this analysis is {}; its results are in the report", child.state));
    }
    let session = (i64::from(options.duration_seconds) + i64::from(options.extend_max_seconds) + SESSION_SLACK).min(SESSION_MAX);
    Ok(json!({
        "v": 1, "kind": "apiary-feed", "run": run.id, "route": child.analyzer_id, "actor": actor, "mode": "read",
        "iat": now, "exp": now + CONNECT_WINDOW, "sess": now + session, "nonce": nonce,
    }))
}

#[derive(Deserialize)]
pub struct FeedQuery {
    analyzer_id: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/live/feed",
    summary = "Issue a short-lived token for one running sandbox child's live data feed and connection streams (#4338), for anyone who may read the run.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Query, description = "The sandbox child: windows-sandbox, linux-sandbox or cape."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: the token, what the caller may control, and the run's control facts.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: not a live route, no live video, or the child is not running.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 503, description = "This backend has no live view key configured.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create_feed_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
    axum::extract::Query(query): axum::extract::Query<FeedQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    let scope = crate::workbench_api::run_list_scope(verified, &actor);
    if !LIVE_ROUTES.contains(&query.analyzer_id.as_str()) {
        return Err(error(StatusCode::BAD_REQUEST, format!("{} has no live workspace", query.analyzer_id)));
    }
    let run = workbench_es::view_run_in_scope(&state.es, &id, scope)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "workbench record not found"))?;
    let child = live_child(&run, &query.analyzer_id)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, format!("this run has no {} analysis", query.analyzer_id)))?;
    let key = live_key().ok_or_else(|| error(StatusCode::SERVICE_UNAVAILABLE, "live view is not configured on this backend"))?;
    let nonce = nonce().map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "no random source"))?;
    let now = chrono::Utc::now().timestamp();
    let payload = feed_payload(&run, child, &actor, now, &nonce).map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    let options = child.run_options.clone().unwrap_or_default();
    let is_viewer = verified.is_some_and(|v| v.role == Role::Viewer);
    let may_control = !is_viewer && matches!(options.control_mode.as_str(), "manual" | "hybrid");
    Ok(Json(json!({
        "token": sign_token(&payload, &key),
        "run_id": run.id,
        "analyzer_id": child.analyzer_id,
        "expires_at": rfc3339(now + CONNECT_WINDOW),
        "session_ends_at": payload["sess"].as_i64().map(rfc3339).unwrap_or_default(),
        "control_mode": if options.control_mode.is_empty() { "automatic".to_string() } else { options.control_mode.clone() },
        "may_control": may_control,
        "may_watch": !is_viewer,
        "extend_max_seconds": options.extend_max_seconds,
        "idle_fallback_seconds": options.idle_fallback_seconds,
        "duration_seconds": options.duration_seconds,
        "automation_profile": options.automation.as_ref().map(|a| json!({"id": a.id, "name": a.name})),
    })))
}

#[derive(Deserialize)]
pub struct ControlBody {
    analyzer_id: String,
    action: String,
    #[serde(default)]
    seconds: u32,
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/runs/{id}/live/control",
    summary = "Issue a single-use token for one live control action on a running manual or hybrid sandbox child (#4338): take control, hand back, add time or stop. The run's owner or a verified admin; viewers never.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: the token and the action it carries.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: not a live route, an automatic run, a finished child, or seconds out of bounds.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "A viewer: no live control.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 503, description = "This backend has no live view key configured.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create_control_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
    Json(body): Json<ControlBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    let scope = scope_for(verified, &actor)?;
    if !LIVE_ROUTES.contains(&body.analyzer_id.as_str()) {
        return Err(error(StatusCode::BAD_REQUEST, format!("{} has no live control", body.analyzer_id)));
    }
    let run = workbench_es::view_run_in_scope(&state.es, &id, scope)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "workbench record not found"))?;
    let child = live_child(&run, &body.analyzer_id)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, format!("this run has no {} analysis", body.analyzer_id)))?;
    let key = live_key().ok_or_else(|| error(StatusCode::SERVICE_UNAVAILABLE, "live view is not configured on this backend"))?;
    let nonce = nonce().map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "no random source"))?;
    let now = chrono::Utc::now().timestamp();
    let payload = control_payload(&run, child, &actor, &body.action, body.seconds, now, &nonce)
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    tracing::info!(target: "live_view", run = %run.id, route = %child.analyzer_id, actor = %actor, owner = %run.owner, action = %body.action, seconds = body.seconds, "live control token issued");
    Ok(Json(json!({
        "token": sign_token(&payload, &key),
        "run_id": run.id,
        "analyzer_id": child.analyzer_id,
        "action": body.action,
        "seconds": payload["seconds"],
        "expires_at": rfc3339(now + CONNECT_WINDOW),
    })))
}

/// #4338: where a child's PCAP or TLS key log lives. The Linux runner keeps its
/// bridge capture as `<job>.host.pcap` (full frames); the Windows runner its
/// guest tap capture as `<job>.guest.pcap` (its host capture is headers only).
///
/// #4338 addendum 2, the recorded replay and the web-page analysis:
/// `feed` (`<job>.feed.jsonl`, the run's live feed recorded when it ended),
/// `stream-<conn>` (`<job>.stream-<conn>.jsonl`, one connection's bytes),
/// `webpages` (`<job>.webpages.jsonl`), `bodies` (`<job>.bodies.bin`, the
/// decoded HTTP bodies the web-page analysis points into by offset; served
/// with Range), `shot-NN` (`<job>.shot-NN.png`, one screen frame) and
/// `dom-NNN-<target>` (`<job>.dom-NNN-<target>.jpg`, the page as rendered
/// with one DOM snapshot, apiary-dashboard#612 item 26).
///
/// APIARY#4429: a CAPE child keeps its replay (`feed` and `stream-<conn>`)
/// in the CAPE results directory under the job its worker gave the live
/// unit, which the run record does not carry: [`replay_child`] fills it in.
pub fn artifact_candidates(child: &WorkbenchChild, kind: &str) -> Option<(Root, Vec<String>)> {
    let job = child.job.as_str();
    let job_ok = !job.is_empty() && job.len() <= 128 && job.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    if !job_ok {
        return None;
    }
    let root = match child.analyzer_id.as_str() {
        WINDOWS_ROUTE => Root::WindowsSandboxResults,
        LINUX_ROUTE => Root::SandboxResults,
        CAPE_ROUTE if kind == "feed" || stream_conn(kind).is_some() => Root::CapeResults,
        _ => return None,
    };
    let names = match (kind, child.analyzer_id.as_str()) {
        ("pcap", WINDOWS_ROUTE) => vec![format!("{job}.guest.pcap"), format!("{job}.host.pcap")],
        ("pcap", _) => vec![format!("{job}.host.pcap"), format!("{job}.guest.pcap")],
        ("sslkeys", _) => vec![format!("{job}.sslkeys.log")],
        ("feed", _) => vec![format!("{job}.feed.jsonl")],
        ("webpages", _) => vec![format!("{job}.webpages.jsonl")],
        ("bodies", _) => vec![format!("{job}.bodies.bin")],
        (k, _) if stream_conn(k).is_some() => vec![format!("{job}.{k}.jsonl")],
        (k, _) if shot_index(k).is_some() => vec![format!("{job}.{k}.png")],
        (k, WINDOWS_ROUTE) if dom_shot(k) => vec![format!("{job}.{k}.jpg")],
        _ => return None,
    };
    Some((root, names))
}

/// The child the replay files are looked up for (APIARY#4429): a CAPE child
/// with the job its worker recorded the replay under, read from the CAPE
/// result of the run's sample; every other child as it is. A CAPE child whose
/// sample's result belongs to another run, or kept no replay, keeps its empty
/// job and so has no replay files.
pub(crate) async fn replay_child(run: &WorkbenchRun, child: &WorkbenchChild) -> WorkbenchChild {
    let mut child = child.clone();
    if child.analyzer_id != CAPE_ROUTE || !child.job.is_empty() {
        return child;
    }
    let HostFs::Local = host_fs::host() else { return child };
    let sha = run.payload_sha256.clone();
    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return child;
    }
    let run_id = run.id.clone();
    let job = tokio::task::spawn_blocking(move || {
        let dirs = host_fs::Dirs::from_env();
        let (bytes, size) = host_fs::local::read(&dirs, Root::CapeResults, &format!("{sha}_cape.json"), CAPE_RESULT_CAP).ok()?;
        if size > CAPE_RESULT_CAP {
            return None;
        }
        cape_replay_job(&serde_json::from_slice(&bytes).ok()?, &run_id)
    })
    .await
    .ok()
    .flatten();
    if let Some(job) = job {
        child.job = job;
    }
    child
}

/// The largest CAPE result read for its replay job.
const CAPE_RESULT_CAP: u64 = 32 << 20;

/// The job a CAPE result recorded its replay under (`replay.file` is
/// `<job>.feed.jsonl`), when the result is this run's: its recording names
/// the run (`recording.run_id`, the run id the worker was given). Pure.
fn cape_replay_job(result: &Value, run_id: &str) -> Option<String> {
    if result["recording"]["run_id"].as_str() != Some(run_id) || result["replay"]["recorded"] != json!(true) {
        return None;
    }
    let job = result["replay"]["file"].as_str()?.strip_suffix(".feed.jsonl")?;
    let ok = !job.is_empty() && job.len() <= 128 && job.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    ok.then(|| job.to_string())
}

/// Why a child has no file of `kind`, as `(state, sentence)` for the 404
/// the dashboard shows as it is (apiary-dashboard#619): `not_captured`
/// (the run never keeps it, or kept none) or `pending` (the run has not
/// ended, so it is not written yet). Pure.
pub fn missing_reason(child: &WorkbenchChild, kind: &str) -> (&'static str, String) {
    let what = match kind {
        "feed" => "recorded feed (the replay)",
        "pcap" => "packet capture",
        "sslkeys" => "TLS key log",
        "webpages" => "web-page analysis",
        "bodies" => "HTTP bodies file",
        k if stream_conn(k).is_some() => "stream of this connection",
        k if shot_index(k).is_some() => "screen frame",
        k if dom_shot(k) => "page screenshot",
        _ => return ("not_captured", format!("A sandbox run keeps no file of kind {kind}.")),
    };
    let replay = kind == "feed" || stream_conn(kind).is_some() || shot_index(kind).is_some();
    if replay && child.analyzer_id == LINUX_ROUTE {
        return (
            "not_captured",
            "Linux sandbox runs do not record a replay yet: the recorded feed, its connection streams and the screen frames are captured by the Windows sandbox only (APIARY#4568).".into(),
        );
    }
    if !crate::workbench_domain::is_terminal_state(&child.state) {
        return ("pending", format!("The run has not ended yet: its {what} is written when it ends."));
    }
    if kind == "sslkeys" {
        return ("not_captured", format!("This run kept no {what}: it did not intercept TLS, and the sample's TLS (Windows' own schannel does not honour SSLKEYLOGFILE) logged no key."));
    }
    if kind == "webpages" || kind == "bodies" {
        return ("not_captured", format!("This run kept no {what}: only URL runs on the TLS-intercepting route keep one."));
    }
    ("not_captured", format!("This run kept no {what}: runs from before it was recorded, and runs whose capture held no data, have none."))
}

/// `stream-tcp-0123456789abcd` -> the connection id (live_feed.py conn_id).
fn stream_conn(kind: &str) -> Option<&str> {
    let conn = kind.strip_prefix("stream-")?;
    let (proto, hex) = conn.split_once('-')?;
    ((proto == "tcp" || proto == "udp") && hex.len() == 14 && hex.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))).then_some(conn)
}

/// `shot-07` -> 7 (two digits, as the runner names its frames).
fn shot_index(kind: &str) -> Option<u8> {
    let n = kind.strip_prefix("shot-")?;
    (n.len() == 2 && n.chars().all(|c| c.is_ascii_digit())).then(|| n.parse().ok()).flatten()
}

/// `dom-001-abcd1234`: a DOM snapshot's page screenshot (three-digit
/// sequence, the launcher's target id of up to 8 letters and digits).
fn dom_shot(kind: &str) -> bool {
    let Some((seq, target)) = kind.strip_prefix("dom-").and_then(|rest| rest.split_once('-')) else { return false };
    seq.len() == 3 && seq.chars().all(|c| c.is_ascii_digit()) && (1..=8).contains(&target.len()) && target.chars().all(|c| c.is_ascii_alphanumeric())
}

/// The content type and disposition a served artifact gets, by its file name.
fn artifact_media(name: &str) -> (&'static str, bool) {
    if name.ends_with(".pcap") {
        ("application/vnd.tcpdump.pcap", true)
    } else if name.ends_with(".sslkeys.log") {
        ("text/plain; charset=utf-8", true)
    } else if name.ends_with(".feed.jsonl") {
        ("application/x-ndjson", false)
    } else if name.ends_with(".bodies.bin") {
        ("application/octet-stream", true)
    } else if name.ends_with(".png") {
        ("image/png", false)
    } else if name.ends_with(".jpg") {
        ("image/jpeg", false)
    } else {
        ("application/json", false)
    }
}

// Never ".json": the results importer takes every *.json in the export dir for a run result.
const ARTIFACT_SUFFIXES: [&str; 7] = [".pcap", ".sslkeys.log", ".feed.jsonl", ".webpages.jsonl", ".bodies.bin", ".png", ".jpg"];

fn artifact_path(dirs: &host_fs::Dirs, root: Root, name: &str) -> Option<std::path::PathBuf> {
    let stream = name.contains(".stream-") && name.ends_with(".jsonl");
    let plain = name.len() <= 160
        && (stream || ARTIFACT_SUFFIXES.iter().any(|s| name.ends_with(s)))
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        && !name.starts_with('.');
    if !plain {
        return None;
    }
    host_fs::local::contained_path(dirs, root, name).ok()
}

/// The bytes of one of a sandbox child's run-side files (`kind` as in
/// `artifact_candidates`), for the backend's own reads (the run viewer's
/// web pages, apiary-dashboard#612). `Ok(None)`: the run kept no such file
/// (yet), or this backend reaches host files through a gateway. Files over
/// `cap` bytes are refused rather than read.
pub(crate) async fn read_artifact(child: &WorkbenchChild, kind: &str, cap: u64) -> Result<Option<Vec<u8>>, String> {
    let Some((root, names)) = artifact_candidates(child, kind) else { return Ok(None) };
    let HostFs::Local = host_fs::host() else { return Ok(None) };
    let dirs = host_fs::Dirs::from_env();
    if !holds(&dirs, root) {
        return Err(RUN_FILES_ELSEWHERE.into());
    }
    let Some(path) = names.iter().find_map(|name| artifact_path(&dirs, root, name)) else { return Ok(None) };
    let size = tokio::fs::metadata(&path).await.map_err(|err| err.to_string())?.len();
    if size > cap {
        return Err(format!("the run's {kind} file is {size} bytes, over the {cap}-byte read limit"));
    }
    tokio::fs::read(&path).await.map(Some).map_err(|err| err.to_string())
}

/// The run files are mounted only on the backend that submits runs (#4869). On
/// another one a missing file says nothing about the run, so it must not be
/// reported as not captured.
const RUN_FILES_ELSEWHERE: &str = "This backend does not hold the runs' files; the backend that submits runs does.";

fn holds(dirs: &host_fs::Dirs, root: Root) -> bool {
    dirs.dir(root).is_some_and(std::path::Path::is_dir)
}

/// Every connection stream a sandbox child kept (`<job>.stream-<conn>.jsonl`,
/// `live_feed.dump_streams`), name and bytes, for the run viewer's Network
/// stream dialog (apiary-dashboard#612, step 3a). Empty when the run kept
/// none or this backend reaches host files through a gateway. At most 64 MiB
/// read in all (the runner's own bound).
pub(crate) async fn stream_files(child: &WorkbenchChild) -> Result<Vec<(String, Vec<u8>)>, String> {
    let Some((root, _)) = artifact_candidates(child, "feed") else { return Ok(Vec::new()) };
    let HostFs::Local = host_fs::host() else { return Ok(Vec::new()) };
    let prefix = format!("{}.stream-", child.job);
    tokio::task::spawn_blocking(move || {
        let dirs = host_fs::Dirs::from_env();
        if !holds(&dirs, root) {
            return Err(RUN_FILES_ELSEWHERE.into());
        }
        let filter = host_fs::ListFilter { prefix, ..host_fs::ListFilter::files_with_suffix(".jsonl") }.with_content(4 << 20);
        let mut files: Vec<(String, Vec<u8>)> = host_fs::local::list(&dirs, root, &filter)
            .map_err(|err| err.to_string())?
            .into_iter()
            .filter_map(|entry| entry.content.map(|body| (entry.name, body)))
            .collect();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(files)
    })
    .await
    .map_err(|err| err.to_string())?
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/artifacts/{analyzer_id}/{kind}",
    summary = "Download a sandbox child's PCAP, TLS key log, recorded feed, connection stream, web-page analysis, HTTP bodies or screen frame (#4338), streamed (Range honoured).",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox child: windows-sandbox, linux-sandbox or cape (its replay only: feed and stream-<conn>, APIARY#4429)."),
        ("kind" = inline(String), Path, description = "pcap, sslkeys, feed, webpages, bodies, stream-<conn>, shot-NN or dom-NNN-<target> (Windows)."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "The file.", body = Vec<u8>, content_type = "application/octet-stream"),
        (status = 206, description = "The requested range of the file.", body = Vec<u8>, content_type = "application/octet-stream"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "A viewer: no raw capture downloads.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run or child, or the run kept no such file: `{error, state}`, `error` the sentence the dashboard shows as it is and `state` `not_captured` (the run never keeps it: a Linux run's replay, APIARY#4568; or it kept none) or `pending` (written when the run ends) (apiary-dashboard#619).", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 421, description = "This backend does not hold the runs' files: ask the backend that submits runs (#4869).", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 501, description = "This backend reaches host files through a gateway, which does not stream them.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn artifact(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id, kind)): Path<(String, String, String)>,
) -> Result<Response, (StatusCode, Json<Value>)> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    let scope = scope_for(verified, &actor)?;
    let run = workbench_es::view_run_in_scope(&state.es, &id, scope)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "workbench record not found"))?;
    let child = live_child(&run, &analyzer_id).ok_or_else(|| error(StatusCode::NOT_FOUND, "no such sandbox child"))?;
    let child = &replay_child(&run, child).await;
    let not_kept = || {
        let (state, reason) = missing_reason(child, &kind);
        (StatusCode::NOT_FOUND, Json(json!({"error": reason, "state": state})))
    };
    let (root, names) = artifact_candidates(child, &kind).ok_or_else(not_kept)?;
    let HostFs::Local = host_fs::host() else {
        return Err(error(StatusCode::NOT_IMPLEMENTED, "captures are streamed only where the export directories are local"));
    };
    let dirs = host_fs::Dirs::from_env();
    if !holds(&dirs, root) {
        return Err(error(StatusCode::MISDIRECTED_REQUEST, RUN_FILES_ELSEWHERE));
    }
    let (path, name) = names.iter().find_map(|name| artifact_path(&dirs, root, name).map(|p| (p, name.clone()))).ok_or_else(not_kept)?;
    // The caller's Range (the web-page analysis reads one body out of the bodies file).
    let mut inner = axum::http::Request::new(Body::empty());
    if let Some(range) = headers.get(header::RANGE) {
        inner.headers_mut().insert(header::RANGE, range.clone());
    }
    let served = tower_http::services::ServeFile::new(&path)
        .try_call(inner)
        .await
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    let mut response = served.map(Body::new);
    let (media, attachment) = artifact_media(&name);
    let h = response.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(media));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    let disposition = if attachment { "attachment" } else { "inline" };
    if let Ok(value) = HeaderValue::from_str(&format!("{disposition}; filename=\"{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response.into_response())
}

#[derive(Deserialize)]
pub struct LiveSessionBody {
    analyzer_id: String,
    /// "view" or "interact"; interact is granted only on a run started with
    /// interactivity "live".
    #[serde(default)]
    mode: String,
}

/// Which runs the caller may reach here: a verified admin every account's, a
/// verified viewer none, anyone else their own.
fn scope_for<'a>(
    verified: Option<&VerifiedActor>,
    actor: &'a str,
) -> Result<workbench_es::RunScope<'a>, (StatusCode, Json<Value>)> {
    if verified.is_some_and(|v| v.role == Role::Viewer) {
        return Err(error(StatusCode::FORBIDDEN, "viewers have no live view access"));
    }
    Ok(crate::workbench_api::run_list_scope(verified, actor))
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/runs/{id}/live",
    summary = "Issue a short-lived live view token for one running sandbox child of a run (#4220): the run's owner or a verified admin; viewers have none.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: the token, its mode, and when it and the session end.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: not a live route, the run has no live video, or the child is not running.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "A viewer: no live view access.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 503, description = "This backend has no live view key configured.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create_live_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
    Json(body): Json<LiveSessionBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    let scope = scope_for(verified, &actor)?;
    if !LIVE_ROUTES.contains(&body.analyzer_id.as_str()) {
        return Err(error(StatusCode::BAD_REQUEST, format!("{} has no live view", body.analyzer_id)));
    }
    let run = workbench_es::view_run_in_scope(&state.es, &id, scope)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "workbench record not found"))?;
    let child = live_child(&run, &body.analyzer_id)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, format!("this run has no {} analysis", body.analyzer_id)))?;
    let key = live_key().ok_or_else(|| error(StatusCode::SERVICE_UNAVAILABLE, "live view is not configured on this backend"))?;
    let nonce = nonce().map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "no random source"))?;
    let now = chrono::Utc::now().timestamp();
    let payload = token_payload(&run, child, &actor, body.mode == "interact", now, &nonce)
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    let mode = payload["mode"].as_str().unwrap_or("view").to_string();
    tracing::info!(target: "live_view", run = %run.id, route = %child.analyzer_id, actor = %actor, owner = %run.owner, mode = %mode, "live view token issued");
    Ok(Json(json!({
        "token": sign_token(&payload, &key),
        "run_id": run.id,
        "analyzer_id": child.analyzer_id,
        "mode": mode,
        "interaction_allowed": child.run_options.as_ref().is_some_and(|o| o.interactivity == "live"),
        "expires_at": rfc3339(now + CONNECT_WINDOW),
        "session_ends_at": payload["sess"].as_i64().map(rfc3339).unwrap_or_default(),
    })))
}

/// Where a child's recording lives: its route's export root and file name.
pub fn recording_location(run: &WorkbenchRun, child: &WorkbenchChild) -> Option<(Root, String)> {
    let job_ok = |job: &str| !job.is_empty() && job.len() <= 128 && job.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    match child.analyzer_id.as_str() {
        WINDOWS_ROUTE if job_ok(&child.job) => Some((Root::WindowsSandboxResults, format!("{}.screen.webm", child.job))),
        LINUX_ROUTE if job_ok(&child.job) => Some((Root::SandboxResults, format!("{}.screen.webm", child.job))),
        CAPE_ROUTE if run.payload_sha256.len() == 64 && run.payload_sha256.chars().all(|c| c.is_ascii_hexdigit()) => {
            Some((Root::CapeResults, format!("{}.screen.webm", run.payload_sha256)))
        }
        _ => None,
    }
}

/// The recording's resolved path, only when its name is a plain
/// `*.screen.webm` and it resolves (symlinks followed) directly inside the
/// configured export root (`host_fs::local::contained_path`). Else None (404).
pub fn recording_path(dirs: &host_fs::Dirs, root: Root, name: &str) -> Option<std::path::PathBuf> {
    let plain = name.len() <= 160
        && name.ends_with(".screen.webm")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        && !name.starts_with('.');
    if !plain {
        return None;
    }
    host_fs::local::contained_path(dirs, root, name).ok()
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/recording/{analyzer_id}",
    summary = "Stream the screen recording of one sandbox child of a run (#4220), video/webm, single byte ranges supported.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox child: windows-sandbox, linux-sandbox or cape."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "The whole recording.", body = Vec<u8>, content_type = "video/webm"),
        (status = 206, description = "One byte range of it.", body = Vec<u8>, content_type = "video/webm"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "A viewer: no access to recordings.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in scope, no such child, or no recording.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 416, description = "The range is outside the file.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 501, description = "This backend reaches host files through a gateway, which does not stream recordings.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn recording(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
) -> Result<Response, (StatusCode, Json<Value>)> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    let scope = scope_for(verified, &actor)?;
    let run = workbench_es::view_run_in_scope(&state.es, &id, scope)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "workbench record not found"))?;
    let child = live_child(&run, &analyzer_id).ok_or_else(|| error(StatusCode::NOT_FOUND, "no such sandbox child"))?;
    let (root, name) = recording_location(&run, child).ok_or_else(|| error(StatusCode::NOT_FOUND, "no recording for this child yet"))?;
    let HostFs::Local = host_fs::host() else {
        return Err(error(StatusCode::NOT_IMPLEMENTED, "recordings are streamed only where the export directories are local"));
    };
    let path = recording_path(&host_fs::Dirs::from_env(), root, &name)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "no recording for this child"))?;
    // ServeFile streams the file (never the whole of it in memory, #4209) and
    // answers Range, If-Range and HEAD itself; the type comes from .webm.
    let mut request = axum::http::Request::new(Body::empty());
    if let Some(range) = headers.get(header::RANGE) {
        request.headers_mut().insert(header::RANGE, range.clone());
    }
    let served = tower_http::services::ServeFile::new(&path)
        .try_call(request)
        .await
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    let mut response = served.map(Body::new);
    let h = response.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Ok(value) = HeaderValue::from_str(&format!("inline; filename=\"{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::run_options::RunOptions;

    fn run_with(child_state: &str, options: RunOptions) -> WorkbenchRun {
        WorkbenchRun {
            id: format!("run_{}", "a".repeat(64)),
            payload_sha256: "b".repeat(64),
            owner: "alice".into(),
            children: vec![WorkbenchChild {
                analyzer_id: WINDOWS_ROUTE.into(),
                state: child_state.into(),
                run_options: Some(options),
                job: "windows-20261202T010101-bbbbbbbbbbbb".into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn live(interactivity: &str) -> RunOptions {
        RunOptions { live_video: true, interactivity: interactivity.into(), duration_seconds: 120, ..Default::default() }
    }

    /// #4869: without the directory a missing file is no fact about the run.
    #[test]
    fn only_a_backend_with_the_run_files_may_say_one_is_missing() {
        let (root, _) = artifact_candidates(&run_with("completed", live("none")).children[0], "sslkeys").unwrap();
        let dirs = host_fs::Dirs::empty();
        assert!(!holds(&dirs, root));
        assert!(!holds(&dirs.with_root(root, "/nonexistent/run-files"), root));
        assert!(holds(&host_fs::Dirs::empty().with_root(root, std::env::temp_dir()), root));
    }

    /// apiary-dashboard#619: a missing file says why, so "Load the recording"
    /// never just does nothing.
    #[test]
    fn a_missing_artifact_says_why() {
        let child = |route: &str, state: &str| WorkbenchChild { analyzer_id: route.into(), state: state.into(), job: "j".into(), ..Default::default() };
        let (state, text) = missing_reason(&child(LINUX_ROUTE, "completed"), "feed");
        assert_eq!(state, "not_captured");
        assert!(text.contains("Linux sandbox runs do not record a replay"), "{text}");
        assert_eq!(missing_reason(&child(LINUX_ROUTE, "running"), "stream-tcp-0123456789abcd").0, "not_captured");
        assert_eq!(missing_reason(&child(WINDOWS_ROUTE, "running"), "feed"), ("pending", "The run has not ended yet: its recorded feed (the replay) is written when it ends.".to_string()));
        let (state, text) = missing_reason(&child(WINDOWS_ROUTE, "completed"), "feed");
        assert_eq!(state, "not_captured");
        assert!(text.starts_with("This run kept no recorded feed"), "{text}");
        assert_eq!(missing_reason(&child(LINUX_ROUTE, "completed"), "pcap").0, "not_captured");
        assert!(missing_reason(&child(LINUX_ROUTE, "completed"), "webpages").1.contains("only URL runs"));
    }

    #[test]
    fn a_run_without_live_video_gets_no_token() {
        let run = run_with("running", RunOptions { live_video: false, ..Default::default() });
        let err = token_payload(&run, &run.children[0], "alice", false, 1000, "ab").unwrap_err();
        assert!(err.contains("not started with live video"), "{err}");
    }

    #[test]
    fn a_finished_child_gets_no_token() {
        let run = run_with("completed", live("automated"));
        assert!(token_payload(&run, &run.children[0], "alice", false, 1000, "ab").is_err());
    }

    #[test]
    fn interact_needs_the_live_interactivity_option() {
        let run = run_with("running", live("automated"));
        let p = token_payload(&run, &run.children[0], "alice", true, 1000, "ab").unwrap();
        assert_eq!(p["mode"], "view");
        let run = run_with("queued", live("live"));
        let p = token_payload(&run, &run.children[0], "alice", true, 1000, "ab").unwrap();
        assert_eq!(p["mode"], "interact");
        let p = token_payload(&run, &run.children[0], "alice", false, 1000, "ab").unwrap();
        assert_eq!(p["mode"], "view");
    }

    #[test]
    fn the_token_is_short_lived_and_bounded() {
        let run = run_with("running", RunOptions { duration_seconds: 600, ..live("off") });
        let p = token_payload(&run, &run.children[0], "alice", false, 1000, "ab").unwrap();
        assert_eq!(p["exp"], 1000 + CONNECT_WINDOW);
        assert_eq!(p["sess"], 1000 + 1800);
        let run = run_with("running", RunOptions { duration_seconds: 3000, ..live("off") });
        let p = token_payload(&run, &run.children[0], "alice", false, 1000, "ab").unwrap();
        assert_eq!(p["sess"], 1000 + SESSION_MAX);
        assert_eq!(p["run"], run.id);
        assert_eq!(p["route"], WINDOWS_ROUTE);
    }

    #[test]
    fn the_signature_matches_the_hosts_algorithm() {
        // Same vector as sandbox/live/tests: HMAC-SHA256 over the base64url body.
        let payload = json!({"a": 1});
        let token = sign_token(&payload, b"0123456789abcdef0123456789abcdef");
        let (body, mac) = token.split_once('.').unwrap();
        assert_eq!(body, "eyJhIjoxfQ");
        let expected = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, b"0123456789abcdef0123456789abcdef"), body.as_bytes());
        assert_eq!(mac, b64url(expected.as_ref()));
    }

    #[test]
    fn a_viewer_is_refused() {
        let actor = |role| VerifiedActor { subject: "sub".into(), username: "u".into(), role };
        let viewer = actor(Role::Viewer);
        assert_eq!(scope_for(Some(&viewer), "v").unwrap_err().0, StatusCode::FORBIDDEN);
        let admin = actor(Role::Admin);
        assert!(scope_for(Some(&admin), "a").is_ok());
        assert!(scope_for(None, "x").is_ok());
    }

    fn controlled(mode: &str) -> RunOptions {
        RunOptions { control_mode: mode.into(), extend_max_seconds: 300, ..live("live") }
    }

    #[test]
    fn control_tokens_carry_one_bounded_action() {
        let run = run_with("running", controlled("hybrid"));
        let p = control_payload(&run, &run.children[0], "alice", "extend", 120, 1000, "ab").unwrap();
        assert_eq!((p["kind"].as_str(), p["action"].as_str(), p["seconds"].as_i64()), (Some("apiary-ctl"), Some("extend"), Some(120)));
        assert!(control_payload(&run, &run.children[0], "alice", "extend", 301, 1000, "ab").is_err());
        assert!(control_payload(&run, &run.children[0], "alice", "extend", 0, 1000, "ab").is_err());
        assert!(control_payload(&run, &run.children[0], "alice", "reboot", 0, 1000, "ab").is_err());
        assert_eq!(control_payload(&run, &run.children[0], "alice", "stop", 50, 1000, "ab").unwrap()["seconds"], 0);
        let automatic = run_with("running", live("live"));
        assert!(control_payload(&automatic, &automatic.children[0], "alice", "stop", 0, 1000, "ab").unwrap_err().contains("automatic"));
        let done = run_with("completed", controlled("manual"));
        assert!(control_payload(&done, &done.children[0], "alice", "stop", 0, 1000, "ab").is_err());
        // #4370: CAPE hands control over, but its timer is its own.
        let mut cape = run_with("running", controlled("hybrid"));
        cape.children[0].analyzer_id = CAPE_ROUTE.into();
        assert!(control_payload(&cape, &cape.children[0], "alice", "take", 0, 1000, "ab").is_ok());
        assert!(control_payload(&cape, &cape.children[0], "alice", "stop", 0, 1000, "ab").unwrap_err().contains("timer"));
        assert!(control_payload(&cape, &cape.children[0], "alice", "extend", 60, 1000, "ab").unwrap_err().contains("timer"));
    }

    #[test]
    fn feed_tokens_are_read_only_and_need_live_video() {
        let run = run_with("running", controlled("manual"));
        let p = feed_payload(&run, &run.children[0], "v", 1000, "ab").unwrap();
        assert_eq!((p["kind"].as_str(), p["mode"].as_str()), (Some("apiary-feed"), Some("read")));
        let none = run_with("running", RunOptions::default());
        assert!(feed_payload(&none, &none.children[0], "v", 1000, "ab").is_err());
    }

    #[test]
    fn a_cape_child_serves_its_replay_from_the_cape_results() {
        let mut run = run_with("completed", live("off"));
        run.children[0].analyzer_id = CAPE_ROUTE.into();
        run.children[0].job = String::new();
        // No job on record: no replay to look up.
        assert!(artifact_candidates(&run.children[0], "feed").is_none());
        run.children[0].job = "cape-ce936d06fa94-20261213T010738Z".into();
        let (root, names) = artifact_candidates(&run.children[0], "feed").unwrap();
        assert_eq!((root, names), (Root::CapeResults, vec!["cape-ce936d06fa94-20261213T010738Z.feed.jsonl".to_string()]));
        let (root, names) = artifact_candidates(&run.children[0], "stream-tcp-00794da51b3a11").unwrap();
        assert_eq!((root, names), (Root::CapeResults, vec!["cape-ce936d06fa94-20261213T010738Z.stream-tcp-00794da51b3a11.jsonl".to_string()]));
        // CAPE keeps its capture by sample, not by job: not served here.
        assert!(artifact_candidates(&run.children[0], "pcap").is_none());
        assert!(artifact_candidates(&run.children[0], "shot-01").is_none());
    }

    #[test]
    fn a_cape_result_names_its_replay_job_only_for_its_own_run() {
        let result = json!({
            "recording": {"run_id": "run_b07d442901073600"},
            "replay": {"file": "cape-ce936d06fa94-20261213T010738Z.feed.jsonl", "recorded": true, "events": 1278}
        });
        assert_eq!(cape_replay_job(&result, "run_b07d442901073600").as_deref(), Some("cape-ce936d06fa94-20261213T010738Z"));
        assert_eq!(cape_replay_job(&result, "run_another"), None);
        let mut unrecorded = result.clone();
        unrecorded["replay"]["recorded"] = json!(false);
        assert_eq!(cape_replay_job(&unrecorded, "run_b07d442901073600"), None);
        let mut odd = result.clone();
        odd["replay"]["file"] = json!("../x.feed.jsonl");
        assert_eq!(cape_replay_job(&odd, "run_b07d442901073600"), None);
        odd["replay"]["file"] = json!("cape-x.webm");
        assert_eq!(cape_replay_job(&odd, "run_b07d442901073600"), None);
        assert_eq!(cape_replay_job(&json!({}), "run_b07d442901073600"), None);
    }

    #[test]
    fn artifacts_per_route_and_kind() {
        let run = run_with("completed", live("off"));
        let (root, names) = artifact_candidates(&run.children[0], "pcap").unwrap();
        assert_eq!(root, Root::WindowsSandboxResults);
        assert_eq!(names[0], "windows-20261202T010101-bbbbbbbbbbbb.guest.pcap");
        assert!(artifact_candidates(&run.children[0], "memory").is_none());
        // apiary-dashboard#612 item 26: a DOM snapshot's page screenshot.
        let (_, names) = artifact_candidates(&run.children[0], "dom-003-abcd1234").unwrap();
        assert_eq!(names, vec!["windows-20261202T010101-bbbbbbbbbbbb.dom-003-abcd1234.jpg".to_string()]);
        for odd in ["dom-03-abcd", "dom-003-", "dom-003-abcd12345", "dom-003-ab/cd", "dom-003-ab.cd"] {
            assert!(artifact_candidates(&run.children[0], odd).is_none(), "{odd}");
        }
        let mut bad = run.children[0].clone();
        bad.job = "../x".into();
        assert!(artifact_candidates(&bad, "pcap").is_none());
        // #4338 addendum 2: the replay and web-page files, by strict names only.
        let child = &run.children[0];
        let job = child.job.clone();
        assert_eq!(artifact_candidates(child, "feed").unwrap().1, vec![format!("{job}.feed.jsonl")]);
        assert_eq!(artifact_candidates(child, "webpages").unwrap().1, vec![format!("{job}.webpages.jsonl")]);
        assert_eq!(artifact_candidates(child, "bodies").unwrap().1, vec![format!("{job}.bodies.bin")]);
        assert_eq!(artifact_candidates(child, "stream-tcp-0123456789abcd").unwrap().1, vec![format!("{job}.stream-tcp-0123456789abcd.jsonl")]);
        assert_eq!(artifact_candidates(child, "shot-07").unwrap().1, vec![format!("{job}.shot-07.png")]);
        for bad_kind in ["stream-tcp-0123", "stream-icmp-0123456789abcd", "stream-tcp-0123456789ABCD", "stream-tcp-../../etc/pa", "shot-7", "shot-1x", "shot-007"] {
            assert!(artifact_candidates(child, bad_kind).is_none(), "{bad_kind}");
        }
        assert_eq!(artifact_media("j.feed.jsonl"), ("application/x-ndjson", false));
        assert_eq!(artifact_media("j.shot-01.png"), ("image/png", false));
        assert_eq!(artifact_media("j.dom-001-abcd1234.jpg"), ("image/jpeg", false));
        assert!(artifact_media("j.pcap").1);
        let dirs = host_fs::Dirs::empty();
        assert!(artifact_path(&dirs, Root::WindowsSandboxResults, "../a.pcap").is_none());
        assert!(artifact_path(&dirs, Root::WindowsSandboxResults, "a.json").is_none());
    }

    #[test]
    fn recording_locations_per_route() {
        let mut run = run_with("completed", live("off"));
        let (root, name) = recording_location(&run, &run.children[0]).unwrap();
        assert_eq!(root, Root::WindowsSandboxResults);
        assert_eq!(name, "windows-20261202T010101-bbbbbbbbbbbb.screen.webm");
        run.children[0].job = "../etc/passwd".into();
        assert!(recording_location(&run, &run.children[0]).is_none());
        run.children[0].analyzer_id = CAPE_ROUTE.into();
        assert_eq!(recording_location(&run, &run.children[0]).unwrap().1, format!("{}.screen.webm", "b".repeat(64)));
        run.children[0].analyzer_id = "ghidra".into();
        assert!(recording_location(&run, &run.children[0]).is_none());
    }

    #[tokio::test]
    async fn the_player_gets_byte_ranges_without_a_whole_read() {
        let dir = std::env::temp_dir().join(format!("live-view-range-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("job-2.screen.webm");
        std::fs::write(&file, vec![7u8; 1000]).unwrap();
        let mut request = axum::http::Request::new(Body::empty());
        request.headers_mut().insert(header::RANGE, HeaderValue::from_static("bytes=100-199"));
        let response = tower_http::services::ServeFile::new(&file).try_call(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes 100-199/1000");
        assert_eq!(response.headers()[header::CONTENT_TYPE], "video/webm");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_recording_path_stays_inside_its_root() {
        let dir = std::env::temp_dir().join(format!("live-view-rec-{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!("live-view-out-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(dir.join("job-1.screen.webm"), b"x").unwrap();
        std::fs::write(outside.join("secret.screen.webm"), b"x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.join("secret.screen.webm"), dir.join("link.screen.webm")).unwrap();
        let dirs = host_fs::Dirs::empty().with_root(Root::WindowsSandboxResults, &dir);
        assert!(recording_path(&dirs, Root::WindowsSandboxResults, "job-1.screen.webm").is_some());
        assert!(recording_path(&dirs, Root::WindowsSandboxResults, "link.screen.webm").is_none());
        assert!(recording_path(&dirs, Root::WindowsSandboxResults, "../job-1.screen.webm").is_none());
        assert!(recording_path(&dirs, Root::WindowsSandboxResults, "job-1.json").is_none());
        assert!(recording_path(&dirs, Root::WindowsSandboxResults, "missing.screen.webm").is_none());
        assert!(recording_path(&dirs, Root::CapeResults, "job-1.screen.webm").is_none());
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

}
