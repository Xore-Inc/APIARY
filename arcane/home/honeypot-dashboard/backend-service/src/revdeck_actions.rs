//! Interactive Rev·Deck (APIARY #4338 part C): an analyst steers a finished
//! or running Rev·Deck run from the dashboard -- asks a follow-up question,
//! approves or skips a recommended next step, lets it continue automatically,
//! asks for the verdict, stops it, or changes the follow-up mode
//! (auto / manual / hybrid) and budget.
//!
//! Same trust boundary as Ghidra submission: the backend never talks to
//! Rev·Deck or the GPU queue. It validates the action and drops a
//! `{sha}.revdeck-action-<id>` marker with the action as its JSON body into
//! the Ghidra request spool; the host-side worker (ghidra-worker.py,
//! drain_revdeck_actions) re-validates it, appends it to the run's action
//! inbox and queues the turn. Administrators only: an action spends GPU time
//! and writes into a shared analysis record.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::host_fs::{host, Root};
use crate::trust::{Role, VerifiedActor};

pub const ACTIONS: &[&str] = &["ask", "approve", "skip", "continue", "finish", "stop", "mode", "budget"];
pub const MODES: &[&str] = &["auto", "manual", "hybrid"];
pub const QUESTION_CHARS: usize = 2000;
/// The budget keys the worker accepts (it clamps the values to its own caps).
pub const BUDGET_KEYS: &[&str] = &["turns", "seconds", "tokens_estimated", "step_budget"];
const RATE_LIMIT: usize = 30;
const RATE_WINDOW: Duration = Duration::from_secs(60);

#[derive(Deserialize, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct ActionBody {
    pub action: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub step_key: Option<String>,
    /// The pending step as the dashboard was shown it ({tool, function?, args?});
    /// the worker derives the step key from it.
    #[serde(default)]
    pub step: Option<Map<String, Value>>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub budget: Option<Map<String, Value>>,
}

fn error(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error": message.into()})))
}

/// The marker body for one action, or why it is refused. Pure: the handler
/// adds the spool write around it.
pub fn action_body(sha: &str, body: &ActionBody, actor: &str, at: &str) -> Result<Value, String> {
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err("invalid sample hash".into());
    }
    if !ACTIONS.contains(&body.action.as_str()) {
        return Err(format!("unknown action (one of {})", ACTIONS.join(", ")));
    }
    let target = body.target.as_deref().unwrap_or("embedded");
    if target != "embedded" && target != "standalone" {
        return Err("target is embedded or standalone".into());
    }
    let mut out = json!({"action": body.action, "target": target, "actor": actor, "at": at});
    match body.action.as_str() {
        "ask" => {
            let text = body.text.as_deref().unwrap_or("").trim();
            if text.is_empty() {
                return Err("a question needs text".into());
            }
            if text.chars().count() > QUESTION_CHARS {
                return Err(format!("a question is at most {QUESTION_CHARS} characters"));
            }
            out["text"] = json!(text);
        }
        "approve" | "skip" => {
            if let Some(step) = &body.step {
                let tool_ok = step.get("tool").and_then(Value::as_str).is_some_and(|t| !t.is_empty() && t.len() <= 200);
                if !tool_ok || Value::Object(step.clone()).to_string().len() > 4000 {
                    return Err("step needs a tool name and must stay small".into());
                }
                let mut clean = Map::new();
                for key in ["tool", "function", "args"] {
                    if let Some(v) = step.get(key) {
                        clean.insert(key.to_string(), v.clone());
                    }
                }
                out["step"] = Value::Object(clean);
            } else {
                let key = body.step_key.as_deref().unwrap_or("");
                if key.is_empty() || key.len() > 2000 {
                    return Err("approve and skip name a pending step (step, or step_key)".into());
                }
                out["step_key"] = json!(key);
            }
        }
        "mode" => {
            let mode = body.mode.as_deref().unwrap_or("");
            if !MODES.contains(&mode) {
                return Err(format!("mode is one of {}", MODES.join(", ")));
            }
            out["mode"] = json!(mode);
        }
        "budget" => {
            let budget = body.budget.clone().unwrap_or_default();
            let mut clean = Map::new();
            for (key, value) in budget {
                if !BUDGET_KEYS.contains(&key.as_str()) {
                    return Err(format!("unknown budget key {key} (one of {})", BUDGET_KEYS.join(", ")));
                }
                let n = value.as_i64().ok_or_else(|| format!("budget {key} must be a whole number"))?;
                clean.insert(key, json!(n));
            }
            if clean.is_empty() {
                return Err("a budget action sets at least one of turns, seconds, tokens_estimated, step_budget".into());
            }
            out["budget"] = Value::Object(clean);
        }
        _ => {}
    }
    Ok(out)
}

fn rate_book() -> &'static Mutex<HashMap<String, VecDeque<Instant>>> {
    static BOOK: std::sync::OnceLock<Mutex<HashMap<String, VecDeque<Instant>>>> = std::sync::OnceLock::new();
    BOOK.get_or_init(|| Mutex::new(HashMap::new()))
}

fn take_rate(actor: &str, now: Instant) -> bool {
    let mut book = rate_book().lock().unwrap_or_else(|p| p.into_inner());
    let entries = book.entry(actor.to_string()).or_default();
    while entries.front().is_some_and(|t| now.duration_since(*t) > RATE_WINDOW) {
        entries.pop_front();
    }
    if entries.len() >= RATE_LIMIT {
        return false;
    }
    entries.push_back(now);
    true
}

#[utoipa::path(
    post,
    path = "/api/v1/revdeck/{sha}/actions",
    summary = "Steer a Rev·Deck run: ask, approve or skip a step, continue, finish, stop, mode, budget.",
    params(
        ("sha" = String, Path, description = "SHA-256 of the analysed sample."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    request_body(content = inline(serde_json::Value), description = "{action, target?, text?, step_key?, mode?, budget?}; see the module doc."),
    responses(
        (status = 200, description = "Queued for the analysis worker.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Not a valid action.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not a verified administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 429, description = "Action rate limit reached.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 503, description = "The Ghidra request spool is not configured or not reachable.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "The Json<T> extractor refused the body (unknown field or wrong type) before the handler ran.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn post_action(
    Path(sha): Path<String>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Json(body): Json<ActionBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    match verified.as_ref().map(|Extension(v)| v) {
        Some(v) if v.role == Role::Admin && v.username == actor => {}
        Some(_) => return Err(error(StatusCode::FORBIDDEN, "steering Rev·Deck is for administrators only")),
        None => return Err(error(StatusCode::FORBIDDEN, "steering Rev·Deck needs a verified administrator (actor assertion)")),
    }
    let sha = sha.to_lowercase();
    let at = chrono::Utc::now().to_rfc3339();
    let marker = action_body(&sha, &body, &actor, &at).map_err(|e| error(StatusCode::BAD_REQUEST, e))?;
    if !take_rate(&actor, Instant::now()) {
        return Err(error(StatusCode::TOO_MANY_REQUESTS, format!("at most {RATE_LIMIT} Rev·Deck actions per minute")));
    }
    let fs = host();
    if !fs.configured(Root::GhidraRequests) {
        return Err(error(StatusCode::SERVICE_UNAVAILABLE, "the Ghidra request spool is not configured"));
    }
    let mut nonce = [0u8; 4];
    rand::rng().fill_bytes(&mut nonce);
    let id = format!("{}{}", chrono::Utc::now().timestamp_millis(), nonce.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let name = format!("{sha}.revdeck-action-{id}");
    fs.create_new_with(Root::GhidraRequests, &name, marker.to_string().as_bytes())
        .map_err(|e| error(StatusCode::SERVICE_UNAVAILABLE, format!("request spool unavailable: {e}")))?;
    Ok(Json(json!({"queued": true, "action": body.action, "marker": name})))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "ca076102fad87da50fd422d479fd2c8f0ed5ec8466b6d4282a36c99b236b7354";

    fn body(action: &str) -> ActionBody {
        ActionBody { action: action.into(), ..Default::default() }
    }

    #[test]
    fn a_question_is_trimmed_and_capped() {
        let mut b = body("ask");
        b.text = Some("  where is the kill switch?  ".into());
        let out = action_body(SHA, &b, "alice", "t").unwrap();
        assert_eq!(out["text"], "where is the kill switch?");
        assert_eq!(out["target"], "embedded");
        b.text = Some("x".repeat(QUESTION_CHARS + 1));
        assert!(action_body(SHA, &b, "alice", "t").is_err());
        b.text = Some("   ".into());
        assert!(action_body(SHA, &b, "alice", "t").is_err());
    }

    #[test]
    fn unknown_actions_hashes_modes_and_budget_keys_are_refused() {
        assert!(action_body(SHA, &body("rm"), "a", "t").is_err());
        assert!(action_body("ABC", &body("stop"), "a", "t").is_err());
        assert!(action_body(&SHA.to_uppercase(), &body("stop"), "a", "t").is_err());
        let mut m = body("mode");
        m.mode = Some("yolo".into());
        assert!(action_body(SHA, &m, "a", "t").is_err());
        m.mode = Some("manual".into());
        assert_eq!(action_body(SHA, &m, "a", "t").unwrap()["mode"], "manual");
        let mut b = body("budget");
        b.budget = Some(serde_json::from_str(r#"{"turns": 8}"#).unwrap());
        assert_eq!(action_body(SHA, &b, "a", "t").unwrap()["budget"]["turns"], 8);
        b.budget = Some(serde_json::from_str(r#"{"gpu": 1}"#).unwrap());
        assert!(action_body(SHA, &b, "a", "t").is_err());
        b.budget = Some(serde_json::from_str(r#"{"turns": "lots"}"#).unwrap());
        assert!(action_body(SHA, &b, "a", "t").is_err());
    }

    #[test]
    fn approve_and_skip_name_a_step() {
        let mut b = body("approve");
        assert!(action_body(SHA, &b, "a", "t").is_err());
        b.step_key = Some("decompile_function|0x10001016|{}".into());
        assert_eq!(action_body(SHA, &b, "a", "t").unwrap()["step_key"], "decompile_function|0x10001016|{}");
        let mut s = body("skip");
        s.step = Some(serde_json::from_str(r#"{"tool": "get_xrefs", "function": "0x100010ab", "why": "dropped", "args": {}}"#).unwrap());
        let out = action_body(SHA, &s, "a", "t").unwrap();
        assert_eq!(out["step"]["tool"], "get_xrefs");
        assert!(out["step"].get("why").is_none(), "only tool/function/args are passed on");
        s.step = Some(serde_json::from_str(r#"{"function": "x"}"#).unwrap());
        assert!(action_body(SHA, &s, "a", "t").is_err());
    }

    #[test]
    fn the_rate_limit_counts_per_actor() {
        let now = Instant::now();
        for _ in 0..RATE_LIMIT {
            assert!(take_rate("rate-test-actor", now));
        }
        assert!(!take_rate("rate-test-actor", now));
        assert!(take_rate("someone-else", now));
    }
}
