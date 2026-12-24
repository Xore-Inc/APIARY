//! Per-account limits on the work one caller can queue: a sliding window per
//! kind of request, and a share of the Ghidra queue, which one worker drains
//! serially. The limits sit well above what a day of real use has needed. They
//! are held in memory: a restart starts counting afresh, and the queues' own
//! global caps stay in force.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// The window each account's requests are counted over.
pub const WINDOW: Duration = Duration::from_secs(600);
/// Requests of one kind an account may make in `WINDOW`.
pub const PER_WINDOW: usize = 30;
/// Ghidra analyses one account may have waiting at once.
pub const GHIDRA_WAITING_PER_CALLER: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Run,
    SandboxSubmit,
    GhidraSubmit,
    GithubSubmit,
}

impl Kind {
    fn what(self) -> &'static str {
        match self {
            Kind::Run => "analysis runs",
            Kind::SandboxSubmit => "sandbox submissions",
            Kind::GhidraSubmit => "Ghidra submissions",
            Kind::GithubSubmit => "publication requests",
        }
    }
}

/// The account a request is counted against. The trust layer rewrites this
/// header from the verified assertion, so a client cannot pick it.
pub fn caller(headers: &HeaderMap) -> String {
    headers
        .get(crate::trust::ACTOR_USERNAME_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("unidentified")
        .to_string()
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Default)]
struct Windows {
    book: Mutex<HashMap<(Kind, String), VecDeque<Instant>>>,
}

/// One counted request, so it can be given back if it started nothing.
#[derive(Debug)]
pub struct Slot {
    kind: Kind,
    caller: String,
    at: Instant,
}

/// The account is at its limit until `retry_after` has passed.
#[derive(Debug, PartialEq, Eq)]
pub struct Limited {
    pub kind: Kind,
    pub retry_after: Duration,
}

impl Limited {
    fn seconds(&self) -> u64 {
        self.retry_after.as_secs() + u64::from(self.retry_after.subsec_nanos() > 0)
    }

    pub fn message(&self) -> String {
        format!(
            "limit reached: at most {PER_WINDOW} {} in {} minutes per account; try again in {} seconds",
            self.kind.what(),
            WINDOW.as_secs() / 60,
            self.seconds()
        )
    }
}

impl IntoResponse for Limited {
    fn into_response(self) -> Response {
        let body = Json(json!({"error": self.message(), "retry_after_seconds": self.seconds()}));
        (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, HeaderValue::from(self.seconds()))], body).into_response()
    }
}

/// What a route with a per-account limit answers when it does nothing: its own
/// refusal, or the limit's.
#[derive(Debug)]
pub enum Refusal {
    Answer(StatusCode, Json<serde_json::Value>),
    Limited(Limited),
}

impl From<(StatusCode, Json<serde_json::Value>)> for Refusal {
    fn from((status, body): (StatusCode, Json<serde_json::Value>)) -> Self {
        Refusal::Answer(status, body)
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Refusal::Answer(status, body) => (status, body).into_response(),
            Refusal::Limited(limited) => limited.into_response(),
        }
    }
}

impl Windows {
    fn take(&self, kind: Kind, caller: &str, now: Instant) -> Result<Slot, Limited> {
        let mut book = locked(&self.book);
        // An account with nothing left in the window is forgotten.
        book.retain(|_, entries| entries.back().is_some_and(|at| now.duration_since(*at) < WINDOW));
        let entries = book.entry((kind, caller.to_string())).or_default();
        while entries.front().is_some_and(|at| now.duration_since(*at) >= WINDOW) {
            entries.pop_front();
        }
        if entries.len() >= PER_WINDOW {
            let oldest = entries.front().copied().unwrap_or(now);
            return Err(Limited { kind, retry_after: WINDOW.saturating_sub(now.duration_since(oldest)) });
        }
        entries.push_back(now);
        Ok(Slot { kind, caller: caller.to_string(), at: now })
    }

    fn give_back(&self, slot: Slot) {
        if let Some(entries) = locked(&self.book).get_mut(&(slot.kind, slot.caller)) {
            if let Some(index) = entries.iter().rposition(|at| *at == slot.at) {
                entries.remove(index);
            }
        }
    }
}

fn windows() -> &'static Windows {
    static WINDOWS: OnceLock<Windows> = OnceLock::new();
    WINDOWS.get_or_init(Windows::default)
}

/// Counts one request against the account.
pub fn take(kind: Kind, caller: &str) -> Result<Slot, Limited> {
    windows().take(kind, caller, Instant::now())
}

/// Uncounts a request that started nothing.
pub fn give_back(slot: Slot) {
    windows().give_back(slot)
}

/// Which waiting Ghidra requests belong to which account.
#[derive(Default)]
pub struct Share {
    held: Mutex<HashMap<String, HashSet<String>>>,
}

/// Why a Ghidra request was not queued.
#[derive(Debug, PartialEq, Eq)]
pub enum ShareError {
    /// The account has its whole share of the queue waiting.
    Full,
    /// The request itself could not be written.
    Queue(String),
}

impl std::fmt::Display for ShareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShareError::Full => write!(
                f,
                "limit reached: {GHIDRA_WAITING_PER_CALLER} Ghidra analyses of this account are already waiting; \
                 try again when one of them has been picked up"
            ),
            ShareError::Queue(reason) => f.write_str(reason),
        }
    }
}

impl Share {
    /// Runs `queue` for `hash` unless the account already has its share
    /// waiting. `waiting` is the hashes the spool holds now; a request the
    /// worker has picked up no longer counts, and asking again for one that is
    /// still waiting is not a second request.
    pub fn queue(
        &self,
        caller: &str,
        hash: &str,
        waiting: &HashSet<String>,
        queue: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), ShareError> {
        let mut held = locked(&self.held);
        for hashes in held.values_mut() {
            hashes.retain(|hash| waiting.contains(hash));
        }
        held.retain(|_, hashes| !hashes.is_empty());
        let mine = held.get(caller);
        if !waiting.contains(hash) && mine.is_some_and(|mine| mine.len() >= GHIDRA_WAITING_PER_CALLER) {
            return Err(ShareError::Full);
        }
        let new = !waiting.contains(hash);
        queue().map_err(ShareError::Queue)?;
        if new {
            held.entry(caller.to_string()).or_default().insert(hash.to_string());
        }
        Ok(())
    }
}

/// `Share::queue` on the Ghidra request spool.
pub fn queue_ghidra(caller: &str, hash: &str, queue: impl FnOnce() -> Result<(), String>) -> Result<(), ShareError> {
    static SHARE: OnceLock<Share> = OnceLock::new();
    let filter = crate::host_fs::ListFilter::files_with_suffix(".request");
    let waiting: HashSet<String> = crate::host_fs::host()
        .list(crate::host_fs::Root::GhidraRequests, &filter)
        .map_err(|error| {
            tracing::warn!(%error, "the Ghidra request spool could not be listed");
            ShareError::Queue("the Ghidra request spool is unavailable".into())
        })?
        .into_iter()
        .filter_map(|entry| entry.name.strip_suffix(".request").map(str::to_string))
        .collect();
    SHARE.get_or_init(Share::default).queue(caller, hash, &waiting, queue)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_window_refuses_and_says_when_it_opens_again() {
        let windows = Windows::default();
        let start = Instant::now();
        for i in 0..PER_WINDOW {
            windows.take(Kind::Run, "alice", start + Duration::from_secs(i as u64)).expect("within the limit");
        }
        let refused = windows.take(Kind::Run, "alice", start + Duration::from_secs(100)).unwrap_err();
        assert_eq!(refused.retry_after, WINDOW - Duration::from_secs(100));
        assert!(refused.message().contains("try again in 500 seconds"), "{}", refused.message());
        // Another account, and another kind of request, are counted apart.
        windows.take(Kind::Run, "bob", start + Duration::from_secs(100)).expect("own window");
        windows.take(Kind::GhidraSubmit, "alice", start + Duration::from_secs(100)).expect("own window");
        windows.take(Kind::Run, "alice", start + WINDOW).expect("the first one has left the window");
    }

    #[test]
    fn a_request_that_started_nothing_is_given_back() {
        let windows = Windows::default();
        let now = Instant::now();
        for _ in 0..PER_WINDOW * 3 {
            let slot = windows.take(Kind::Run, "alice", now).expect("given back each time");
            windows.give_back(slot);
        }
        for _ in 0..PER_WINDOW {
            windows.take(Kind::Run, "alice", now).expect("a whole window is free");
        }
        assert!(windows.take(Kind::Run, "alice", now).is_err());
    }

    #[test]
    fn a_refusal_is_a_429_with_retry_after() {
        let response = Limited { kind: Kind::Run, retry_after: Duration::from_millis(61_500) }.into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "62");
    }

    #[test]
    fn one_account_cannot_take_the_whole_ghidra_queue() {
        let share = Share::default();
        let mut waiting = HashSet::new();
        for i in 0..GHIDRA_WAITING_PER_CALLER {
            let hash = format!("{i:064}");
            share.queue("alice", &hash, &waiting, || Ok(())).expect("within the share");
            waiting.insert(hash);
        }
        let more = "a".repeat(64);
        assert_eq!(share.queue("alice", &more, &waiting, || panic!("must not be written")), Err(ShareError::Full));
        // Asking again for one that waits is not a second request, and another
        // account still gets in.
        share.queue("alice", &format!("{:064}", 0), &waiting, || Ok(())).expect("already waiting");
        share.queue("bob", &more, &waiting, || Ok(())).expect("own share");
        // The worker picks one up: the account has room again.
        waiting.remove(&format!("{:064}", 0));
        share.queue("alice", &"b".repeat(64), &waiting, || Ok(())).expect("room again");
    }

    #[test]
    fn a_request_that_could_not_be_written_takes_no_share() {
        let share = Share::default();
        let none = HashSet::new();
        for _ in 0..GHIDRA_WAITING_PER_CALLER * 2 {
            let failed = share.queue("alice", &"a".repeat(64), &none, || Err("spool is full".into()));
            assert_eq!(failed, Err(ShareError::Queue("spool is full".into())));
        }
        assert!(locked(&share.held).get("alice").is_none());
    }
}
