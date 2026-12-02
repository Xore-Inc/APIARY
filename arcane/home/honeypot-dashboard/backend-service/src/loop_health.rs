//! #3719: write-success health for worker loops.
//!
//! The container HEALTHCHECK curls /livez, which used to answer 200 for as
//! long as the HTTP stack was up. A worker loop whose job is to write files
//! (ip-enrichment) could therefore fail to open or write a single output and
//! stay `(healthy)` for days: it happened twice, the second time for five
//! days of enriched sensor data. This registry gives such a loop a way to
//! say "I cannot do my job", and /livez folds it in (503 plus the reason).
//!
//! Only local facts are held here, so /livez stays dependency-free (#3317):
//! no Elasticsearch, no disk access at probe time, just a few atomics read
//! under a short lock.
//!
//! A loop is unhealthy when
//! - it recorded a fatal reason (a directory it needs is not writable and it
//!   is retrying), or
//! - any source's output is not open, or
//! - any source has had output waiting to be written for longer than
//!   `stale_after` without one successful write. Silence is not failure: a
//!   sensor with no traffic has nothing waiting, so a quiet fleet stays
//!   healthy. Output *waiting* and unwritten is what a broken write path
//!   looks like.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Seconds since the epoch; 0 only if the clock is before 1970.
pub fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// One output of a loop (one sensor's enriched file).
pub struct SourceHealth {
    name: String,
    open: AtomicBool,
    /// Unix seconds since which there has been output to write and no
    /// successful write; 0 = nothing waiting.
    waiting_since: AtomicI64,
    last_ok: AtomicI64,
}

impl SourceHealth {
    /// A standalone handle (not in any registry), for code paths and tests
    /// that have no loop.
    pub fn detached(name: &str) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            open: AtomicBool::new(false),
            waiting_since: AtomicI64::new(0),
            last_ok: AtomicI64::new(0),
        })
    }

    pub fn set_open(&self, open: bool) {
        self.open.store(open, Ordering::Relaxed);
    }

    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::Relaxed)
    }

    /// Output is waiting to be written (and the write has not succeeded yet).
    /// Keeps the earliest time, so repeated failing ticks do not reset it.
    pub fn output_waiting(&self, now: i64) {
        let _ = self.waiting_since.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed);
    }

    /// The batch (and its offset) was durably written.
    pub fn write_succeeded(&self, now: i64) {
        self.waiting_since.store(0, Ordering::Relaxed);
        self.last_ok.store(now, Ordering::Relaxed);
    }

    fn problem(&self, now: i64, stale_after: Duration) -> Option<String> {
        if !self.is_open() {
            return Some(format!("{}: output file is not open", self.name));
        }
        let since = self.waiting_since.load(Ordering::Relaxed);
        if since > 0 && now - since > stale_after.as_secs() as i64 {
            return Some(format!(
                "{}: output has been waiting {}s with no successful write (limit {}s)",
                self.name,
                now - since,
                stale_after.as_secs()
            ));
        }
        None
    }
}

/// One worker loop's health.
pub struct LoopHealth {
    name: String,
    stale_after: Duration,
    sources: Mutex<Vec<Arc<SourceHealth>>>,
    fatal: Mutex<Option<String>>,
}

impl LoopHealth {
    fn new(name: &str, stale_after: Duration) -> Self {
        Self { name: name.to_string(), stale_after, sources: Mutex::new(Vec::new()), fatal: Mutex::new(None) }
    }

    /// A loop handle that is in no registry (tests, and code with no /livez).
    pub fn detached(name: &str) -> Self {
        Self::new(name, Duration::from_secs(300))
    }

    /// Registers one output. It starts not-open: a source that never manages
    /// to open its file is exactly the failure this exists for.
    pub fn source(&self, name: &str) -> Arc<SourceHealth> {
        let source = SourceHealth::detached(name);
        self.sources.lock().unwrap_or_else(|e| e.into_inner()).push(source.clone());
        source
    }

    /// The loop cannot run at all right now (and says why until it can).
    pub fn fail(&self, reason: &str) {
        *self.fatal.lock().unwrap_or_else(|e| e.into_inner()) = Some(reason.to_string());
    }

    pub fn clear_fail(&self) {
        *self.fatal.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Everything wrong with this loop at `now`; empty = healthy.
    pub fn problems(&self, now: i64) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(reason) = self.fatal.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            out.push(reason);
        }
        for source in self.sources.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            if let Some(problem) = source.problem(now, self.stale_after) {
                out.push(problem);
            }
        }
        out.into_iter().map(|p| format!("{}: {p}", self.name)).collect()
    }
}

/// The set of loops that opt in to the /livez verdict.
#[derive(Default)]
struct Registry {
    loops: Mutex<Vec<Arc<LoopHealth>>>,
}

impl Registry {
    fn register(&self, name: &str, stale_after: Duration) -> Arc<LoopHealth> {
        let health = Arc::new(LoopHealth::new(name, stale_after));
        self.loops.lock().unwrap_or_else(|e| e.into_inner()).push(health.clone());
        health
    }

    fn problems(&self, now: i64) -> Vec<String> {
        self.loops.lock().unwrap_or_else(|e| e.into_inner()).iter().flat_map(|l| l.problems(now)).collect()
    }
}

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(Registry::default)
}

/// Registers a loop for the /livez verdict. A loop that is never registered
/// (every loop except the ones that opt in) cannot make /livez fail.
pub fn register(name: &str, stale_after: Duration) -> Arc<LoopHealth> {
    registry().register(name, stale_after)
}

/// Every problem of every registered loop; empty = nothing to report.
pub fn unhealthy_reasons() -> Vec<String> {
    registry().problems(now_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(300);

    #[test]
    fn a_source_that_never_opened_is_unhealthy() {
        let l = LoopHealth::new("ip-enrichment", LIMIT);
        let _s = l.source("cowrie");
        let p = l.problems(1_000);
        assert_eq!(p.len(), 1);
        assert!(p[0].contains("cowrie") && p[0].contains("not open"), "{p:?}");
    }

    #[test]
    fn all_sources_open_and_nothing_waiting_is_healthy_however_quiet() {
        let l = LoopHealth::new("ip-enrichment", LIMIT);
        let s = l.source("cowrie");
        s.set_open(true);
        assert!(l.problems(1_000).is_empty());
        // A day of silence is not a failure: nothing was waiting.
        assert!(l.problems(1_000 + 86_400).is_empty());
    }

    #[test]
    fn output_waiting_past_the_limit_without_a_write_is_unhealthy() {
        let l = LoopHealth::new("ip-enrichment", LIMIT);
        let s = l.source("cowrie");
        s.set_open(true);
        s.output_waiting(1_000);
        assert!(l.problems(1_000 + 299).is_empty(), "inside the limit");
        let p = l.problems(1_000 + 301);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("no successful write"), "{p:?}");
    }

    #[test]
    fn repeated_failing_ticks_do_not_reset_the_clock() {
        let l = LoopHealth::new("ip-enrichment", LIMIT);
        let s = l.source("cowrie");
        s.set_open(true);
        s.output_waiting(1_000);
        s.output_waiting(1_250); // the same batch failed again
        assert_eq!(l.problems(1_000 + 301).len(), 1, "measured from the first failure");
    }

    #[test]
    fn a_successful_write_clears_the_wait() {
        let l = LoopHealth::new("ip-enrichment", LIMIT);
        let s = l.source("cowrie");
        s.set_open(true);
        s.output_waiting(1_000);
        s.write_succeeded(1_100);
        assert!(l.problems(1_000 + 10_000).is_empty());
    }

    #[test]
    fn one_broken_source_is_enough_and_is_named() {
        let l = LoopHealth::new("ip-enrichment", LIMIT);
        let good = l.source("cowrie");
        good.set_open(true);
        let bad = l.source("dionaea");
        bad.set_open(true);
        bad.output_waiting(1_000);
        let p = l.problems(2_000);
        assert_eq!(p.len(), 1);
        assert!(p[0].contains("dionaea") && !p[0].contains("cowrie"), "{p:?}");
    }

    #[test]
    fn a_fatal_reason_is_reported_until_cleared() {
        let l = LoopHealth::new("ip-enrichment", LIMIT);
        l.fail("OUT_DIR /logs/enriched is not writable: Permission denied");
        let p = l.problems(1_000);
        assert_eq!(p.len(), 1);
        assert!(p[0].starts_with("ip-enrichment: ") && p[0].contains("not writable"), "{p:?}");
        l.clear_fail();
        assert!(l.problems(1_000).is_empty());
    }

    #[test]
    fn the_registry_aggregates_registered_loops_only() {
        let r = Registry::default();
        assert!(r.problems(1_000).is_empty(), "no loop registered, nothing to report");
        let l = r.register("ip-enrichment", LIMIT);
        let s = l.source("only-source");
        assert_eq!(r.problems(1_000).len(), 1, "not open yet");
        s.set_open(true);
        assert!(r.problems(1_000).is_empty());
    }
}
