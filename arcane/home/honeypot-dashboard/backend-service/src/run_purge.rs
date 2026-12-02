//! Narrow artifact purge for run retention (APIARY #4102, phase 1).
//!
//! The backend never deletes host files itself. When a run expires it asks the
//! host for one thing: remove the export files of one Linux sandbox job. The
//! request is a `<job>.purge` marker written into the sandbox request spool.
//! This module is the first of the two checks: the marker name must carry a
//! Linux job id of the shape run-linux-sample.sh names, and the body must say
//! the same job. The host watcher repeats both checks and deletes only that
//! job's own `<job>.*` export files.

//!
//! #4226: version 2 covers every analyzer of a run. One `<run_id>.purge`
//! marker (same spool, same watcher) lists the run's artifacts by type: the
//! Linux and Windows sandbox jobs (exports, PCAPs, recordings, screenshots,
//! logs, browser downloads), CAPE results (and the CAPE task), the Ghidra,
//! Rev·Deck and statictools results of the run's sample, and the run's
//! tools-collection files. The host (sandbox/honeypot-sandbox-purge.py)
//! re-checks every entry's shape, removes only the known paths for it, and
//! writes a receipt that says what was removed and that nothing remains. The
//! retention sweep deletes the run's search-index documents and the run only
//! after that receipt verifies. With `dry_run` the host only lists.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const PURGE_SUFFIX: &str = ".purge";
const PURGE_KIND: &str = "purge-run-artifacts";
/// The receipt the host writes beside the Linux sandbox exports.
pub const RECEIPT_PREFIX: &str = "purge-";
pub const RECEIPT_SUFFIX: &str = ".receipt";
/// Most artifacts one run's marker lists.
pub const MAX_ARTIFACTS: usize = 64;

/// One artifact of a run, by type (#4226).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Artifact {
    LinuxJob { job: String },
    WindowsJob { job: String },
    CapeResult { sha256: String },
    GhidraResult { sha256: String },
    RevdeckResult { sha256: String },
    StatictoolsResult { sha256: String },
    Tool { sha256: String },
}

/// A Windows sandbox job id: `windows-<YYYYMMDDTHHMMSS>-<12 hex>`.
pub fn is_windows_job_id(job: &str) -> bool {
    let Some(rest) = job.strip_prefix("windows-") else { return false };
    let Some((stamp, hash)) = rest.split_once('-') else { return false };
    let stamp_ok = stamp.len() == 15
        && stamp.bytes().enumerate().all(|(i, b)| if i == 8 { b == b'T' } else { b.is_ascii_digit() });
    let hash_ok = hash.len() == 12 && hash.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    stamp_ok && hash_ok
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Artifact {
    pub fn check(&self) -> Result<(), String> {
        let ok = match self {
            Artifact::LinuxJob { job } => is_linux_job_id(job),
            Artifact::WindowsJob { job } => is_windows_job_id(job),
            Artifact::CapeResult { sha256 }
            | Artifact::GhidraResult { sha256 }
            | Artifact::RevdeckResult { sha256 }
            | Artifact::StatictoolsResult { sha256 }
            | Artifact::Tool { sha256 } => is_sha256(sha256),
        };
        if ok { Ok(()) } else { Err(format!("artifact {self:?} does not have its shape")) }
    }
}

/// The marker body for a whole run (version 2).
pub fn run_purge_body(run_id: &str, artifacts: &[Artifact], dry_run: bool) -> String {
    json!({"version": 2, "kind": PURGE_KIND, "run_id": run_id, "dry_run": dry_run, "artifacts": artifacts}).to_string()
}

/// The receipt file name for a run.
pub fn receipt_name(run_id: &str) -> String {
    format!("{RECEIPT_PREFIX}{run_id}{RECEIPT_SUFFIX}")
}

/// Checks a version-2 marker: the name is `<run id>.purge`, the body names the
/// same run and lists well-formed artifacts only.
fn validate_run_marker(run_id: &str, value: &Value) -> Result<String, String> {
    if !crate::workbench_domain::valid_run_id(run_id) {
        return Err("purge marker does not name a run".into());
    }
    if value["kind"].as_str() != Some(PURGE_KIND) || value["run_id"].as_str() != Some(run_id) {
        return Err("purge marker body does not match its name".into());
    }
    let artifacts: Vec<Artifact> = serde_json::from_value(value["artifacts"].clone()).map_err(|e| format!("purge marker artifacts: {e}"))?;
    if artifacts.len() > MAX_ARTIFACTS {
        return Err(format!("a purge marker lists at most {MAX_ARTIFACTS} artifacts"));
    }
    for artifact in &artifacts {
        artifact.check()?;
    }
    Ok(run_id.to_string())
}

/// A Linux sandbox job id: `linux-<UTC stamp>-<12 hex>`. The stamp is
/// `%Y%m%dT%H%M%SZ`, so sixteen characters with a fixed shape.
pub fn is_linux_job_id(job: &str) -> bool {
    let Some(rest) = job.strip_prefix("linux-") else {
        return false;
    };
    let Some((stamp, hash)) = rest.split_once('-') else {
        return false;
    };
    let stamp_ok = stamp.len() == 16
        && stamp.bytes().enumerate().all(|(i, b)| match i {
            8 => b == b'T',
            15 => b == b'Z',
            _ => b.is_ascii_digit(),
        });
    let hash_ok = hash.len() == 12 && hash.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    stamp_ok && hash_ok
}

/// The marker file name for one job's purge.
pub fn purge_name(job: &str) -> String {
    format!("{job}{PURGE_SUFFIX}")
}

/// The marker body the host watcher reads.
pub fn purge_body(job: &str) -> String {
    json!({"version": 1, "kind": PURGE_KIND, "job": job}).to_string()
}

/// Checks a purge marker's name and body. Returns the job id when both agree
/// and the job id has the Linux shape; any other marker is refused.
pub fn validate_purge_marker(name: &str, body: &[u8]) -> Result<String, String> {
    let job = name
        .strip_suffix(PURGE_SUFFIX)
        .ok_or_else(|| "not a purge marker".to_string())?;
    if job.starts_with("run_") {
        let value: Value = serde_json::from_slice(body).map_err(|_| "purge marker body is not JSON".to_string())?;
        if value["version"].as_i64() != Some(2) {
            return Err("a run purge marker is version 2".into());
        }
        return validate_run_marker(job, &value);
    }
    if !is_linux_job_id(job) {
        return Err("purge marker does not name a Linux sandbox job".into());
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| "purge marker body is not JSON".to_string())?;
    if value["version"].as_i64() != Some(1)
        || value["kind"].as_str() != Some(PURGE_KIND)
        || value["job"].as_str() != Some(job)
    {
        return Err("purge marker body does not match its name".into());
    }
    Ok(job.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOB: &str = "linux-20261130T171200Z-0123456789ab";

    #[test]
    fn job_ids_have_the_shape_the_runner_writes() {
        assert!(is_linux_job_id(JOB));
        assert!(!is_linux_job_id("windows-20261130T171200Z-0123456789ab"));
        assert!(!is_linux_job_id("linux-20261130T171200Z-0123456789AB"), "uppercase hex");
        assert!(!is_linux_job_id("linux-2026113T171200Z-0123456789ab"), "short stamp");
        assert!(!is_linux_job_id("linux-20261130T171200Z-0123456789ab/../x"), "path");
        assert!(!is_linux_job_id(""));
    }

    #[test]
    fn a_matching_marker_validates_to_its_job() {
        let body = purge_body(JOB);
        assert_eq!(validate_purge_marker(&purge_name(JOB), body.as_bytes()).unwrap(), JOB);
    }

    #[test]
    fn a_marker_whose_body_names_another_job_is_refused() {
        let other = "linux-20261130T171200Z-ffffffffffff";
        let body = purge_body(other);
        assert!(validate_purge_marker(&purge_name(JOB), body.as_bytes()).is_err());
    }

    #[test]
    fn a_run_marker_lists_typed_artifacts_only() {
        let run = format!("run_{}", "a".repeat(64));
        let sha = "b".repeat(64);
        let artifacts = vec![
            Artifact::LinuxJob { job: JOB.into() },
            Artifact::WindowsJob { job: "windows-20261202T033944-ca076102fad8".into() },
            Artifact::CapeResult { sha256: sha.clone() },
            Artifact::GhidraResult { sha256: sha.clone() },
            Artifact::Tool { sha256: sha.clone() },
        ];
        let body = run_purge_body(&run, &artifacts, true);
        assert_eq!(validate_purge_marker(&purge_name(&run), body.as_bytes()).unwrap(), run);
        let other = format!("run_{}", "c".repeat(64));
        assert!(validate_purge_marker(&purge_name(&other), body.as_bytes()).is_err(), "body names another run");
        let bad_job = run_purge_body(&run, &[Artifact::WindowsJob { job: "windows-../../etc".into() }], false);
        assert!(validate_purge_marker(&purge_name(&run), bad_job.as_bytes()).is_err());
        let bad_sha = run_purge_body(&run, &[Artifact::Tool { sha256: "../x".into() }], false);
        assert!(validate_purge_marker(&purge_name(&run), bad_sha.as_bytes()).is_err());
        let unknown = json!({"version": 2, "kind": PURGE_KIND, "run_id": run, "artifacts": [{"type": "path", "path": "/etc"}]}).to_string();
        assert!(validate_purge_marker(&purge_name(&run), unknown.as_bytes()).is_err(), "no free paths");
        let v1 = json!({"version": 1, "kind": PURGE_KIND, "run_id": run, "artifacts": []}).to_string();
        assert!(validate_purge_marker(&purge_name(&run), v1.as_bytes()).is_err());
        assert!(is_windows_job_id("windows-20261202T033944-ca076102fad8"));
        assert!(!is_windows_job_id("windows-probe-20261202T033944"));
    }

    #[test]
    fn a_marker_outside_the_job_shape_is_refused() {
        let bad = "../../etc/passwd";
        assert!(validate_purge_marker(&purge_name(bad), purge_body(bad).as_bytes()).is_err());
        assert!(validate_purge_marker("linux-x.request", b"{}").is_err(), "not a purge marker");
        assert!(validate_purge_marker(&purge_name(JOB), b"not json").is_err());
        let wrong_kind = json!({"version": 1, "kind": "other", "job": JOB}).to_string();
        assert!(validate_purge_marker(&purge_name(JOB), wrong_kind.as_bytes()).is_err());
    }
}

#[cfg(test)]
mod spool_tests {
    use super::*;
    use crate::host_fs::{local, Dirs, Root};

    fn scratch() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("purge-spool-{}-{}", std::process::id(), chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn purge_markers_are_written_only_to_the_sandbox_spool_and_only_when_valid() {
        let spool = scratch();
        let dirs = Dirs::empty().with_root(Root::SandboxRequests, &spool).with_root(Root::GhidraRequests, &spool);
        let job = "linux-20261130T171200Z-0123456789ab";
        let body = purge_body(job);

        assert!(local::create_new_with(&dirs, Root::SandboxRequests, &purge_name(job), body.as_bytes()).unwrap());
        assert!(spool.join(purge_name(job)).is_file());
        // Same marker again: already there, not an error.
        assert!(!local::create_new_with(&dirs, Root::SandboxRequests, &purge_name(job), body.as_bytes()).unwrap());

        // Outside the sandbox spool, a purge marker is refused.
        assert_eq!(
            local::create_new_with(&dirs, Root::GhidraRequests, &purge_name(job), body.as_bytes()).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        // A body that names another job is refused before anything is written.
        let other = purge_body("linux-20261130T171200Z-ffffffffffff");
        assert!(local::create_new_with(&dirs, Root::SandboxRequests, &purge_name(job), other.as_bytes()).is_err());
        // A name outside the job shape is refused.
        assert!(local::create_new_with(&dirs, Root::SandboxRequests, "../escape.purge", b"{}").is_err());
        std::fs::remove_dir_all(&spool).ok();
    }
}
