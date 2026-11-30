//! Narrow artifact purge for run retention (APIARY #4102, phase 1).
//!
//! The backend never deletes host files itself. When a run expires it asks the
//! host for one thing: remove the export files of one Linux sandbox job. The
//! request is a `<job>.purge` marker written into the sandbox request spool.
//! This module is the first of the two checks: the marker name must carry a
//! Linux job id of the shape run-linux-sample.sh names, and the body must say
//! the same job. The host watcher repeats both checks and deletes only that
//! job's own `<job>.*` export files.

use serde_json::{json, Value};

pub const PURGE_SUFFIX: &str = ".purge";
const PURGE_KIND: &str = "purge-run-artifacts";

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
