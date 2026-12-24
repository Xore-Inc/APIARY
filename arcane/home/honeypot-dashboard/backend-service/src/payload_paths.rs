//! Captured-payload path resolution, ported from main.go's PAYLOAD_DIRS
//! wiring and payload_analysis.go's payloadPath/readPayloadHead. Shared by
//! sandbox/ghidra/github-analysis submission, the Payload Workbench
//! orchestrator, and the payload-bytes on-demand mirror — every write-path
//! feature in this tier that needs to look at a captured sample's actual
//! bytes goes through here, not through the dashboard-payload-bytes-v1 ES
//! mirror (that mirror is for the dashboard's own *serving* route only —
//! see payload_bytes.rs).

use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub use crate::host_fs::PayloadRef;

fn hash_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{32,64}$").unwrap())
}

pub fn is_valid_hash(hash: &str) -> bool {
    hash_name_re().is_match(hash)
}

/// The configured, existing payload source directories: PAYLOAD_DIRS (comma
/// list; falls back to the legacy BINARIES_DIR var if unset) plus
/// SCRIPT_PAYLOAD_DIR (default /state/script-payloads, created if missing),
/// deduplicated, each verified to actually be a directory — mirrors
/// main.go's startup wiring exactly, just re-evaluated per call instead of
/// once at boot (this crate has no long-lived store struct to cache it on).
pub fn payload_dirs() -> Vec<String> {
    let mut dirs = std::env::var("PAYLOAD_DIRS")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var("BINARIES_DIR").ok().filter(|value| !value.is_empty()))
        .unwrap_or_default();

    if let Some(script_dir) = std::env::var("SCRIPT_PAYLOAD_DIR")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| Some("/state/script-payloads".to_string()))
        .filter(|value| !value.is_empty())
    {
        if std::fs::create_dir_all(&script_dir).is_ok() {
            if !dirs.is_empty() {
                dirs.push(',');
            }
            dirs.push_str(&script_dir);
        }
    }

    // #4222/#4221: operator uploads and files a URL run's browser downloaded
    // in the guest are payloads too, under their own origin labels
    // (payload_inventory::payload_source_name). Listed when they exist.
    for (key, default) in [
        (crate::upload_store::UPLOAD_DIR_ENV, crate::upload_store::DEFAULT_UPLOAD_DIR),
        (crate::upload_store::RUN_DOWNLOADS_DIR_ENV, crate::upload_store::DEFAULT_RUN_DOWNLOADS_DIR),
    ] {
        let dir = crate::upload_store::dir_from_env(key, default);
        if dir.is_dir() {
            if !dirs.is_empty() {
                dirs.push(',');
            }
            dirs.push_str(&dir.to_string_lossy());
        }
    }

    let mut seen = std::collections::HashSet::new();
    dirs.split(',')
        .map(str::trim)
        .filter(|dir| !dir.is_empty())
        .filter(|dir| seen.insert(dir.to_string()))
        .filter(|dir| Path::new(dir).is_dir())
        .map(str::to_string)
        .collect()
}

/// Case-insensitive recursive filename search, the fallback for a payload
/// dir where the exact-case join didn't hit. Best-effort: a permission
/// error prunes that subtree rather than aborting the whole resolution,
/// same fail-open posture as everywhere else file I/O happens in this
/// tier.
fn find_case_insensitive(dir: &Path, name_lower: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else { continue };
        let path = entry.path();
        if file_type.is_dir() {
            if let Some(found) = find_case_insensitive(&path, name_lower) {
                return Some(found);
            }
        } else if file_type.is_file() && entry.file_name().to_string_lossy().eq_ignore_ascii_case(name_lower) {
            return Some(path);
        }
    }
    None
}

/// Resolves a hash to its on-disk capture path across every configured
/// payload dir. Unlike the Go tier, this does not fall back to a
/// SHA-256-vs-Dionaea-MD5 content scan (payloadPathBySHA256) — a hash that
/// doesn't match any filename directly (case-insensitively) is reported
/// not-found. Follow-up if that gap matters in practice.
pub fn resolve_payload_path(hash: &str) -> Result<PathBuf, &'static str> {
    resolve_in(&payload_dirs(), hash)
}

/// The SHA-256 copy of a captured file, found by inode (#4030). A Dionaea
/// capture is stored under its MD5, and the re-key hardlinks the same inode
/// under its SHA-256. Returns that SHA-256 name, or None when the file has no
/// SHA-256 alias in `dir`. Only names that are exactly 64 hex characters count.
fn sha256_alias_of(dir: &Path, md5_path: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let target = std::fs::metadata(md5_path).ok()?;
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.len() != 64 || !is_valid_hash(name) {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_file() && meta.dev() == target.dev() && meta.ino() == target.ino() {
            return Some(entry.path());
        }
    }
    None
}

/// `resolve_payload_path` over an explicit directory list (the host gateway
/// passes its own, so it never depends on this process's environment).
///
/// Accepts either key (#4030). A SHA-256 name resolves to its file. An MD5
/// name resolves to the SHA-256 copy when one shares its inode, and otherwise
/// to the MD5 file, so an MD5 that predates the re-key still opens.
pub fn resolve_in(dirs: &[String], hash: &str) -> Result<PathBuf, &'static str> {
    if !is_valid_hash(hash) {
        return Err("invalid payload id");
    }
    for dir in dirs {
        let direct = Path::new(dir).join(hash);
        // Plain files only, as in the search below: a capture is never a link.
        if std::fs::symlink_metadata(&direct).map(|meta| meta.is_file()).unwrap_or(false) {
            if hash.len() == 32 {
                if let Some(sha256) = sha256_alias_of(Path::new(dir), &direct) {
                    return Ok(sha256);
                }
            }
            return Ok(direct);
        }
        if let Some(found) = find_case_insensitive(Path::new(dir), hash) {
            return Ok(found);
        }
    }
    Err("captured payload not found")
}

/// The SHA-256 key of a payload id (#4030), so a page or handler opened by its
/// MD5 reads the records keyed by SHA-256. A SHA-256 comes back unchanged. An
/// MD5 with a SHA-256 copy on disk comes back as that SHA-256. Anything else
/// comes back unchanged, and the caller reports its usual not-found.
pub fn canonical_key(hash: &str) -> String {
    canonical_key_in(&payload_dirs(), hash)
}

/// `canonical_key` over an explicit directory list.
pub fn canonical_key_in(dirs: &[String], hash: &str) -> String {
    let lower = hash.trim().to_lowercase();
    if lower.len() != 32 || !is_valid_hash(&lower) {
        return hash.to_string();
    }
    match resolve_in(dirs, &lower) {
        Ok(path) => path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| name.len() == 64 && is_valid_hash(name))
            .map(|name| name.to_lowercase())
            .unwrap_or_else(|| hash.to_string()),
        Err(_) => hash.to_string(),
    }
}

/// Resolves a hash through the host seam (#3582): this host's disk, or the
/// host gateway when `HOST_GATEWAY_URL` is set. What every request handler uses.
pub fn resolve_payload(hash: &str) -> Result<PayloadRef, &'static str> {
    crate::host_fs::host().resolve_payload(hash)
}

use crate::payload_kind::HEAD_BYTES;

/// Reads the first `HEAD_BYTES` of a resolved payload path — the same prefix
/// classify_payload works from, so the button that routes a submission can
/// never disagree with the row's own displayed classification.
pub fn read_payload_head(payload: &PayloadRef) -> std::io::Result<Vec<u8>> {
    crate::host_fs::host().read_payload(payload, HEAD_BYTES as u64).map(|(head, _)| head)
}

/// The head plus the file's full length (#4043: a truncated ELF is detected
/// from the header tables against the whole file, not the head).
pub fn read_payload_head_with_size(payload: &PayloadRef) -> std::io::Result<(Vec<u8>, u64)> {
    crate::host_fs::host().read_payload(payload, HEAD_BYTES as u64)
}

/// A captured payload's classification, with the head and full length it was
/// made from.
pub fn classify_captured(payload: &PayloadRef) -> std::io::Result<(crate::payload_kind::PayloadClassification, Vec<u8>, u64)> {
    let (head, total_size) = read_payload_head_with_size(payload)?;
    let classification = crate::payload_kind::classify_capture(&head, total_size, || {
        crate::host_fs::host().read_payload(payload, crate::payload_kind::WHOLE_BYTES).map(|(data, _)| data)
    })?;
    Ok((classification, head, total_size))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("payload-paths-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const MD5: &str = "395e5fb381b50a61445ae4dcc8d33f53";
    const SHA: &str = "3a1f0c9b2d7e4a6f8b5c1d0e9f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c";

    #[test]
    fn sha256_name_resolves_to_itself() {
        let dir = scratch("sha-direct");
        std::fs::write(dir.join(SHA), b"MZ").unwrap();
        let dirs = vec![dir.to_string_lossy().into_owned()];
        assert_eq!(resolve_in(&dirs, SHA).unwrap(), dir.join(SHA));
    }

    #[test]
    fn md5_with_sha256_hardlink_resolves_to_the_sha256_copy() {
        let dir = scratch("md5-alias");
        std::fs::write(dir.join(MD5), b"MZ payload").unwrap();
        std::fs::hard_link(dir.join(MD5), dir.join(SHA)).unwrap();
        let dirs = vec![dir.to_string_lossy().into_owned()];
        assert_eq!(resolve_in(&dirs, MD5).unwrap(), dir.join(SHA));
        assert_eq!(resolve_in(&dirs, SHA).unwrap(), dir.join(SHA));
    }

    #[test]
    fn md5_without_alias_still_resolves_to_the_md5_file() {
        let dir = scratch("md5-only");
        std::fs::write(dir.join(MD5), b"MZ payload").unwrap();
        let dirs = vec![dir.to_string_lossy().into_owned()];
        assert_eq!(resolve_in(&dirs, MD5).unwrap(), dir.join(MD5));
    }

    #[test]
    fn md5_whose_sha256_name_is_a_different_file_is_not_aliased() {
        let dir = scratch("md5-other");
        std::fs::write(dir.join(MD5), b"one").unwrap();
        std::fs::write(dir.join(SHA), b"two").unwrap();
        let dirs = vec![dir.to_string_lossy().into_owned()];
        assert_eq!(resolve_in(&dirs, MD5).unwrap(), dir.join(MD5));
    }

    #[test]
    fn canonical_key_maps_an_md5_with_a_sha256_copy_to_the_sha256() {
        let dir = scratch("canonical-alias");
        std::fs::write(dir.join(MD5), b"MZ payload").unwrap();
        std::fs::hard_link(dir.join(MD5), dir.join(SHA)).unwrap();
        let dirs = vec![dir.to_string_lossy().into_owned()];
        assert_eq!(canonical_key_in(&dirs, MD5), SHA);
        assert_eq!(canonical_key_in(&dirs, SHA), SHA);
    }

    #[test]
    fn canonical_key_leaves_an_md5_without_a_copy_and_non_hashes_alone() {
        let dir = scratch("canonical-plain");
        std::fs::write(dir.join(MD5), b"MZ payload").unwrap();
        let dirs = vec![dir.to_string_lossy().into_owned()];
        assert_eq!(canonical_key_in(&dirs, MD5), MD5);
        assert_eq!(canonical_key_in(&dirs, "not-a-hash"), "not-a-hash");
    }

    #[test]
    fn a_link_is_not_a_capture() {
        let dir = scratch("link");
        let outside = scratch("link-outside").join("other");
        std::fs::write(&outside, b"not a capture").unwrap();
        for name in [SHA, MD5] {
            std::os::unix::fs::symlink(&outside, dir.join(name)).unwrap();
            let dirs = vec![dir.to_string_lossy().into_owned()];
            assert_eq!(resolve_in(&dirs, name), Err("captured payload not found"));
        }
    }

    #[test]
    fn unknown_and_malformed_keys_are_refused() {
        let dir = scratch("refuse");
        let dirs = vec![dir.to_string_lossy().into_owned()];
        assert_eq!(resolve_in(&dirs, MD5), Err("captured payload not found"));
        assert_eq!(resolve_in(&dirs, "not-a-hash"), Err("invalid payload id"));
    }
}

