//! Streams an operator upload to disk under its SHA-256 (APIARY #4222, #4223).
//!
//! The request body is written chunk by chunk to a temporary file in the
//! destination directory while its SHA-256 is computed; it is never held whole
//! in memory. Past the size limit the temporary file is removed and the
//! upload refused. The finished file is renamed to its hash, so the stored
//! name never comes from the client (no path traversal through a file name),
//! and an identical upload lands on the same file (deduplicated).

use futures::StreamExt;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

/// Directory of operator-uploaded samples. It is one of the payload source
/// directories (payload_paths::payload_dirs), labelled "uploaded".
pub const UPLOAD_DIR_ENV: &str = "UPLOAD_PAYLOAD_DIR";
pub const DEFAULT_UPLOAD_DIR: &str = "/uploads/samples";
/// Directory of files a URL run's browser downloaded in the guest (#4221),
/// written by the sandbox host, labelled "sandbox-download".
pub const RUN_DOWNLOADS_DIR_ENV: &str = "RUN_DOWNLOADS_DIR";
pub const DEFAULT_RUN_DOWNLOADS_DIR: &str = "/uploads/run-downloads";
/// Directory of tools-collection files (#4223). Not a payload directory.
pub const TOOLS_DIR_ENV: &str = "RUN_TOOLS_DIR";
pub const DEFAULT_TOOLS_DIR: &str = "/uploads/tools";

pub fn dir_from_env(key: &str, default: &str) -> PathBuf {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub sha256: String,
    pub size: u64,
    pub path: PathBuf,
    /// False when a file with the same hash was already there.
    pub created: bool,
    /// The first HEAD_BYTES of the content, kept while streaming, for
    /// classification (no second open of the stored file).
    pub head: Vec<u8>,
}

/// Bytes of an upload kept for classification.
pub const HEAD_BYTES: usize = 64 << 10;

#[derive(Debug, thiserror::Error)]
pub enum UploadError {
    #[error("the upload is larger than {0} bytes")]
    TooLarge(u64),
    #[error("the upload is empty")]
    Empty,
    #[error("the upload directory is not available")]
    Unavailable,
    #[error("the upload was interrupted: {0}")]
    Interrupted(String),
    #[error("storing the upload failed: {0}")]
    Io(#[from] std::io::Error),
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A temporary name in `dir` that nothing else uses.
fn temp_path(dir: &Path) -> PathBuf {
    let n: u64 = rand::random();
    dir.join(format!(".upload-{}-{n:016x}.part", std::process::id()))
}

/// Writes `stream` into `dir` under its SHA-256, refusing more than `max`
/// bytes. The directory must exist (the host installer creates it).
pub async fn store_stream<S, E>(mut stream: S, dir: &Path, max: u64) -> Result<Stored, UploadError>
where
    S: futures::Stream<Item = Result<axum::body::Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    if !dir.is_dir() {
        return Err(UploadError::Unavailable);
    }
    let temp = temp_path(dir);
    let mut file = tokio::fs::OpenOptions::new().write(true).create_new(true).open(&temp).await?;
    let guard = TempGuard(Some(temp.clone()));
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut head: Vec<u8> = Vec::with_capacity(HEAD_BYTES);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| UploadError::Interrupted(e.to_string()))?;
        size += chunk.len() as u64;
        if size > max {
            return Err(UploadError::TooLarge(max));
        }
        hasher.update(&chunk);
        if head.len() < HEAD_BYTES {
            let take = (HEAD_BYTES - head.len()).min(chunk.len());
            head.extend_from_slice(&chunk[..take]);
        }
        file.write_all(&chunk).await?;
    }
    if size == 0 {
        return Err(UploadError::Empty);
    }
    file.sync_all().await?;
    drop(file);
    let sha256 = hex(&hasher.finalize());
    let path = dir.join(&sha256);
    let created = finish(&temp, &path).await?;
    guard.disarm();
    Ok(Stored { sha256, size, path, created, head })
}

/// Writes bytes already in memory (an email attachment, bounded by the
/// email's own limit) the same way.
pub async fn store_bytes(data: &[u8], dir: &Path, max: u64) -> Result<Stored, UploadError> {
    let chunk = axum::body::Bytes::copy_from_slice(data);
    let stream = futures::stream::iter([Ok::<_, std::io::Error>(chunk)]);
    store_stream(stream, dir, max).await
}

/// Renames the finished temporary file to its hash; an existing file with that
/// hash is kept and the temporary one removed. Readable by the payload
/// inventory worker (same uid) and the host; never executable.
async fn finish(temp: &Path, path: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    if tokio::fs::try_exists(path).await.unwrap_or(false) {
        tokio::fs::remove_file(temp).await?;
        return Ok(false);
    }
    tokio::fs::set_permissions(temp, std::fs::Permissions::from_mode(0o444)).await?;
    tokio::fs::rename(temp, path).await?;
    Ok(true)
}

struct TempGuard(Option<PathBuf>);

impl TempGuard {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// A client file name reduced to something safe to show and to give a file
/// inside a guest: the last path component, printable ASCII letters, digits
/// and `-_.()+ ` only, no leading dot, at most 120 characters. Empty when
/// nothing usable is left.
pub fn safe_name(raw: &str) -> String {
    let last = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = last
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "-_.()+ ".contains(c) { c } else { '_' })
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.').trim();
    let mut out: String = trimmed.chars().take(120).collect();
    while out.ends_with('.') || out.ends_with(' ') {
        out.pop();
    }
    if out.chars().all(|c| c == '_') {
        return String::new();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("upload-store-{name}-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn chunks(parts: &[&[u8]]) -> impl futures::Stream<Item = Result<axum::body::Bytes, std::io::Error>> + Unpin {
        futures::stream::iter(parts.iter().map(|p| Ok(axum::body::Bytes::copy_from_slice(p))).collect::<Vec<_>>())
    }

    #[tokio::test]
    async fn a_stream_is_stored_under_its_hash_and_deduplicated() {
        let dir = scratch("ok");
        let stored = store_stream(chunks(&[b"hello ", b"world"]), &dir, 1024).await.unwrap();
        assert_eq!(stored.sha256, "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9");
        assert_eq!(stored.size, 11);
        assert!(stored.created);
        assert_eq!(std::fs::read(dir.join(&stored.sha256)).unwrap(), b"hello world");
        let again = store_stream(chunks(&[b"hello world"]), &dir, 1024).await.unwrap();
        assert!(!again.created);
        let leftovers: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(leftovers.len(), 1, "{leftovers:?}");
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn too_large_and_empty_uploads_leave_nothing_behind() {
        let dir = scratch("big");
        assert!(matches!(store_stream(chunks(&[b"0123456789", b"0123456789"]), &dir, 15).await, Err(UploadError::TooLarge(15))));
        assert!(matches!(store_stream(chunks(&[]), &dir, 15).await, Err(UploadError::Empty)));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        assert!(matches!(store_stream(chunks(&[b"x"]), &dir.join("missing"), 15).await, Err(UploadError::Unavailable)));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn client_names_are_reduced_to_a_safe_component() {
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name("C:\\Users\\x\\invoice 2026.pdf.exe"), "invoice 2026.pdf.exe");
        assert_eq!(safe_name(".bashrc"), "bashrc");
        assert_eq!(safe_name("a\u{202e}gpj.exe"), "a_gpj.exe");
        assert_eq!(safe_name("..."), "");
        assert_eq!(safe_name("con."), "con");
        assert_eq!(safe_name(&"a".repeat(300)).len(), 120);
    }
}
