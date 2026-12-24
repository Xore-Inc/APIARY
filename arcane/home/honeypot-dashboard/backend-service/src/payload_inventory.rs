//! payload-inventory-worker port (#1610): the write half of the payload
//! inventory, moved off a per-dashboard-instance disk walk into one
//! periodic worker loop — every dashboard/BFF instance reads the same
//! Elasticsearch documents this writes. Reuses payload_kind::classify_payload
//! (already ported for submission/workbench use) and payload_paths::payload_dirs
//! (already ported PAYLOAD_DIRS/SCRIPT_PAYLOAD_DIR resolution) rather than
//! re-deriving either.
//!
//! Ported from payload-inventory-worker/{scan.go,es.go,main.go}. Writes two
//! document families per unique hash: dashboard-payload-inventory-v1 (the
//! listing metadata) and dashboard-payload-bytes-v1 (the raw-bytes mirror —
//! same index payload_bytes.rs's on-demand self-heal path also writes; this
//! loop is that mirror's proactive, bulk-at-scan-time counterpart).

use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::payload_kind::{classify_file, elf_truncated, HEAD_BYTES};
use crate::payload_paths::{is_valid_hash, payload_dirs};
use crate::AppState;
use sha2::{Digest, Sha256};
use std::sync::{Mutex, OnceLock};

const INVENTORY_INDEX: &str = "dashboard-payload-inventory-v1";
/// Source labels of payloads that were not captured (#4222, #4221).
pub const UPLOADED: &str = "uploaded";
pub const SANDBOX_DOWNLOAD: &str = "sandbox-download";

/// "capture" for a payload any sensor captured, else the non-capture origin
/// (an operator upload, a file a URL run's browser downloaded). A payload seen
/// by a sensor too counts as a capture.
fn origin_of(sources: &[String]) -> &'static str {
    if sources.iter().any(|s| s != UPLOADED && s != SANDBOX_DOWNLOAD) {
        "capture"
    } else if sources.iter().any(|s| s == UPLOADED) {
        UPLOADED
    } else {
        SANDBOX_DOWNLOAD
    }
}
const BYTES_INDEX: &str = "dashboard-payload-bytes-v1";
/// Matches payloadBytesRawCap/payloadBytesMaxBytes exactly (payload_bytes_es.go) —
/// same store, same caps, so a document mirrored by this loop looks
/// identical to one mirrored by the on-demand self-heal path.
const BYTES_RAW_CAP: u64 = 32 << 20;
const BYTES_MAX_SERIALIZED: usize = 48 << 20;
const PREVIEW_CAP: usize = crate::canary_values::DUMPED;

#[derive(Serialize, Clone)]
struct CapturedFile {
    #[serde(rename = "Hash")]
    hash: String,
    /// The SHA-256 of the bytes when the file is stored under one (#4030).
    #[serde(rename = "sha256")]
    sha256: String,
    /// The Dionaea MD5 this file is also stored under, as an alias (#4030).
    #[serde(rename = "md5")]
    md5: String,
    #[serde(rename = "Size")]
    size: u64,
    #[serde(rename = "SizeH")]
    size_h: String,
    #[serde(rename = "Mtime")]
    mtime: String,
    #[serde(rename = "MtimeUTC")]
    mtime_utc: String,
    #[serde(rename = "MIME")]
    mime: String,
    #[serde(rename = "Kind")]
    kind: String,
    #[serde(rename = "KindCode")]
    kind_code: String,
    #[serde(rename = "Platform")]
    platform: String,
    #[serde(rename = "AnalysisPath")]
    analysis_path: String,
    #[serde(rename = "Dynamic")]
    dynamic: bool,
    #[serde(rename = "Sources")]
    sources: Vec<String>,
    #[serde(rename = "Copies")]
    copies: u32,
    #[serde(rename = "Preview")]
    preview: String,
    #[serde(rename = "PreviewTruncated")]
    preview_truncated: bool,
    /// #4043: an ELF whose segments or section table run past EOF. Its
    /// Dynamic flag is forced off, so no sandbox route is offered for it.
    #[serde(rename = "Truncated")]
    truncated: bool,
    /// #4222: "capture", "uploaded" or "sandbox-download".
    #[serde(rename = "Origin")]
    origin: String,
}

/// dionaea/cowrie/script → a fixed label; otherwise the directory's own
/// basename, falling back to "payloads" for a root/empty basename.
/// Ported verbatim from scan.go's payloadSourceName.
fn payload_source_name(dir: &str) -> String {
    // #4222/#4221: not captures. Their own labels keep them out of every
    // per-sensor capture count; `Origin` says the same for the inventory.
    let upload = crate::upload_store::dir_from_env(crate::upload_store::UPLOAD_DIR_ENV, crate::upload_store::DEFAULT_UPLOAD_DIR);
    if Path::new(dir) == upload {
        return UPLOADED.to_string();
    }
    let downloads = crate::upload_store::dir_from_env(crate::upload_store::RUN_DOWNLOADS_DIR_ENV, crate::upload_store::DEFAULT_RUN_DOWNLOADS_DIR);
    if Path::new(dir) == downloads {
        return SANDBOX_DOWNLOAD.to_string();
    }
    let lower = dir.to_lowercase();
    if lower.contains("dionaea") {
        return "dionaea".to_string();
    }
    if lower.contains("cowrie") {
        return "cowrie".to_string();
    }
    if lower.contains("script") {
        return "scripts".to_string();
    }
    let name = Path::new(dir).file_name().and_then(|n| n.to_str()).unwrap_or("").trim();
    if name.is_empty() || name == "." {
        "payloads".to_string()
    } else {
        name.to_string()
    }
}

/// 1024-based K/M/G/T/P/E suffixes, one decimal place — ported verbatim
/// from scan.go's humanBytes.
fn human_bytes(n: u64) -> String {
    const UNIT: u64 = 1024;
    if n < UNIT {
        return format!("{n} B");
    }
    let mut div = UNIT;
    let mut exp = 0usize;
    let mut x = n / UNIT;
    while x >= UNIT {
        x /= UNIT;
        div *= UNIT;
        exp += 1;
    }
    let suffixes = b"KMGTPE";
    format!("{:.1} {}B", n as f64 / div as f64, suffixes[exp] as char)
}

/// Canonical `hex.Dump`-shaped hexdump: 16 bytes/row, offset prefix, two
/// 8-byte hex groups (blank-padded on a short final row so every row's `|`
/// sidebar lines up in the same column), ASCII sidebar with non-printable
/// bytes as '.'.
pub(crate) fn hex_dump(data: &[u8]) -> String {
    let mut out = String::new();
    for (row, chunk) in data.chunks(16).enumerate() {
        out.push_str(&format!("{:08x}  ", row * 16));
        for i in 0..16 {
            match chunk.get(i) {
                Some(byte) => out.push_str(&format!("{byte:02x} ")),
                None => out.push_str("   "),
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push('|');
        for byte in chunk {
            let ch = *byte as char;
            out.push(if byte.is_ascii_graphic() || *byte == b' ' { ch } else { '.' });
        }
        out.push_str("|\n");
    }
    out
}

fn utc_or_empty(mtime: std::io::Result<std::time::SystemTime>) -> String {
    match mtime {
        Ok(t) => chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339(),
        Err(_) => String::new(),
    }
}

fn mtime_local_minutes(mtime: std::io::Result<std::time::SystemTime>) -> String {
    match mtime {
        Ok(t) => chrono::DateTime::<chrono::Utc>::from(t).format("%Y-%m-%d %H:%M").to_string(),
        Err(_) => String::new(),
    }
}

/// Recursive directory walk, mirroring filepath.WalkDir's traversal (best
/// effort — an unreadable subtree is skipped, never aborts the whole walk).
fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else { continue };
        if file_type.is_dir() {
            walk_dir(&path, out);
        } else if file_type.is_file() {
            out.push(path);
        }
    }
}

/// Two-pass walk-then-merge across every configured directory: classify each
/// hash-named file once (first source wins the read), then union every
/// source label/copy-count/newest-mtime across directories sharing a hash.
/// Ported from scan.go's scanDirs. Blocking (real filesystem I/O) — call
/// through spawn_blocking.
/// #4030: a capture stored under both its SHA-256 and its Dionaea MD5 is one
/// file (a hardlink). Returns the MD5 alias of each SHA-256 name, and the MD5
/// paths that are aliases, which the scan skips so the file is indexed once.
/// Keys are (device, inode), so links are found across every directory.
fn sha_aliases(listed: &[(String, Vec<PathBuf>)]) -> (HashMap<String, String>, HashSet<PathBuf>) {
    use std::os::unix::fs::MetadataExt;
    let mut sha_by_inode: HashMap<(u64, u64), String> = HashMap::new();
    let mut md5_paths: Vec<(PathBuf, String, (u64, u64))> = Vec::new();
    for (_, entries) in listed {
        for path in entries {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            if !is_valid_hash(name) {
                continue;
            }
            let Ok(meta) = path.metadata() else { continue };
            let key = (meta.dev(), meta.ino());
            match name.len() {
                64 => {
                    sha_by_inode.insert(key, name.to_lowercase());
                }
                32 => md5_paths.push((path.clone(), name.to_lowercase(), key)),
                _ => {}
            }
        }
    }
    let mut md5_by_sha = HashMap::new();
    let mut alias_paths = HashSet::new();
    for (path, md5, key) in md5_paths {
        if let Some(sha) = sha_by_inode.get(&key) {
            md5_by_sha.insert(sha.clone(), md5);
            alias_paths.insert(path);
        }
    }
    (md5_by_sha, alias_paths)
}

/// A capture whose name is not its hash (cowrie's `tmp*` temp files that were
/// never renamed, Zeek's extracted files) is indexed by the SHA-256 of its
/// bytes, unless it is text. Text (html, json, logs) is not a payload. The
/// verdict is cached per (path, size, mtime), so the five-minute scan does not
/// rehash the store on every cycle.
fn unnamed_capture_key(path: &Path, roots: &[PathBuf]) -> Option<String> {
    unnamed_capture_key_at(path, roots, std::time::Instant::now())
}

/// Retry window for an unreadable capture (#4137): 30 s, doubled per failed
/// attempt, capped at one hour.
const UNREADABLE_RETRY_BASE: Duration = Duration::from_secs(30);
const UNREADABLE_RETRY_MAX: Duration = Duration::from_secs(3600);

/// `unnamed_capture_key` at a given instant (the clock is a parameter so the
/// backoff is testable). Verdicts are cached per (path, size, mtime). A failed
/// read is never cached: it is retried after an exponential backoff, so a
/// file that becomes readable (a chmod by the sensor stack) is picked up on a
/// later cycle instead of being skipped for the life of the process.
fn unnamed_capture_key_at(path: &Path, roots: &[PathBuf], now: std::time::Instant) -> Option<String> {
    type Key = (PathBuf, u64, u128);
    type Failed = HashMap<PathBuf, (u32, std::time::Instant)>;
    static CACHE: OnceLock<Mutex<HashMap<Key, Option<String>>>> = OnceLock::new();
    static FAILED: OnceLock<Mutex<Failed>> = OnceLock::new();
    // Only files that resolve inside a configured capture root are read (the
    // roots are canonical, computed once per scan).
    let real = path.canonicalize().ok()?;
    if !roots.iter().any(|root| real.starts_with(root)) {
        return None;
    }
    let path: &Path = &real;
    let meta = path.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let key: Key = (path.to_path_buf(), meta.len(), mtime);
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let failed = FAILED.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(verdict) = cache.lock().ok()?.get(&key) {
        return verdict.clone();
    }
    if let Some((_, next_try)) = failed.lock().ok()?.get(path) {
        if now < *next_try {
            return None;
        }
    }
    match read_unnamed_verdict(path, roots) {
        Ok(verdict) => {
            if let Ok(mut guard) = failed.lock() {
                guard.remove(path);
            }
            if let Ok(mut guard) = cache.lock() {
                guard.insert(key, verdict.clone());
            }
            verdict
        }
        Err(error) => {
            let mut guard = failed.lock().ok()?;
            let attempts = guard.get(path).map(|(n, _)| *n).unwrap_or(0).saturating_add(1);
            let wait = UNREADABLE_RETRY_BASE
                .saturating_mul(2u32.saturating_pow(attempts.min(12) - 1))
                .min(UNREADABLE_RETRY_MAX);
            guard.insert(path.to_path_buf(), (attempts, now + wait));
            if attempts == 1 || attempts % 10 == 0 {
                tracing::warn!(
                    file = %path.display(),
                    attempts,
                    retry_in_s = wait.as_secs(),
                    %error,
                    "payload-inventory: unreadable capture, retrying with backoff"
                );
            }
            None
        }
    }
}

/// The category check and the SHA-256 of one capture. An I/O error is returned
/// (not swallowed) so the caller can back off and retry.
fn read_unnamed_verdict(path: &Path, roots: &[PathBuf]) -> std::io::Result<Option<String>> {
    use std::io::Read;
    // The open happens only on a canonical path that resolves inside a capture root.
    let real = path.canonicalize()?;
    if !roots.iter().any(|root| real.starts_with(root)) {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "outside the capture roots"));
    }
    let mut file = std::fs::File::open(&real)?;
    let mut head = Vec::new();
    file.by_ref().take(HEAD_BYTES as u64).read_to_end(&mut head)?;
    if classify_file(&head, file.metadata()?.len(), &real)?.category == "text" {
        return Ok(None);
    }
    let mut hasher = Sha256::new();
    hasher.update(&head);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(Some(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()))
}

/// The source labels whose directories all have files in this scan. A directory
/// that is missing, unreadable or empty proves nothing about its captures.
fn seen_sources(listed: &[(String, Vec<PathBuf>)]) -> HashSet<String> {
    let blank: HashSet<&String> = listed.iter().filter(|(_, files)| files.is_empty()).map(|(name, _)| name).collect();
    listed.iter().map(|(name, _)| name).filter(|name| !blank.contains(name)).cloned().collect()
}

/// Entries that still claim a copy although the scan did not find one (#4952).
fn gone_query(files: &[CapturedFile]) -> Value {
    let found: Vec<&str> = files.iter().map(|file| file.hash.as_str()).collect();
    json!({"bool": {
        "filter": [{"range": {"Copies": {"gt": 0}}}],
        "must_not": [{"ids": {"values": found}}]
    }})
}

/// Sets `Copies` to 0 on the entries whose file is gone. The record of the
/// capture stays. An entry is left alone unless every one of its sources is in
/// `seen`; a file that comes back gets its count from the next scan.
async fn mark_gone(state: &AppState, files: &[CapturedFile], seen: &HashSet<String>) {
    const SCRIPT: &str = "if (ctx._source.Sources != null && !ctx._source.Sources.isEmpty() \
        && params.seen.containsAll(ctx._source.Sources)) { ctx._source.Copies = 0 } else { ctx.op = 'noop' }";
    match state.es.update_by_query(&[INVENTORY_INDEX], gone_query(files), SCRIPT, json!({"seen": seen}), None).await {
        Ok(0) => {}
        Ok(count) => tracing::info!(count, "payload-inventory: entries whose file is gone"),
        Err(error) => tracing::warn!(%error, "payload-inventory: marking gone files failed"),
    }
}

/// The files by hash, the path and size behind each, and [`seen_sources`].
type Scan = (Vec<CapturedFile>, HashMap<String, (PathBuf, u64)>, HashSet<String>);

fn scan_dirs(dirs: &[String]) -> Scan {
    let mut files: HashMap<String, CapturedFile> = HashMap::new();
    let mut paths: HashMap<String, (PathBuf, u64)> = HashMap::new();
    let mut source_sets: HashMap<String, HashSet<String>> = HashMap::new();

    let listed: Vec<(String, Vec<PathBuf>)> = dirs
        .iter()
        .map(|dir| {
            let mut entries = Vec::new();
            walk_dir(Path::new(dir), &mut entries);
            (payload_source_name(dir), entries)
        })
        .collect();
    let (md5_by_sha, alias_paths) = sha_aliases(&listed);
    let roots: Vec<PathBuf> = dirs.iter().filter_map(|dir| Path::new(dir).canonicalize().ok()).collect();

    for (source, entries) in &listed {
        for path in entries {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            if alias_paths.contains(path) {
                continue;
            }
            let hash = if is_valid_hash(name) {
                name.to_lowercase()
            } else {
                match unnamed_capture_key(path, &roots) {
                    Some(key) => key,
                    None => continue,
                }
            };
            let sha256 = if hash.len() == 64 { hash.clone() } else { String::new() };
            let md5 = md5_by_sha
                .get(&hash)
                .cloned()
                .unwrap_or_else(|| if hash.len() == 32 { hash.clone() } else { String::new() });
            source_sets.entry(hash.clone()).or_default().insert(source.clone());

            if let Some(existing) = files.get_mut(&hash) {
                existing.copies += 1;
                if let Ok(meta) = path.metadata() {
                    let modified = mtime_local_minutes(meta.modified());
                    if modified > existing.mtime {
                        existing.mtime_utc = utc_or_empty(meta.modified());
                        existing.mtime = modified;
                    }
                }
                continue;
            }

            let Ok(meta) = path.metadata() else { continue };
            let size = meta.len();
            let mut mime = "application/octet-stream".to_string();
            let (mut kind, mut kind_code, mut platform, mut analysis_path, mut dynamic) =
                ("".to_string(), "".to_string(), "".to_string(), "".to_string(), false);
            let mut preview = String::new();
            let mut truncated = false;

            // #2118: classify each file fault-isolated. A panic in any
            // heuristic used to unwind out of scan_dirs entirely — aborting
            // the whole cycle, with every later tick re-reaching the same
            // poisoned capture and aborting again until someone deleted the
            // file by hand. Now one bad file costs itself only: the entry
            // stands on binary defaults and the log names the file.
            let classified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                use std::io::Read;
                let mut head = Vec::new();
                std::fs::File::open(path)?.take(HEAD_BYTES as u64).read_to_end(&mut head)?;
                let classification = classify_file(&head, size, path)?;
                let preview = hex_dump(&head[..head.len().min(PREVIEW_CAP)]);
                Ok::<_, std::io::Error>((
                    mime_for(&classification.category, &head),
                    classification.label,
                    classification.code,
                    classification.platform,
                    classification.analysis_path,
                    classification.dynamic,
                    preview,
                    elf_truncated(&head, size),
                ))
            }));
            match classified {
                Ok(Ok((read_mime, read_kind, read_code, read_platform, read_analysis, read_dynamic, dumped, read_truncated))) => {
                    truncated = read_truncated;
                    mime = read_mime;
                    kind = read_kind;
                    kind_code = read_code;
                    platform = read_platform;
                    analysis_path = read_analysis;
                    // #4043: a truncated ELF is never offered for detonation.
                    dynamic = read_dynamic && !read_truncated;
                    preview = dumped;
                }
                // Vanished or unreadable mid-walk — benign silent skip of
                // the content fields, matching Go's posture for the same case.
                Ok(Err(_)) => {}
                Err(panic) => {
                    let detail = panic
                        .downcast_ref::<&str>()
                        .map(|s| (*s).to_string())
                        .or_else(|| panic.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "non-string panic payload".to_string());
                    tracing::warn!(
                        hash,
                        file = %path.display(),
                        detail = %detail,
                        "payload-inventory: classify panicked; entry kept on binary defaults"
                    );
                }
            }

            files.insert(
                hash.clone(),
                CapturedFile {
                    hash: hash.clone(),
                    sha256,
                    md5,
                    size,
                    size_h: human_bytes(size),
                    mtime: mtime_local_minutes(meta.modified()),
                    mtime_utc: utc_or_empty(meta.modified()),
                    mime,
                    kind,
                    kind_code,
                    platform,
                    analysis_path,
                    dynamic,
                    sources: Vec::new(),
                    copies: 1,
                    preview,
                    preview_truncated: size > PREVIEW_CAP as u64,
                    truncated,
                    origin: String::new(),
                },
            );
            paths.insert(hash, (path.clone(), size));
        }
    }

    let mut out = Vec::with_capacity(files.len());
    for (hash, mut file) in files {
        let mut sources: Vec<String> = source_sets.get(&hash).into_iter().flatten().cloned().collect();
        sources.sort();
        file.origin = origin_of(&sources).to_string();
        file.sources = sources;
        out.push(file);
    }
    out.sort_by(|a, b| b.mtime.cmp(&a.mtime));
    (out, paths, seen_sources(&listed))
}

/// Coarse MIME approximation from classify_payload's own category — not a
/// byte-for-byte port of Go's http.DetectContentType (dozens of WHATWG
/// sniffing-spec signatures this crate doesn't have a dependency for), but
/// close enough for the informational field this is: a UI hint, not a
/// security or routing decision (classify_payload's own code/category
/// fields are what submission/workbench actually route on).
fn mime_for(category: &str, head: &[u8]) -> String {
    match category {
        "executable" | "library" | "binary" if head.starts_with(b"MZ") => "application/x-msdownload".to_string(),
        "executable" | "library" if head.starts_with(&[0x7f, b'E', b'L', b'F']) => {
            "application/x-executable".to_string()
        }
        "document" if head.starts_with(b"%PDF-") => "application/pdf".to_string(),
        "document" => "application/x-ole-storage".to_string(),
        "archive" if head.starts_with(&[b'P', b'K', 3, 4]) => "application/zip".to_string(),
        "archive" if head.starts_with(b"Rar!") => "application/x-rar-compressed".to_string(),
        "archive" if head.starts_with(&[b'7', b'z', 0xbc, 0xaf]) => "application/x-7z-compressed".to_string(),
        "archive" if head.starts_with(&[0x1f, 0x8b]) => "application/gzip".to_string(),
        "text" | "script" => "text/plain; charset=utf-8".to_string(),
        _ => "application/octet-stream".to_string(),
    }
}

fn fields_unchanged(existing: &Map<String, Value>, fresh: &Map<String, Value>) -> bool {
    fresh.iter().all(|(k, v)| existing.get(k) == Some(v))
}

/// Upserts every freshly-scanned file's inventory document — merged onto
/// any existing document rather than a blind overwrite, so dashboard-added
/// enrichment fields (GitHubAnalysisURL/GitHubAnalysisLabel) survive an
/// unrelated rescan. Skips the write entirely when every field this worker
/// owns already matches (fields_unchanged), same as scan.go's own
/// indexPayloadInventory.
///
/// #2110: the get_doc → index_doc merge is not atomic. An enrichment write
/// landing between this loop's read and its write of the same hash is
/// clobbered by a document that never saw it; the field returns on the
/// next dashboard-side enrichment pass, so the cost is a transient loss,
/// not corruption. The single-runner arrangement (#2110) narrows the window
/// to "concurrent with one scan" rather than "concurrent with two", which
/// is why the second runner came out rather than staying in.
async fn index_inventory(state: &AppState, files: &[CapturedFile]) -> u32 {
    let mut failures = 0u32;
    for file in files {
        let fresh_value = match serde_json::to_value(file) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let Some(fresh_fields) = fresh_value.as_object().cloned() else { continue };

        let existing = match state.es.get_doc(INVENTORY_INDEX, &file.hash).await {
            Ok(existing) => existing,
            Err(error) => {
                tracing::warn!(%error, hash = %file.hash, "payload-inventory: get_doc failed");
                failures += 1;
                continue;
            }
        };

        let body = match existing.and_then(|v| v.as_object().cloned()) {
            Some(mut stored) => {
                if fields_unchanged(&stored, &fresh_fields) {
                    continue;
                }
                for (k, v) in fresh_fields {
                    stored.insert(k, v);
                }
                Value::Object(stored)
            }
            None => Value::Object(fresh_fields),
        };

        if let Err(error) = state.es.index_doc(INVENTORY_INDEX, &file.hash, body).await {
            tracing::warn!(%error, hash = %file.hash, "payload-inventory: index_doc failed");
            failures += 1;
        }
    }
    failures
}

/// Mirrors one file's raw bytes into dashboard-payload-bytes-v1 if no
/// document exists yet for it — the proactive counterpart to
/// payload_bytes.rs's on-demand self-heal. Ported from scan.go's
/// mirrorPayloadBytes.
async fn mirror_bytes(state: &AppState, hash: &str, path: &Path, size: u64) -> Result<(), ()> {
    match state.es.get_doc(BYTES_INDEX, hash).await {
        Ok(Some(_)) => return Ok(()),
        Ok(None) => {}
        Err(error) => {
            tracing::warn!(%error, hash, "payload-inventory: bytes get_doc failed");
            return Err(());
        }
    }

    if size > BYTES_RAW_CAP {
        let marker = json!({"hash": hash, "size_bytes": size, "too_large": true});
        return state.es.index_doc(BYTES_INDEX, hash, marker).await.map_err(|error| {
            tracing::warn!(%error, hash, "payload-inventory: bytes marker index_doc failed");
        });
    }

    let owned_path = path.to_path_buf();
    let data = match tokio::task::spawn_blocking(move || std::fs::read(&owned_path)).await {
        Ok(Ok(data)) => data,
        _ => return Ok(()), // vanished/unreadable between scan and mirror — benign, matches Go's silent skip
    };
    let data_base64 = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(&data)
    };
    let doc = json!({"hash": hash, "size_bytes": data.len(), "data_base64": data_base64});
    if serde_json::to_vec(&doc).map(|v| v.len()).unwrap_or(0) > BYTES_MAX_SERIALIZED {
        return Ok(()); // matches Go's silent skip on an oversized serialized body
    }
    state
        .es
        .index_doc(BYTES_INDEX, hash, doc)
        .await
        .map_err(|error| tracing::warn!(%error, hash, "payload-inventory: bytes index_doc failed"))
}

async fn run_scan(state: &AppState) {
    let dirs = payload_dirs();
    if dirs.is_empty() {
        return;
    }
    let (files, paths, seen) = match tokio::task::spawn_blocking(move || scan_dirs(&dirs)).await {
        Ok(result) => result,
        Err(error) => {
            tracing::warn!(%error, "payload-inventory: scan panicked");
            return;
        }
    };
    if files.is_empty() {
        return;
    }
    let failures = index_inventory(state, &files).await;
    mark_gone(state, &files, &seen).await;
    let seen_failures = crate::payload_seen::refresh_seen(state).await;
    if seen_failures > 0 {
        tracing::warn!(failures = seen_failures, "payload-seen: seen-not-captured refresh incomplete");
    }
    let mut bytes_failures = 0u32;
    for file in &files {
        if let Some((path, size)) = paths.get(&file.hash) {
            if mirror_bytes(state, &file.hash, path, *size).await.is_err() {
                bytes_failures += 1;
            }
        }
    }
    let total_failures = failures + bytes_failures;
    if total_failures > 0 {
        tracing::warn!(failures = total_failures, files = files.len(), "payload-inventory: scan complete with failures");
    } else {
        tracing::info!(files = files.len(), "payload-inventory: scan complete");
    }
}

/// Parses "5m"/"300s"/"1h" (the SCAN_INTERVAL contract) — a local copy of
/// worker.rs's own private parse_duration (not exported across the module
/// boundary; small enough not to be worth threading a pub through for).
fn parse_scan_interval(text: &str) -> Duration {
    let text = text.trim();
    if text.is_empty() {
        return Duration::from_secs(300);
    }
    let (digits, unit) = text.split_at(text.len().saturating_sub(1));
    match (digits.parse::<u64>(), unit) {
        (Ok(n), "h") => Duration::from_secs(n * 3600),
        (Ok(n), "m") => Duration::from_secs(n * 60),
        (Ok(n), "s") => Duration::from_secs(n),
        _ => Duration::from_secs(300),
    }
}

pub async fn payload_inventory_loop(state: AppState) {
    let interval = parse_scan_interval(&std::env::var("SCAN_INTERVAL").unwrap_or_default());
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        // #2141 already isolates the walk/classify stage per file; #2181
        // extends that posture to everything around it: a panicked
        // inventory-index or bytes-mirror phase ends neither the scan nor
        // this task, and the directories rescan wholesale next interval.
        crate::isolate::cycle("payload-inventory", run_scan(&state)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_name_recognizes_known_labels() {
        assert_eq!(payload_source_name("/dionaea-lib/binaries"), "dionaea");
        assert_eq!(payload_source_name("/cowrie-downloads"), "cowrie");
        assert_eq!(payload_source_name("/state/script-payloads"), "scripts");
        assert_eq!(payload_source_name("/mnt/custom-drop"), "custom-drop");
    }

    #[test]
    fn source_name_falls_back_to_payloads_for_root() {
        assert_eq!(payload_source_name("/"), "payloads");
    }

    #[test]
    fn human_bytes_matches_go_formatting() {
        assert_eq!(human_bytes(500), "500 B");
        assert_eq!(human_bytes(1536), "1.5 KB");
        assert_eq!(human_bytes(1024 * 1024 * 3), "3.0 MB");
    }

    #[test]
    fn a_source_with_an_empty_directory_proves_nothing() {
        let listed = vec![
            ("cowrie".to_string(), vec![PathBuf::from("/a/1")]),
            ("dionaea".to_string(), vec![PathBuf::from("/b/1")]),
            ("dionaea".to_string(), vec![]),
        ];
        assert_eq!(seen_sources(&listed), HashSet::from(["cowrie".to_string()]));
    }

    #[test]
    fn fields_unchanged_ignores_extra_stored_keys() {
        let existing = json!({"Hash": "a", "Size": 1, "GitHubAnalysisURL": "https://x"});
        let fresh = json!({"Hash": "a", "Size": 1});
        assert!(fields_unchanged(existing.as_object().unwrap(), fresh.as_object().unwrap()));
    }

    #[test]
    fn fields_unchanged_detects_a_real_change() {
        let existing = json!({"Hash": "a", "Size": 1});
        let fresh = json!({"Hash": "a", "Size": 2});
        assert!(!fields_unchanged(existing.as_object().unwrap(), fresh.as_object().unwrap()));
    }
}

#[cfg(test)]
mod alias_tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("inventory-alias-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const MD5: &str = "395e5fb381b50a61445ae4dcc8d33f53";
    const SHA: &str = "3a1f0c9b2d7e4a6f8b5c1d0e9f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c";

    #[test]
    fn md5_name_sharing_an_inode_with_a_sha256_name_is_an_alias() {
        let dir = scratch("paired");
        std::fs::write(dir.join(MD5), b"MZ").unwrap();
        std::fs::hard_link(dir.join(MD5), dir.join(SHA)).unwrap();
        let listed = vec![("dionaea".to_string(), vec![dir.join(MD5), dir.join(SHA)])];
        let (md5_by_sha, alias_paths) = sha_aliases(&listed);
        assert_eq!(md5_by_sha.get(SHA).map(String::as_str), Some(MD5));
        assert!(alias_paths.contains(&dir.join(MD5)));
        assert!(!alias_paths.contains(&dir.join(SHA)));
    }

    #[test]
    fn md5_name_without_a_sha256_link_stays_a_primary_entry() {
        let dir = scratch("unpaired");
        std::fs::write(dir.join(MD5), b"MZ").unwrap();
        let listed = vec![("dionaea".to_string(), vec![dir.join(MD5)])];
        let (md5_by_sha, alias_paths) = sha_aliases(&listed);
        assert!(md5_by_sha.is_empty());
        assert!(alias_paths.is_empty());
    }

    #[test]
    fn md5_and_sha256_with_different_inodes_are_not_aliased() {
        let dir = scratch("separate");
        std::fs::write(dir.join(MD5), b"one").unwrap();
        std::fs::write(dir.join(SHA), b"one").unwrap();
        let listed = vec![("dionaea".to_string(), vec![dir.join(MD5), dir.join(SHA)])];
        let (md5_by_sha, alias_paths) = sha_aliases(&listed);
        assert!(md5_by_sha.is_empty());
        assert!(alias_paths.is_empty());
    }
}


#[cfg(test)]
mod unnamed_capture_tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pi-unnamed-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn roots(dir: &Path) -> Vec<PathBuf> {
        vec![dir.canonicalize().unwrap()]
    }

    fn hex_sha(bytes: &[u8]) -> String {
        Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn unnamed_binary_is_keyed_by_its_content_sha256() {
        let dir = scratch("binary");
        let mut data = b"\x7fELF".to_vec();
        data.extend((0..4096u32).map(|i| (i.wrapping_mul(31) % 251) as u8));
        std::fs::write(dir.join("tmp11bq7r7w"), &data).unwrap();
        assert_eq!(unnamed_capture_key(&dir.join("tmp11bq7r7w"), &roots(&dir)), Some(hex_sha(&data)));
    }

    #[test]
    fn bytes_past_the_head_are_part_of_the_key() {
        let dir = scratch("large");
        let data: Vec<u8> = (0..(3u32 << 20)).map(|i| (i.wrapping_mul(131) % 253) as u8).collect();
        std::fs::write(dir.join("F0v2ke4eARpPLsRaG5.bin"), &data).unwrap();
        assert_eq!(unnamed_capture_key(&dir.join("F0v2ke4eARpPLsRaG5.bin"), &roots(&dir)), Some(hex_sha(&data)));
    }

    #[test]
    fn unnamed_text_is_not_a_payload() {
        let dir = scratch("text");
        std::fs::write(dir.join("page123"), b"hello world, this is a plain log line\n").unwrap();
        assert_eq!(unnamed_capture_key(&dir.join("page123"), &roots(&dir)), None);
    }

    #[test]
    fn empty_unnamed_file_is_skipped() {
        let dir = scratch("empty");
        std::fs::write(dir.join("tmp0d67lj5t"), b"").unwrap();
        assert_eq!(unnamed_capture_key(&dir.join("tmp0d67lj5t"), &roots(&dir)), None);
    }

    #[test]
    fn verdict_is_stable_across_scans() {
        let dir = scratch("cache");
        let data = b"\x7fELF-second-scan".repeat(64);
        let path = dir.join("tmpstable");
        std::fs::write(&path, &data).unwrap();
        let roots = roots(&dir);
        let first = unnamed_capture_key(&path, &roots);
        let second = unnamed_capture_key(&path, &roots);
        assert_eq!(first, Some(hex_sha(&data)));
        assert_eq!(first, second);
    }
}

#[cfg(test)]
mod unreadable_retry_tests {
    use super::*;

    #[test]
    fn unreadable_capture_is_retried_after_backoff_not_cached() {
        let dir = std::env::temp_dir().join(format!("pi-retry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tmpretry");
        let data = b"\x7fELF-retry-body".repeat(32);
        std::fs::write(&path, &data).unwrap();
        // Simulate the sensor's 0600 temp file: the read fails until the mode changes.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&path).is_ok() {
            // Running as root: permission bits do not block reads, nothing to test.
            return;
        }
        let t0 = std::time::Instant::now();
        let roots = vec![dir.canonicalize().unwrap()];
        assert_eq!(unnamed_capture_key_at(&path, &roots, t0), None);
        // Still inside the backoff window: skipped without a read.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(unnamed_capture_key_at(&path, &roots, t0 + Duration::from_secs(1)), None);
        // After the window the retry succeeds: the failure was never cached.
        let hex: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(unnamed_capture_key_at(&path, &roots, t0 + Duration::from_secs(31)), Some(hex));
    }
}
