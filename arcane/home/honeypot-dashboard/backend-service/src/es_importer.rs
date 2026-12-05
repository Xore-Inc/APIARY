//! es-results-importer (#1610 worker migration), ported from
//! analysis/es-results-importer/importer.py. Local JSON/binary result files
//! from Ghidra/sandbox/GitHub-analysis/Rev·Deck/CAPE/YARA/cowrie/reporter
//! stay the source of truth; this is a read-only secondary indexer that
//! mirrors them into Elasticsearch on a poll interval, so they're queryable
//! alongside the raw honeypot-v2-*/suricata-v2-* event stream. Runs as its
//! own compose service (see compose.yml's `backend-worker-importer`) rather
//! than folded into `backend-worker`: it needs root + DAC_READ_SEARCH to
//! read root-owned host result directories (same requirement the Python
//! service's own compose block already has), which the other loops in
//! `backend-worker` don't need and shouldn't inherit, and it needs a
//! persistent local dedup-state file, unlike every other loop in this crate
//! (all state elsewhere lives in ES).
//!
//! Change detection is mtime-based, persisted to IMPORTER_STATE: a file is
//! only re-sent once its mtime advances past what was last recorded, so a
//! steady-state pass costs one stat() per file, not one ES write. Document
//! _id is deterministic (sha256/job id/filename) so a re-sent file
//! overwrites its own document instead of duplicating it.
//!
//! Horizontal scaling (unused today — single-instance deployment — but kept
//! for parity with the Python worker's observable behavior): files are
//! partitioned across replicas by sha256(path) % SHARD_COUNT, the same
//! lock-free partitioning idea as Elasticsearch's own hash-based shard
//! routing. SHARD_INDEX defaults to the trailing "-N" of $HOSTNAME (what
//! `docker compose up --scale ...=N` assigns replicas without an explicit
//! container_name).

use base64::Engine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::AppState;

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// One result source: an env var naming the host directory to poll, the ES
/// index/label it feeds, and how to turn a matching file into one or more
/// bulk-index operations. Mirrors importer.py's SOURCES table entries
/// field-for-field.
#[derive(Clone, Copy)]
struct Source {
    env: &'static str,
    label: &'static str,
    index: &'static str,
    /// Tried in order against the parsed JSON payload; first present,
    /// non-empty value becomes the doc id. Empty slice matches
    /// reporter_metrics's `id_fields: ()` (always falls back to the
    /// filename stem, giving one stable, always-overwritten document).
    id_fields: &'static [&'static str],
    glob: &'static str,
    skip: &'static [&'static str],
    binary: bool,
    chunked: bool,
    id_suffix: Option<&'static str>,
    artifact_kind: Option<&'static str>,
    content_type: Option<&'static str>,
    aggregate_samples: Option<&'static str>,
    /// #1696: only accept filenames matching this shape. cowrie_ttylog's
    /// whole contract is "the filename already IS the content hash", but that
    /// only becomes true when cowrie closes the session and renames the file.
    /// While a session is live the file is called
    /// `YYYYMMDD-HHMMSS-<session>-<pid>i.log`, and an importer pass that
    /// lands in that window indexed it under that temporary name — creating a
    /// truncated phantom document, keyed by a string that is not a hash of
    /// anything, that no later pass ever cleans up. 3,521 of 3,713 documents
    /// in the index were such phantoms when this was found. Requiring the
    /// hash shape makes the contract enforced rather than assumed.
    content_hash_names: bool,
    /// #1611 workstream B: a plain binary source keyed by sha256(filename)
    /// rather than the filename itself (cowrie_ttylog's own convention —
    /// its filenames already ARE a content hash, so using them directly as
    /// doc ids is safe; mailoney's saved .eml filenames carry no such
    /// guarantee, so the doc id needs deriving instead — see #1611's own
    /// text: "id = sha of path so re-scans are idempotent"). The document
    /// shape is also different (body_path/eml_base64, not
    /// shasum/ttylog_base64) — see scan_source's binary branch.
    mailoney_mail: bool,
    /// Walk subdirectories instead of only the root.
    ///
    /// Every other source writes into a flat directory, and the scan was
    /// written to match. mailoney does not: its mail_storage.py files land
    /// under `<date>/<relay-ip>/<session>.eml`, so a root-only scan saw
    /// three date directories, matched no files, and created no index --
    /// which is why every captured message 404'd at
    /// GET /api/v1/mail/{session_id} with "mail body not yet imported"
    /// while 24 .eml files sat on disk (#1856). The original source's own
    /// comment flagged this as unverified against a real deployment; it is
    /// verified now, and it nests.
    recursive: bool,
}

/// #4338 addendum 2: the files a sandbox run keeps beside its result for the
/// workspace replay and the web-page analysis (`<job>.feed.jsonl`,
/// `<job>.stream-<conn>.jsonl`, `<job>.webpages.jsonl`) are served as files,
/// never indexed. Older runs named the last two `.json`, which the "*.json"
/// result glob took for results (the web-page file shares the result's job
/// id and replaced its document): those names are skipped too.
pub fn is_run_side_file(filename: &str) -> bool {
    filename.contains(".stream-tcp-") || filename.contains(".stream-udp-") || filename.ends_with(".webpages.json") || filename.ends_with(".webpages.jsonl") || filename.ends_with(".feed.jsonl")
}

const fn source(env: &'static str, label: &'static str, index: &'static str, glob: &'static str) -> Source {
    Source {
        env,
        label,
        index,
        id_fields: &[],
        glob,
        skip: &[],
        binary: false,
        chunked: false,
        content_hash_names: false,
        id_suffix: None,
        artifact_kind: None,
        content_type: None,
        aggregate_samples: None,
        mailoney_mail: false,
        recursive: false,
    }
}

/// The full source table: importer.py's 14 explicit entries, plus its
/// generated 9 (3 sandbox backends x 3 export-artifact kinds) chunked
/// sandbox-export sources. Call this once (es_importer_loop does, at
/// startup) and reuse the result — the 9 generated entries each Box::leak
/// their formatted glob string to get a `&'static str`, a one-time,
/// bounded, intentional leak for effectively-static data; calling this
/// repeatedly (e.g. once per tick) would leak on every call instead.
fn sources() -> Vec<Source> {
    let mut list = vec![
        Source { id_fields: &["sha256"], ..source("GHIDRA_RESULTS_DIR", "ghidra", "ghidra-analysis-v1", "*_ghidra.json") },
        Source {
            binary: true,
            id_suffix: Some("_ghidra_report.html"),
            artifact_kind: Some("report"),
            content_type: Some("text/html"),
            ..source("GHIDRA_RESULTS_DIR", "ghidra_report_html", "ghidra-report-artifacts-v1", "*_ghidra_report.html")
        },
        Source {
            binary: true,
            id_suffix: Some("_callgraph.svg"),
            artifact_kind: Some("callgraph"),
            content_type: Some("image/svg+xml"),
            ..source("GHIDRA_RESULTS_DIR", "ghidra_callgraph_svg", "ghidra-report-artifacts-v1", "*_callgraph.svg")
        },
        Source {
            id_fields: &["job", "sha256"],
            skip: &["status.json"],
            ..source("SANDBOX_RESULTS_DIR", "sandbox", "sandbox-analysis-v1", "*.json")
        },
        Source {
            id_fields: &["job", "sha256"],
            skip: &["status.json"],
            ..source("WINDOWS_SANDBOX_RESULTS_DIR", "sandbox", "sandbox-analysis-v1", "*.json")
        },
        Source {
            id_fields: &["job", "sha256"],
            skip: &["status.json"],
            ..source("GHOSTS_SANDBOX_RESULTS_DIR", "sandbox", "sandbox-analysis-v1", "*.json")
        },
        Source {
            id_fields: &["sha256"],
            skip: &["status.json"],
            ..source("GITHUB_ANALYSIS_RESULTS_DIR", "github_analysis", "github-analysis-v1", "*.json")
        },
        Source { id_fields: &["sha256"], ..source("REVDECK_RESULTS_DIR", "revdeck", "revdeck-analysis-v1", "*_revdeck.json") },
        // #4173: the Rev·Deck transcript keeps long tool outputs whole in a
        // sidecar beside the result (standalone and embedded), referenced from
        // the transcript by id; served by /api/v1/artifacts/ghidra/{sha}/{file}.
        Source {
            binary: true,
            id_suffix: Some("_revdeck_transcript.json"),
            artifact_kind: Some("revdeck_transcript"),
            content_type: Some("application/json"),
            ..source("REVDECK_RESULTS_DIR", "revdeck_transcript", "ghidra-report-artifacts-v1", "*_revdeck_transcript.json")
        },
        Source {
            binary: true,
            id_suffix: Some("_ghidra_revdeck_transcript.json"),
            artifact_kind: Some("ghidra_revdeck_transcript"),
            content_type: Some("application/json"),
            ..source("GHIDRA_RESULTS_DIR", "ghidra_revdeck_transcript", "ghidra-report-artifacts-v1", "*_ghidra_revdeck_transcript.json")
        },
        Source {
            id_fields: &["sha256"],
            skip: &["status.json"],
            ..source("CAPE_RESULTS_DIR", "cape", "cape-analysis-v1", "*_cape.json")
        },
        Source {
            binary: true,
            content_hash_names: true,
            ..source("COWRIE_TTYLOG_DIR", "cowrie_ttylog", "cowrie-ttylog-v1", "*")
        },
        // #1611 workstream B: mailoney's full .eml bodies — the ES event
        // document's own "mail-body" line carries session_id AND body_path
        // as sibling fields (mailoney/json_log_patch.py's _emit_json_event
        // call), but body_path is a relative path this worker resolves to
        // actual bytes. src/mail.rs's GET /api/v1/mail/{session_id} does
        // the two-step join: honeypot-v2-* for session_id -> body_path,
        // then this index for body_path -> content.
        //
        // #1856: the original entry assumed a flat directory and its own
        // comment said so was unverified. It is verified now, and it is
        // wrong: mail_storage.py writes `<date>/<relay-ip>/<session>.eml`,
        // so the root-only scan matched nothing, the index was never
        // created, and every captured message 404'd while the files sat on
        // disk. `recursive` walks the tree, and the join key is the path
        // relative to the root — which is exactly the string the sensor
        // writes into honeypot.body_path, so the two sides now agree.
        Source {
            binary: true,
            mailoney_mail: true,
            recursive: true,
            ..source("MAILONEY_MAIL_DIR", "mailoney_mail", "mailoney-mail-v1", "*")
        },
        Source { id_fields: &[], ..source("REPORTER_METRICS_DIR", "reporter_metrics", "reporter-metrics-v1", "metrics.json") },
        Source {
            aggregate_samples: Some("samples"),
            ..source("YARA_RESULTS_DIR", "yara", "yara-analysis-v1", "results.json")
        },
    ];

    // #4102 phase 3: CAPE's results directory also carries run artifacts now (the
    // run's capture and TLS key log, named by the sample's sha256).
    const SANDBOX_ENVS: &[&str] = &["SANDBOX_RESULTS_DIR", "WINDOWS_SANDBOX_RESULTS_DIR", "GHOSTS_SANDBOX_RESULTS_DIR", "CAPE_RESULTS_DIR"];
    const EXPORT_KINDS: &[(&str, &str, &str)] = &[
        (".host.pcap", "host_pcap", "application/vnd.tcpdump.pcap"),
        (".guest.pcap", "guest_pcap", "application/vnd.tcpdump.pcap"),
        (".diagnostics.zip", "diagnostics", "application/zip"),
        (".sslkeys.log", "ssl_keys", "text/plain"),
        // #4227: the Windows runner's screenshot contact sheet and the frames.
        (".screenshots.png", "screenshots", "image/png"),
        (".screenshots.zip", "screenshots_zip", "application/zip"),
    ];
    for env in SANDBOX_ENVS {
        for (suffix, kind, content_type) in EXPORT_KINDS {
            list.push(Source {
                chunked: true,
                id_suffix: Some(suffix),
                artifact_kind: Some(kind),
                content_type: Some(content_type),
                glob: Box::leak(format!("*{suffix}").into_boxed_str()),
                ..source(env, "sandbox_export", "sandbox-export-artifacts-v1", "")
            });
        }
    }
    list
}

/// importer.py's glob patterns are all either "*" (match everything),
/// "*<suffix>" (suffix match), or an exact filename — no other glob syntax
/// appears anywhere in SOURCES, so a full glob crate would be overkill.
fn glob_matches(pattern: &str, filename: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return filename.ends_with(suffix);
    }
    filename == pattern
}

fn owns(path: &Path, shard_count: u64, shard_index: u64) -> bool {
    if shard_count <= 1 {
        return true;
    }
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(path.to_string_lossy().as_bytes());
    // Python: int(hexdigest, 16) % SHARD_COUNT — the full 256-bit digest
    // mod a small integer only needs the digest's low bytes; take it as a
    // big-endian number mod shard_count via repeated remainder folding,
    // exactly reproducing Python's arbitrary-precision `%`.
    let mut remainder: u64 = 0;
    for byte in digest.iter() {
        remainder = (remainder * 256 + *byte as u64) % shard_count;
    }
    remainder == shard_index
}

fn shard_index_default() -> u64 {
    let hostname = env_or("HOSTNAME", "");
    if let Some(dash) = hostname.rfind('-') {
        if let Ok(n) = hostname[dash + 1..].parse::<u64>() {
            return n;
        }
    }
    0
}

/// Mirrors importer.py's doc_id(): `value = payload.get(field); if value:
/// ...` — any Python-truthy scalar (a non-empty string, a nonzero number,
/// `true`) is coerced into the id, not just JSON strings. A numeric
/// id_field value (e.g. {"sha256": 12345}) must produce the same id here
/// as it does there, or the two importers mint different doc ids for the
/// same file.
fn first_present(payload: &Value, fields: &[&str]) -> Option<String> {
    fields.iter().find_map(|field| match payload.get(*field) {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Value::Number(n)) if n.as_f64() != Some(0.0) => Some(n.to_string()),
        Some(Value::Bool(true)) => Some("True".to_string()),
        _ => None,
    })
}

fn doc_id(source: &Source, payload: &Value, path: &Path) -> String {
    if let Some(value) = first_present(payload, source.id_fields) {
        return format!("{}:{value}", source.label);
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
    format!("{}:{stem}", source.label)
}

/// Field-presence helper mirroring Python's `a or b or c` truthy-chain:
/// an empty string is not "present" and falls through to the next field,
/// same as first_present() above but for a plain string (not a doc-id).
fn first_non_empty_str<'a>(payload: &'a Value, fields: &[&str]) -> Option<&'a str> {
    fields.iter().find_map(|field| payload[*field].as_str().filter(|v| !v.is_empty()))
}

fn build_document(source: &Source, payload: &Value) -> Value {
    let mut doc = json!({
        source.label: payload,
        "event": {"category": source.label},
    });
    if let Some(ts) = first_non_empty_str(payload, &["completed_at", "updated_at", "requested_at"]) {
        doc["@timestamp"] = json!(ts);
    }
    if let Some(sha256) = first_non_empty_str(payload, &["sha256", "payload_sha256"]) {
        doc["file"] = json!({"hash": {"sha256": sha256}});
    }
    for field in ["exit_status", "risk_level", "risk_score", "family", "platform"] {
        if !payload[field].is_null() && payload[field] != json!("") {
            doc[field] = payload[field].clone();
        }
    }
    if source.label == "sandbox" {
        if let Some(family) = payload["classification"]["family"].as_str() {
            doc["family"] = json!(family);
        }
    }
    if source.label == "github_analysis" {
        if let Some(level) = payload["verdict"]["level"].as_str() {
            doc["risk_level"] = json!(level);
        }
    }
    doc
}

/// One pending bulk-index operation plus the dedup-state key/mtime it's
/// associated with — several actions can share one (key, mtime) pair
/// (chunked artifacts, aggregate_samples fan-out), matching importer.py's
/// (key, mtime, action) triples.
struct Pending {
    key: String,
    mtime: f64,
    index: &'static str,
    id: String,
    doc: Value,
}

/// A chunked artifact (a sandbox export) a pass will stream (#4312/#4317).
/// Only its metadata is held: the bytes are read one CHUNK_BYTES window at a
/// time while it is indexed, one chunk per request, so the importer's memory
/// no longer grows with the size or the number of the exports waiting.
#[derive(Clone, Debug)]
struct ChunkedFile {
    key: String,
    mtime: f64,
    path: PathBuf,
    size: u64,
    index: &'static str,
    job: String,
    kind: &'static str,
    filename: String,
    content_type: Option<&'static str>,
}

impl ChunkedFile {
    fn total_chunks(&self) -> usize {
        (self.size as usize).div_ceil(CHUNK_BYTES).max(1)
    }

    /// The file still has the size and mtime it was scanned with.
    fn unchanged(&self) -> bool {
        self.path.metadata().is_ok_and(|m| m.len() == self.size && mtime_secs(&m) == self.mtime)
    }
}

/// Reads one chunked artifact a window at a time and yields each chunk's
/// document. Holds one buffer of CHUNK_BYTES, never the file.
struct ChunkReader {
    file: fs::File,
    meta: ChunkedFile,
    next: usize,
    buffer: Vec<u8>,
    imported_at: String,
}

impl ChunkReader {
    fn open(meta: ChunkedFile) -> Result<Self, String> {
        let file = fs::File::open(&meta.path).map_err(|e| format!("cannot open: {e}"))?;
        let buffer = vec![0u8; (meta.size as usize).min(CHUNK_BYTES)];
        Ok(ChunkReader { file, meta, next: 0, buffer, imported_at: chrono::Utc::now().to_rfc3339() })
    }

    /// The next chunk's `(id, document)`, `None` after the last one, or an
    /// error when the file shrank or could not be read: none of a partial
    /// set may count as imported (the reader refuses a partial set, and the
    /// file's dedup state is not recorded, so a later pass sends it whole).
    fn next_chunk(&mut self) -> Option<Result<(String, Value), String>> {
        let total = self.meta.total_chunks();
        if self.next >= total {
            return None;
        }
        let index = self.next;
        self.next += 1;
        let expected = (self.meta.size as usize - index * CHUNK_BYTES).min(CHUNK_BYTES);
        let mut filled = 0usize;
        while filled < expected {
            match self.file.read(&mut self.buffer[filled..expected]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Some(Err(format!("read failed at chunk {index}: {error}"))),
            }
        }
        if filled != expected {
            return Some(Err(format!("the file shrank mid-read (chunk {index} has {filled} of {expected} bytes)")));
        }
        let meta = &self.meta;
        let doc = json!({
            "job": meta.job,
            "kind": meta.kind,
            "filename": meta.filename,
            "content_type": meta.content_type,
            "chunk_index": index,
            "total_chunks": total,
            "size_bytes": meta.size,
            "imported_at": self.imported_at,
            "data_base64": base64::engine::general_purpose::STANDARD.encode(&self.buffer[..filled]),
        });
        Some(Ok((format!("{}:{}:{index}", meta.job, meta.kind), doc)))
    }
}

/// What one source's scan found: documents to send now, chunked artifacts
/// to stream, and files refused for good (their state is recorded so they
/// are not read again until they change).
#[derive(Default)]
struct Scan {
    pending: Vec<Pending>,
    chunked: Vec<ChunkedFile>,
    refused: Vec<(String, f64)>,
}

const MAX_TTYLOG_BYTES: u64 = 20 * 1024 * 1024;
/// Largest analyzer result (sandbox, Ghidra, GitHub analysis, Rev·Deck, CAPE,
/// any plain JSON source) the importer indexes, #4196. A JSON tree costs five
/// to twenty times its file size here, and Elasticsearch then serves the
/// document whole to every list read: the 87 MB CAPE result that was indexed
/// OOM-killed the backend's store list. The analyzers bound their own output
/// (the CAPE worker at 16 MB, #4197); a file above this is skipped with a
/// warning, the same way the workbench reconcile refuses it.
pub(crate) const MAX_RESULT_DOC_BYTES: u64 = 32 * 1024 * 1024;
const CHUNK_BYTES: usize = 8 * 1024 * 1024;
/// Largest sandbox export (host/guest pcap, diagnostics, screenshots) the
/// importer indexes. Above it the file is refused with its size and the cap
/// in the log and recorded as handled, so it is not re-read every pass
/// (#4312); the artifact download route serves up to the same size.
const MAX_CHUNKED_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
/// Largest `_bulk` body the importer sends (#4312). Elasticsearch refuses a
/// request above `http.max_content_length` (100 MB by default) whole, and a
/// refused request failed every document in it on every pass.
const MAX_BULK_BODY_BYTES: usize = 16 * 1024 * 1024;

fn mtime_secs(metadata: &fs::Metadata) -> f64 {
    metadata.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Ports scan_source: walks root for files matching source.glob, skips
/// unchanged (state[key] == mtime) and unowned (sharding) files, and
/// returns pending bulk operations for the rest. Deliberately does not
/// touch `state` itself — the caller only records a file as imported once
/// the bulk write actually confirms it, so a transient ES error retries
/// next pass instead of being silently swallowed.
/// #1696: a lowercase 64-character hex string, i.e. a rendered sha256 and
/// nothing else. Deliberately strict — cowrie's in-progress ttylog names
/// (`20260811-170124-None-48166i.log`) must not pass, and neither should any
/// other transient the sensor happens to leave in that directory.
fn is_content_hash_name(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// How deep a `recursive` source is allowed to walk.
///
/// mailoney needs two levels (`<date>/<relay-ip>/`). The bound exists so a
/// symlink loop or an unexpected tree in a sensor volume cannot turn one
/// importer pass into an unbounded walk — the scan runs on a timer against
/// directories the honeypot writes, which is exactly where a surprise
/// directory shape shows up.
const MAX_SCAN_DEPTH: usize = 4;

/// Every file at or below `root`, sorted, bounded by `MAX_SCAN_DEPTH`.
/// A non-recursive source stops at the root, which is what every source
/// other than mailoney_mail wants.
fn walk_files(root: &Path, recursive: bool, depth: usize) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir(root) else { return files };
    let mut paths: Vec<PathBuf> = entries.filter_map(|entry| entry.ok()).map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            if recursive && depth + 1 < MAX_SCAN_DEPTH {
                files.extend(walk_files(&path, recursive, depth + 1));
            }
            continue;
        }
        files.push(path);
    }
    files
}

/// Rough resident size of a base64-encoded payload held as a JSON string —
/// 4 chars per 3 bytes. Exact for STANDARD (no line wrapping); used only
/// for #1978's pending-byte budget, where a constant-factor nudge is noise.
fn encoded_estimate(bytes: usize) -> usize {
    bytes.div_ceil(3).max(1) * 4
}

/// #1978: how much bulk payload one scan pass may hold resident before
/// further files are deferred to the next pass. mtime dedup makes deferral
/// free — an unclaimed file's key was never recorded, so it retries whole
/// next pass. 0 disables the cap. Chunked artifacts are not held at all any
/// more (#4312, they stream), so this bounds ttylogs, mail, and JSON
/// results. It used to be 512 MiB, the whole memory limit of the importer
/// container, and the pass's bulk body came on top of it. 64 MiB is above
/// any single guarded file (a ttylog is at most ~27 MB encoded), so the
/// budget only trims aggregates, never one file by itself.
const DEFAULT_MAX_PENDING_BYTES: u64 = 64 * 1024 * 1024;

fn max_pending_bytes_from_env() -> u64 {
    env_u64("IMPORTER_MAX_PENDING_BYTES", DEFAULT_MAX_PENDING_BYTES)
}

fn scan_source(
    source: &Source,
    root: &Path,
    state: &HashMap<String, f64>,
    shard_count: u64,
    shard_index: u64,
    max_pending_bytes: u64,
) -> Scan {
    let mut scan = Scan::default();
    let pending = &mut scan.pending;
    let mut pending_bytes = 0usize;
    let paths = walk_files(root, source.recursive, 0);

    for path in paths {
        let Some(filename) = path.file_name().and_then(|n| n.to_str()) else { continue };
        // The join key for a nested source is the path relative to the
        // root, because that is the string the sensor itself records.
        let relative = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().to_string();
        if !path.is_file() || !glob_matches(source.glob, filename) || source.skip.contains(&filename) || is_run_side_file(filename) {
            continue;
        }
        // #1696: a source whose ids are content hashes must not index a file
        // that has not been given its hash name yet — see Source's own field.
        if source.content_hash_names && !is_content_hash_name(filename) {
            continue;
        }
        if !owns(&path, shard_count, shard_index) {
            continue;
        }
        let key = path.to_string_lossy().to_string();
        let Ok(metadata) = path.metadata() else { continue };
        let mtime = mtime_secs(&metadata);
        if state.get(&key).is_some_and(|&m| m == mtime) {
            continue;
        }

        // #1978: claimed-before-budget means a single oversized file still
        // goes through (the per-source byte guards bound it); the cap only
        // stops further files from piling onto an already-heavy pass.
        if max_pending_bytes > 0 && pending_bytes >= max_pending_bytes as usize {
            tracing::info!(
                source = source.label,
                path = %path.display(),
                budget = max_pending_bytes,
                "deferring file past the pending-byte budget to the next pass"
            );
            continue;
        }

        if let Some(samples_key) = source.aggregate_samples {
            let Ok(text) = fs::read_to_string(&path) else { continue };
            pending_bytes += text.len();
            let Ok(payload) = serde_json::from_str::<Value>(&text) else {
                tracing::warn!(source = source.label, path = %path.display(), "skipping unreadable file");
                continue;
            };
            let updated_at = payload["updated_at"].clone();
            let mut report_context = payload.clone();
            if let Some(obj) = report_context.as_object_mut() {
                obj.remove(samples_key);
            }
            if let Some(samples) = payload[samples_key].as_object() {
                for (sample_id, sample) in samples {
                    if !sample.is_object() {
                        continue;
                    }
                    let sha256 = sample["sha256"].as_str().unwrap_or(sample_id).to_string();
                    let mut sample_doc = sample.clone();
                    sample_doc["report_updated_at"] = updated_at.clone();
                    let doc = json!({
                        source.label: sample_doc,
                        "report": report_context,
                        "event": {"category": source.label},
                        "@timestamp": updated_at,
                        "file": {"hash": {"sha256": sha256}},
                    });
                    pending.push(Pending { key: key.clone(), mtime, index: source.index, id: format!("{}:{sample_id}", source.label), doc });
                }
            }
            continue;
        }

        if source.chunked {
            let size = metadata.len();
            if size == 0 {
                continue;
            }
            if size > MAX_CHUNKED_ARTIFACT_BYTES {
                tracing::warn!(
                    source = source.label,
                    path = %path.display(),
                    size,
                    cap = MAX_CHUNKED_ARTIFACT_BYTES,
                    "refusing a sandbox export above the import cap (#4312); recorded, not retried until the file changes"
                );
                scan.refused.push((key, mtime));
                continue;
            }
            // #4312: nothing is read here. The pass streams the file one
            // chunk per request, so it does not count against the budget.
            let suffix = source.id_suffix.unwrap_or("");
            scan.chunked.push(ChunkedFile {
                key,
                mtime,
                path: path.clone(),
                size,
                index: source.index,
                job: filename.strip_suffix(suffix).unwrap_or(filename).to_string(),
                kind: source.artifact_kind.unwrap_or(""),
                filename: filename.to_string(),
                content_type: source.content_type,
            });
            continue;
        }

        if source.binary {
            let size = metadata.len();
            if size > MAX_TTYLOG_BYTES {
                tracing::warn!(
                    source = source.label,
                    path = %path.display(),
                    size,
                    cap = MAX_TTYLOG_BYTES,
                    "refusing a binary file above the import cap; recorded, not retried until the file changes"
                );
                scan.refused.push((key, mtime));
                continue;
            }
            let Ok(raw) = fs::read(&path) else {
                tracing::warn!(source = source.label, path = %path.display(), "skipping unreadable file");
                continue;
            };
            // #1978: the encoded ttylog/report string is the resident cost.
            pending_bytes += encoded_estimate(raw.len());
            let now = chrono::Utc::now().to_rfc3339();
            let (id, doc) = if let Some(suffix) = source.id_suffix {
                let sha256 = filename.strip_suffix(suffix).unwrap_or(filename).to_string();
                let kind = source.artifact_kind.unwrap_or("");
                (
                    format!("{sha256}:{kind}"),
                    json!({
                        "sha256": sha256,
                        "kind": kind,
                        "filename": filename,
                        "content_type": source.content_type,
                        "size_bytes": raw.len(),
                        "imported_at": now,
                        "data_base64": base64::engine::general_purpose::STANDARD.encode(&raw),
                    }),
                )
            } else if source.mailoney_mail {
                // #1611 workstream B: doc id is sha256(path), not the path
                // itself — unlike cowrie's ttylog names, mailoney's saved
                // filenames carry no content-hash guarantee, so the path is
                // what needs hashing for a stable, idempotent id.
                //
                // #1856: that path is the one relative to the source root,
                // not the bare filename. mailoney writes
                // `<date>/<relay-ip>/<session>.eml` into honeypot.body_path,
                // so hashing the basename produced an id and a body_path
                // that mail.rs could never match even once the file was
                // found.
                use sha2::{Digest, Sha256};
                let digest = Sha256::digest(relative.as_bytes());
                let id_hash: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                (
                    id_hash,
                    json!({
                        "body_path": relative,
                        "size_bytes": raw.len(),
                        "imported_at": now,
                        "eml_base64": base64::engine::general_purpose::STANDARD.encode(&raw),
                    }),
                )
            } else {
                (
                    filename.to_string(),
                    json!({
                        "shasum": filename,
                        "size_bytes": raw.len(),
                        "imported_at": now,
                        "ttylog_base64": base64::engine::general_purpose::STANDARD.encode(&raw),
                    }),
                )
            };
            pending.push(Pending { key: key.clone(), mtime, index: source.index, id, doc });
            continue;
        }

        if oversized_result(metadata.len()) {
            tracing::warn!(
                source = source.label,
                path = %path.display(),
                size = metadata.len(),
                cap = MAX_RESULT_DOC_BYTES,
                "skipping a result file above the import cap (#4196); the analyzer must bound its output"
            );
            scan.refused.push((key, mtime));
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            tracing::warn!(source = source.label, path = %path.display(), "skipping unreadable file");
            continue;
        };
        let Ok(payload) = serde_json::from_str::<Value>(&text) else {
            tracing::warn!(source = source.label, path = %path.display(), "skipping unreadable file");
            continue;
        };
        // Counted like the other kinds: the parsed tree is at least as
        // large as the text.
        pending_bytes += text.len();
        let id = doc_id(source, &payload, &path);
        let doc = build_document(source, &payload);
        pending.push(Pending { key, mtime, index: source.index, id, doc });
    }
    scan
}

/// Whether a plain JSON result is too large to import (#4196).
fn oversized_result(size: u64) -> bool {
    size > MAX_RESULT_DOC_BYTES
}

/// Only advance state[key] for keys whose every pending action succeeded —
/// a chunked/aggregate file's multiple actions share one key, so advancing
/// on the first success (rather than requiring all of them) risks marking
/// the whole file imported while an earlier action actually failed, which
/// would then never be retried (its mtime wouldn't change again).
fn advance_state_after_bulk(pending: &[Pending], failed_ids: &std::collections::HashSet<String>, state: &mut HashMap<String, f64>) {
    let failed_keys: std::collections::HashSet<&str> =
        pending.iter().filter(|p| failed_ids.contains(&p.id)).map(|p| p.key.as_str()).collect();
    for p in pending {
        if !failed_keys.contains(p.key.as_str()) {
            state.insert(p.key.clone(), p.mtime);
        }
    }
}

// #1716: the per-recording attribution join that lived here is gone.
//
// It denormalized src_ip/country/session onto each `cowrie-ttylog-v1`
// document so the recordings list could render them without a per-row
// lookup. That list now pages over `cowrie.log.closed` events instead, one
// row per session, because the ttylog index is content-addressed and cannot
// answer "who ran this" for a document that thousands of different sessions
// produced (#1716). Nothing reads those fields any more, so computing them
// on every import was two Elasticsearch queries per batch for dead data.
//
// The documents already written keep their fields; they are simply ignored.

async fn run_pass(state: &AppState, sources: &[Source], dedup: &mut HashMap<String, f64>, shard_count: u64, shard_index: u64, max_pending_bytes: u64) -> u64 {
    let mut total = 0u64;
    for &source in sources {
        let root = env_or(source.env, "");
        if root.is_empty() {
            continue;
        }
        let root_path = PathBuf::from(&root);
        if !root_path.is_dir() {
            continue;
        }
        let label = source.label;
        let dedup_snapshot = dedup.clone();
        let scan = tokio::task::spawn_blocking({
            let root_path = root_path.clone();
            move || scan_source(&source, &root_path, &dedup_snapshot, shard_count, shard_index, max_pending_bytes)
        })
        .await
        .unwrap_or_default();
        // A refused file was logged with its reason by the scan; recording
        // it is what keeps the next pass from reading it again (#4312).
        for (key, mtime) in scan.refused {
            dedup.insert(key, mtime);
        }
        let pending = scan.pending;
        if !pending.is_empty() {
            // #1978: borrow the documents instead of cloning every Value.
            // #4312: and send them in bounded requests, never one body for
            // the whole source.
            let ops: Vec<(&str, &str, &Value)> = pending.iter().map(|p| (p.index, p.id.as_str(), &p.doc)).collect();
            match state.es.bulk_index_bounded(ops, MAX_BULK_BODY_BYTES).await {
                Ok(failed) => {
                    if !failed.is_empty() {
                        tracing::warn!(source = label, count = failed.len(), "document(s) failed to index, will retry next pass");
                    }
                    let indexed = pending.len() as u64 - failed.len() as u64;
                    advance_state_after_bulk(&pending, &failed, dedup);
                    total += indexed;
                    if indexed > 0 {
                        tracing::info!(source = label, indexed, "es-results-importer: indexed document(s)");
                    }
                }
                Err(error) => tracing::warn!(source = label, %error, "bulk index request failed, will retry next pass"),
            }
        }
        drop(pending);
        for file in scan.chunked {
            match stream_chunked(state, file.clone()).await {
                Ok(chunks) => {
                    dedup.insert(file.key.clone(), file.mtime);
                    total += chunks as u64;
                    tracing::info!(source = label, path = %file.path.display(), size = file.size, chunks, "es-results-importer: streamed artifact");
                }
                Err(reason) => {
                    tracing::warn!(source = label, path = %file.path.display(), size = file.size, %reason, "artifact not imported, will retry next pass");
                }
            }
        }
    }
    total
}

/// Indexes one chunked artifact a chunk at a time (#4312/#4317): one
/// CHUNK_BYTES window is read, encoded and sent as its own request before
/// the next one is read, so the importer holds about three copies of one
/// chunk (bytes, base64, request body) whatever the file's size. Returns the
/// number of chunks, or why the file is not imported this pass. Its state is
/// recorded by the caller only on success, and only if the file did not
/// change while it was read.
async fn stream_chunked(state: &AppState, file: ChunkedFile) -> Result<usize, String> {
    let mut reader = tokio::task::spawn_blocking({
        let file = file.clone();
        move || ChunkReader::open(file)
    })
    .await
    .map_err(|e| format!("reader task failed: {e}"))??;
    let mut chunks = 0usize;
    loop {
        let (back, next) = tokio::task::spawn_blocking(move || {
            let next = reader.next_chunk();
            (reader, next)
        })
        .await
        .map_err(|e| format!("reader task failed: {e}"))?;
        reader = back;
        let Some(next) = next else { break };
        let (id, doc) = next?;
        let failed = state
            .es
            .bulk_index(vec![(file.index, id.as_str(), &doc)])
            .await
            .map_err(|e| format!("bulk request failed at chunk {chunks}: {e}"))?;
        if !failed.is_empty() {
            return Err(format!("chunk {chunks} of {} was not indexed", file.total_chunks()));
        }
        chunks += 1;
    }
    if !file.unchanged() {
        return Err("the file changed while it was read".to_string());
    }
    Ok(chunks)
}

fn load_state(path: &Path) -> HashMap<String, f64> {
    fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_state(path: &Path, state: &HashMap<String, f64>) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(body) = serde_json::to_string(state) {
        let tmp = path.with_extension("tmp");
        if fs::write(&tmp, body).is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }
}

pub async fn es_importer_loop(state: AppState) {
    let interval = Duration::from_secs(env_u64("IMPORT_INTERVAL", 300));
    let state_path = PathBuf::from(env_or("IMPORTER_STATE", "/state-importer/es-results-importer.json"));
    let max_pending_bytes = max_pending_bytes_from_env();
    let shard_count = env_u64("SHARD_COUNT", 1).max(1);
    let shard_index = std::env::var("SHARD_INDEX").ok().and_then(|v| v.parse().ok()).unwrap_or_else(shard_index_default) % shard_count;

    tracing::info!(shard_index, shard_count, "es-results-importer starting");
    let all_sources = sources();
    let mut dedup = load_state(&state_path);
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        // #2181: scan_source already isolates per source (spawn_blocking +
        // JoinHandle default), so this boundary covers everything around it
        // — the bulk-index phase and the in-memory dedup updates. A panicked
        // pass loses only progress since the last save; documents are keyed
        // by stable ids and re-import overwrites rather than duplicates.
        let before = dedup.clone();
        crate::isolate::cycle(
            "es-results-importer",
            run_pass(&state, &all_sources, &mut dedup, shard_count, shard_index, max_pending_bytes),
        )
        .await
        .unwrap_or(0);
        // #4312: a refused file changes the state without indexing anything.
        if dedup != before {
            save_state(&state_path, &dedup);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(key: &str, id: &str) -> Pending {
        Pending { key: key.to_string(), mtime: 1.0, index: "test-v1", id: id.to_string(), doc: json!({}) }
    }

    /// A scratch directory scan_source() can read real files from — each
    /// test picks a distinct `name` (cargo test runs all tests in one
    /// process, parallel by default) and the directory is removed on drop,
    /// so a failed run doesn't leave stray fixtures behind either.
    struct TmpDir(PathBuf);
    impl TmpDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("es_importer_test_{name}"));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TmpDir(dir)
        }
        fn write(&self, filename: &str, contents: &[u8]) -> PathBuf {
            let path = self.0.join(filename);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, contents).unwrap();
            path
        }
    }
    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn no_state() -> HashMap<String, f64> {
        HashMap::new()
    }

    /// Every chunk document a pass would stream for the scan's chunked
    /// artifacts, read with the same ChunkReader the pass uses.
    fn streamed(scan: Scan) -> Vec<Pending> {
        let mut out = Vec::new();
        for file in scan.chunked {
            let mut reader = ChunkReader::open(file.clone()).expect("open");
            while let Some(next) = reader.next_chunk() {
                let (id, doc) = next.expect("chunk");
                out.push(Pending { key: file.key.clone(), mtime: file.mtime, index: file.index, id, doc });
            }
        }
        out
    }

    fn pcap_source() -> Source {
        Source {
            chunked: true,
            id_suffix: Some(".host.pcap"),
            artifact_kind: Some("host_pcap"),
            content_type: Some("application/vnd.tcpdump.pcap"),
            ..source("X", "sandbox_export", "sandbox-export-artifacts-v1", "*.host.pcap")
        }
    }

    #[test]
    fn scan_source_plain_json_computes_doc_id_and_document_from_the_file() {
        let dir = TmpDir::new("plain_json");
        dir.write("abc_ghidra.json", br#"{"sha256": "abc", "completed_at": "2026-01-01T00:00:00Z"}"#);
        let src = Source { id_fields: &["sha256"], ..source("X", "ghidra", "ghidra-analysis-v1", "*_ghidra.json") };
        let pending = scan_source(&src, &dir.0, &no_state(), 1, 0, u64::MAX).pending;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "ghidra:abc");
        assert_eq!(pending[0].doc["@timestamp"], "2026-01-01T00:00:00Z");
        assert_eq!(pending[0].doc["ghidra"]["sha256"], "abc");
    }

    #[test]
    fn scan_source_skips_a_result_above_the_import_cap() {
        // #4196: an 87 MB CAPE result. The file is sparse (set_len), so the
        // fixture costs no disk; were it read, it would not parse either.
        let dir = TmpDir::new("oversized_result");
        let big = dir.write("abc_cape.json", b"{");
        fs::OpenOptions::new().write(true).open(&big).unwrap().set_len(87_208_255).unwrap();
        dir.write("def_cape.json", br#"{"sha256": "def", "completed_at": "2026-12-01T00:00:00Z"}"#);
        let src = Source { id_fields: &["sha256"], ..source("X", "cape", "cape-analysis-v1", "*_cape.json") };
        let pending = scan_source(&src, &dir.0, &no_state(), 1, 0, u64::MAX).pending;
        let ids: Vec<&str> = pending.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["cape:def"], "only the result within the cap is imported");
        assert!(oversized_result(MAX_RESULT_DOC_BYTES + 1) && !oversized_result(MAX_RESULT_DOC_BYTES));
    }

    #[test]
    fn scan_source_skips_a_file_whose_mtime_is_already_in_state() {
        let dir = TmpDir::new("mtime_skip");
        let path = dir.write("abc_ghidra.json", br#"{"sha256": "abc"}"#);
        let mtime = mtime_secs(&fs::metadata(&path).unwrap());
        let src = Source { id_fields: &["sha256"], ..source("X", "ghidra", "ghidra-analysis-v1", "*_ghidra.json") };
        let mut state = no_state();
        state.insert(path.to_string_lossy().to_string(), mtime);
        assert!(scan_source(&src, &dir.0, &state, 1, 0, u64::MAX).pending.is_empty());
    }

    #[test]
    fn scan_source_binary_ttylog_encodes_the_whole_file_as_base64() {
        let dir = TmpDir::new("binary_ttylog");
        dir.write("deadbeef", b"raw ttylog bytes");
        let src = Source { binary: true, ..source("X", "cowrie_ttylog", "cowrie-ttylog-v1", "*") };
        let pending = scan_source(&src, &dir.0, &no_state(), 1, 0, u64::MAX).pending;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "deadbeef");
        assert_eq!(pending[0].doc["shasum"], "deadbeef");
        assert_eq!(pending[0].doc["ttylog_base64"], base64::engine::general_purpose::STANDARD.encode(b"raw ttylog bytes"));
    }

    #[test]
    fn scan_source_content_hash_names_skips_cowries_in_progress_ttylog() {
        // #1696: cowrie names a live session's ttylog
        // YYYYMMDD-HHMMSS-<session>-<pid>i.log and only renames it to the
        // content hash on close. Indexing the former produced a truncated
        // phantom document keyed by a string that hashes nothing — 95% of the
        // index when this was found.
        let dir = TmpDir::new("ttylog_in_progress");
        let closed = "a".repeat(64);
        dir.write(&closed, b"finished recording");
        dir.write("20260811-170124-None-48166i.log", b"still being written");
        let src = Source {
            binary: true,
            content_hash_names: true,
            ..source("X", "cowrie_ttylog", "cowrie-ttylog-v1", "*")
        };
        let pending = scan_source(&src, &dir.0, &no_state(), 1, 0, u64::MAX).pending;
        assert_eq!(pending.len(), 1, "only the renamed, closed recording is indexable");
        assert_eq!(pending[0].id, closed);
    }

    #[test]
    fn is_content_hash_name_accepts_only_lowercase_sha256() {
        assert!(is_content_hash_name(&"0".repeat(64)));
        assert!(is_content_hash_name(&"abcdef0123456789".repeat(4)));
        assert!(!is_content_hash_name(&"A".repeat(64)), "uppercase is not the rendered form");
        assert!(!is_content_hash_name(&"g".repeat(64)), "non-hex");
        assert!(!is_content_hash_name(&"a".repeat(63)), "too short");
        assert!(!is_content_hash_name(&"a".repeat(65)), "too long");
        assert!(!is_content_hash_name("20260811-170124-None-48166i.log"));
    }

    #[test]
    fn scan_source_binary_with_id_suffix_derives_sha256_and_kind_from_the_filename() {
        let dir = TmpDir::new("binary_report_html");
        dir.write("abc123_ghidra_report.html", b"<html></html>");
        let src = Source {
            binary: true,
            id_suffix: Some("_ghidra_report.html"),
            artifact_kind: Some("report"),
            content_type: Some("text/html"),
            ..source("X", "ghidra_report_html", "ghidra-report-artifacts-v1", "*_ghidra_report.html")
        };
        let pending = scan_source(&src, &dir.0, &no_state(), 1, 0, u64::MAX).pending;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "abc123:report");
        assert_eq!(pending[0].doc["sha256"], "abc123");
        assert_eq!(pending[0].doc["kind"], "report");
        assert_eq!(pending[0].doc["content_type"], "text/html");
    }

    #[test]
    fn revdeck_transcript_sidecars_are_artifacts_and_never_rows_of_the_result_indices() {
        // #4173: the transcript sidecar must land in the artifact store under
        // the result's sha256, and the result globs must not pick it up as a
        // second (malformed) Rev·Deck or Ghidra result.
        let sha = "a".repeat(64);
        let list = sources();
        let standalone = list.iter().find(|s| s.label == "revdeck_transcript").expect("standalone source");
        let embedded = list.iter().find(|s| s.label == "ghidra_revdeck_transcript").expect("embedded source");
        for (src, name, kind) in [
            (standalone, format!("{sha}_revdeck_transcript.json"), "revdeck_transcript"),
            (embedded, format!("{sha}_ghidra_revdeck_transcript.json"), "ghidra_revdeck_transcript"),
        ] {
            let dir = TmpDir::new(kind);
            dir.write(&name, br#"{"outputs":{"o1":"long"}}"#);
            let pending = scan_source(src, &dir.0, &no_state(), 1, 0, u64::MAX).pending;
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].index, "ghidra-report-artifacts-v1");
            assert_eq!(pending[0].id, format!("{sha}:{kind}"));
            assert_eq!(pending[0].doc["sha256"], sha.as_str());
            assert_eq!(pending[0].doc["filename"], name.as_str());
            assert_eq!(pending[0].doc["content_type"], "application/json");
        }
        for result in list.iter().filter(|s| s.label == "revdeck" || s.label == "ghidra") {
            assert!(!glob_matches(result.glob, &format!("{sha}_revdeck_transcript.json")));
            assert!(!glob_matches(result.glob, &format!("{sha}_ghidra_revdeck_transcript.json")));
        }
    }

    #[test]
    fn scan_source_mailoney_mail_ids_by_sha256_of_the_filename_not_the_filename_itself() {
        // #1611 workstream B: mailoney's saved filenames carry no
        // content-hash guarantee (unlike cowrie's ttylog names), so the
        // doc id has to be derived by hashing the filename.
        let dir = TmpDir::new("binary_mailoney");
        dir.write("some-saved-mail.eml", b"From: attacker@example.com\r\n\r\nbody");
        let src = Source { binary: true, mailoney_mail: true, ..source("X", "mailoney_mail", "mailoney-mail-v1", "*") };
        let pending = scan_source(&src, &dir.0, &no_state(), 1, 0, u64::MAX).pending;
        assert_eq!(pending.len(), 1);
        let expected_id = {
            use sha2::{Digest, Sha256};
            Sha256::digest(b"some-saved-mail.eml").iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        assert_eq!(pending[0].id, expected_id);
        assert_eq!(pending[0].doc["body_path"], "some-saved-mail.eml");
        assert!(pending[0].doc.get("eml_base64").is_some());
    }

    #[test]
    fn scan_source_ignores_subdirectories_unless_the_source_is_recursive() {
        // Every source but mailoney_mail writes flat, and a stray directory
        // in a sensor volume must not change what a flat source indexes.
        let dir = TmpDir::new("nested_non_recursive");
        dir.write("top.eml", b"top");
        dir.write("2026-08-24/nested.eml", b"nested");
        let src = Source { binary: true, mailoney_mail: true, ..source("X", "mailoney_mail", "mailoney-mail-v1", "*") };
        let pending = scan_source(&src, &dir.0, &no_state(), 1, 0, u64::MAX).pending;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].doc["body_path"], "top.eml");
    }

    #[test]
    fn scan_source_recursive_mailoney_keys_by_the_path_the_sensor_records() {
        // #1856: mailoney writes `<date>/<relay-ip>/<session>.eml` and puts
        // that same relative path in the event's honeypot.body_path. The
        // root-only scan found no files at all, so the index never existed
        // and every message 404'd; keying by the basename would have found
        // the file and still never joined. Both halves are asserted here.
        let dir = TmpDir::new("nested_mailoney");
        dir.write("2026-08-24/10.8.0.1/ca6c3e0e.eml", b"From: attacker@example.com\r\n\r\nbody");
        let src = Source {
            binary: true,
            mailoney_mail: true,
            recursive: true,
            ..source("X", "mailoney_mail", "mailoney-mail-v1", "*")
        };
        let pending = scan_source(&src, &dir.0, &no_state(), 1, 0, u64::MAX).pending;
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending[0].doc["body_path"], "2026-08-24/10.8.0.1/ca6c3e0e.eml",
            "the join key must be what the sensor writes, not the basename"
        );
        let expected_id = {
            use sha2::{Digest, Sha256};
            Sha256::digest(b"2026-08-24/10.8.0.1/ca6c3e0e.eml")
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        assert_eq!(pending[0].id, expected_id);
    }

    #[test]
    fn walk_files_stops_at_the_depth_bound() {
        let dir = TmpDir::new("walk_depth");
        dir.write("a/b/c/deep.eml", b"deep");
        dir.write("a/b/c/d/e/too-deep.eml", b"too deep");
        let found = walk_files(&dir.0, true, 0);
        let names: Vec<String> = found.iter().map(|p| p.to_string_lossy().to_string()).collect();
        assert!(names.iter().any(|n| n.ends_with("deep.eml")), "{names:?}");
        assert!(!names.iter().any(|n| n.ends_with("too-deep.eml")), "{names:?}");
    }

    #[test]
    fn scan_source_chunked_artifact_splits_into_one_chunk_when_under_the_size_cap() {
        let dir = TmpDir::new("chunked");
        dir.write("abc.host.pcap", b"small pcap bytes");
        let pending = streamed(scan_source(&pcap_source(), &dir.0, &no_state(), 1, 0, u64::MAX));
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "abc:host_pcap:0");
        assert_eq!(pending[0].doc["job"], "abc");
        assert_eq!(pending[0].doc["kind"], "host_pcap");
        assert_eq!(pending[0].doc["chunk_index"], 0);
        assert_eq!(pending[0].doc["total_chunks"], 1);
        assert_eq!(
            pending[0].doc["data_base64"],
            base64::engine::general_purpose::STANDARD.encode(b"small pcap bytes"),
            "#1978: the streamed read must encode the same bytes the buffered read did"
        );
    }

    #[test]
    fn run_side_files_are_never_results() {
        for name in ["w-1.stream-tcp-0123456789abcd.json", "w-1.stream-udp-0123456789abcd.jsonl", "w-1.webpages.json", "w-1.webpages.jsonl", "w-1.feed.jsonl"] {
            assert!(is_run_side_file(name), "{name}");
        }
        for name in ["w-1.json", "status.json", "w-1_cape.json"] {
            assert!(!is_run_side_file(name), "{name}");
        }
    }

    #[test]
    fn windows_screenshots_are_sandbox_export_artifacts_keyed_by_job() {
        // #4227: the contact sheet and the frame bundle land in the sandbox
        // artifact store with their content types, and the result glob does
        // not read either of them as a result document.
        let list = sources();
        for (name, kind, content_type) in [
            ("windows-job1.screenshots.png", "screenshots", "image/png"),
            ("windows-job1.screenshots.zip", "screenshots_zip", "application/zip"),
        ] {
            let src = list
                .iter()
                .find(|s| s.env == "WINDOWS_SANDBOX_RESULTS_DIR" && s.artifact_kind == Some(kind))
                .unwrap_or_else(|| panic!("source for {kind}"));
            assert_eq!(src.index, "sandbox-export-artifacts-v1");
            let dir = TmpDir::new(kind);
            dir.write(name, b"\x89PNG frame bytes");
            let pending = streamed(scan_source(src, &dir.0, &no_state(), 1, 0, u64::MAX));
            assert_eq!(pending.len(), 1, "{kind}");
            assert_eq!(pending[0].id, format!("windows-job1:{kind}:0"));
            assert_eq!(pending[0].doc["job"], "windows-job1");
            assert_eq!(pending[0].doc["kind"], kind);
            assert_eq!(pending[0].doc["content_type"], content_type);
            assert_eq!(pending[0].doc["filename"], name);
            for result in list.iter().filter(|s| s.index == "sandbox-analysis-v1") {
                assert!(!glob_matches(result.glob, name), "{name} must not be read as a result");
            }
        }
    }

    fn ttylog_source() -> Source {
        Source { binary: true, ..source("X", "cowrie_ttylog", "cowrie-ttylog-v1", "*") }
    }

    #[test]
    fn scan_source_defers_files_past_the_pending_byte_budget() {
        // #1978: once a pass's payload budget is spent, further files stay
        // unclaimed — their dedup keys never advance, so the next pass
        // retries them whole. A burst of large files spreads across passes
        // instead of stacking into an OOM.
        let dir = TmpDir::new("budget_spill");
        dir.write("aaa", b"first ttylog bytes");
        dir.write("bbb", b"second ttylog bytes");
        // Enough budget for exactly the first file (walk order is
        // alphabetical): the second must be deferred.
        let budget = encoded_estimate(b"first ttylog bytes".len()) as u64;
        let pending = scan_source(&ttylog_source(), &dir.0, &no_state(), 1, 0, budget).pending;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "aaa");
    }

    #[test]
    fn scan_source_claims_a_file_even_when_it_alone_exceeds_the_budget() {
        // The cap trims aggregates, never single files — the per-source
        // byte guards bound one file by itself.
        let dir = TmpDir::new("budget_single");
        dir.write("aaa", b"bytes far beyond a one-byte budget");
        assert_eq!(scan_source(&ttylog_source(), &dir.0, &no_state(), 1, 0, 1).pending.len(), 1);
    }

    #[test]
    fn scan_source_zero_budget_disables_deferral() {
        let dir = TmpDir::new("budget_zero");
        dir.write("aaa", b"first");
        dir.write("bbb", b"second");
        assert_eq!(scan_source(&ttylog_source(), &dir.0, &no_state(), 1, 0, 0).pending.len(), 2);
    }

    #[test]
    fn plain_json_results_count_against_the_budget() {
        let dir = TmpDir::new("budget_json");
        dir.write("a_ghidra.json", br#"{"sha256": "a"}"#);
        dir.write("b_ghidra.json", br#"{"sha256": "b"}"#);
        let src = Source { id_fields: &["sha256"], ..source("X", "ghidra", "ghidra-analysis-v1", "*_ghidra.json") };
        assert_eq!(scan_source(&src, &dir.0, &no_state(), 1, 0, 1).pending.len(), 1);
    }

    #[test]
    fn chunked_artifacts_are_not_read_at_scan_time_and_ignore_the_budget() {
        // #4312: nine ~100 MB host.pcap exports used to be encoded into the
        // pass (up to the 512 MiB budget) before one request; now a scan
        // only lists them, whatever the budget, and the pass streams each.
        let dir = TmpDir::new("chunked_listed");
        dir.write("aaa.host.pcap", b"first artifact bytes");
        dir.write("bbb.host.pcap", b"second artifact bytes");
        let scan = scan_source(&pcap_source(), &dir.0, &no_state(), 1, 0, 1);
        assert!(scan.pending.is_empty());
        let jobs: Vec<&str> = scan.chunked.iter().map(|f| f.job.as_str()).collect();
        assert_eq!(jobs, vec!["aaa", "bbb"]);
        assert_eq!(scan.chunked[0].size, 20);
    }

    #[test]
    fn a_large_artifact_streams_as_chunks_that_reassemble_to_the_file() {
        // Two full windows and a 3-byte tail; the reader holds one window.
        let dir = TmpDir::new("chunked_multi");
        let bytes: Vec<u8> = (0..(2 * CHUNK_BYTES + 3)).map(|i| (i % 251) as u8).collect();
        dir.write("job7.host.pcap", &bytes);
        let pending = streamed(scan_source(&pcap_source(), &dir.0, &no_state(), 1, 0, u64::MAX));
        let ids: Vec<&str> = pending.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["job7:host_pcap:0", "job7:host_pcap:1", "job7:host_pcap:2"]);
        let mut joined = Vec::new();
        for p in &pending {
            assert_eq!(p.doc["total_chunks"], 3);
            assert_eq!(p.doc["size_bytes"], bytes.len() as u64);
            joined.extend(base64::engine::general_purpose::STANDARD.decode(p.doc["data_base64"].as_str().unwrap()).unwrap());
        }
        assert_eq!(joined, bytes);
    }

    #[test]
    fn a_file_that_shrinks_mid_read_yields_an_error_not_a_partial_set() {
        let dir = TmpDir::new("chunked_shrink");
        let path = dir.write("job8.host.pcap", &vec![7u8; CHUNK_BYTES + 10]);
        let scan = scan_source(&pcap_source(), &dir.0, &no_state(), 1, 0, u64::MAX);
        let file = scan.chunked[0].clone();
        let mut reader = ChunkReader::open(file.clone()).unwrap();
        assert!(reader.next_chunk().unwrap().is_ok());
        fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(CHUNK_BYTES as u64 + 2).unwrap();
        let error = reader.next_chunk().unwrap().unwrap_err();
        assert!(error.contains("shrank"), "{error}");
        assert!(!file.unchanged());
    }

    #[test]
    fn an_artifact_above_the_cap_is_refused_and_recorded_not_retried() {
        // #4312: the oversized file fails with its reason once; its key and
        // mtime go to the state, so the next pass does not consider it again.
        let dir = TmpDir::new("chunked_oversized");
        let big = dir.write("huge.host.pcap", b"x");
        fs::OpenOptions::new().write(true).open(&big).unwrap().set_len(MAX_CHUNKED_ARTIFACT_BYTES + 1).unwrap();
        dir.write("ok.host.pcap", b"fine");
        let scan = scan_source(&pcap_source(), &dir.0, &no_state(), 1, 0, u64::MAX);
        assert_eq!(scan.chunked.len(), 1);
        assert_eq!(scan.chunked[0].job, "ok");
        assert_eq!(scan.refused.len(), 1);
        let (key, mtime) = scan.refused[0].clone();
        assert!(key.ends_with("huge.host.pcap"));
        let mut state = no_state();
        state.insert(key, mtime);
        let again = scan_source(&pcap_source(), &dir.0, &state, 1, 0, u64::MAX);
        assert!(again.refused.is_empty(), "a recorded refusal is not re-read");
    }

    #[test]
    fn an_oversized_result_and_ttylog_are_recorded_as_refused() {
        let dir = TmpDir::new("refused_result");
        let big = dir.write("abc_cape.json", b"{");
        fs::OpenOptions::new().write(true).open(&big).unwrap().set_len(MAX_RESULT_DOC_BYTES + 1).unwrap();
        let src = Source { id_fields: &["sha256"], ..source("X", "cape", "cape-analysis-v1", "*_cape.json") };
        assert_eq!(scan_source(&src, &dir.0, &no_state(), 1, 0, u64::MAX).refused.len(), 1);
        let tty = TmpDir::new("refused_ttylog");
        let big = tty.write("deadbeef", b"x");
        fs::OpenOptions::new().write(true).open(&big).unwrap().set_len(MAX_TTYLOG_BYTES + 1).unwrap();
        assert_eq!(scan_source(&ttylog_source(), &tty.0, &no_state(), 1, 0, u64::MAX).refused.len(), 1);
    }

    #[test]
    fn scan_source_aggregate_samples_fans_out_one_pending_action_per_sample() {
        let dir = TmpDir::new("aggregate_samples");
        dir.write(
            "results.json",
            br#"{"updated_at": "2026-01-01T00:00:00Z", "samples": {"s1": {"sha256": "aaa", "match": "rule1"}, "s2": {"sha256": "bbb", "match": "rule2"}}}"#,
        );
        let src = Source { aggregate_samples: Some("samples"), ..source("X", "yara", "yara-analysis-v1", "results.json") };
        let mut pending = scan_source(&src, &dir.0, &no_state(), 1, 0, u64::MAX).pending;
        pending.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].id, "yara:s1");
        assert_eq!(pending[0].doc["@timestamp"], "2026-01-01T00:00:00Z");
        assert_eq!(pending[0].doc["file"]["hash"]["sha256"], "aaa");
        assert_eq!(pending[0].doc["yara"]["match"], "rule1");
        // report_context carries the rest of the file minus the samples
        // key itself — every sample doc gets the same shared context.
        assert_eq!(pending[0].doc["report"]["updated_at"], "2026-01-01T00:00:00Z");
        assert!(pending[0].doc["report"].get("samples").is_none());
        assert_eq!(pending[1].id, "yara:s2");
    }

    #[test]
    fn scan_source_aggregate_samples_falls_back_to_the_map_key_when_a_sample_has_no_sha256() {
        let dir = TmpDir::new("aggregate_no_sha");
        dir.write("results.json", br#"{"samples": {"s1": {"match": "rule1"}}}"#);
        let src = Source { aggregate_samples: Some("samples"), ..source("X", "yara", "yara-analysis-v1", "results.json") };
        let pending = scan_source(&src, &dir.0, &no_state(), 1, 0, u64::MAX).pending;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].doc["file"]["hash"]["sha256"], "s1");
    }

    #[test]
    fn advance_state_skips_a_key_with_any_failed_action() {
        let items = vec![pending("chunked-file", "job:kind:0"), pending("chunked-file", "job:kind:1"), pending("chunked-file", "job:kind:2")];
        let mut failed = std::collections::HashSet::new();
        failed.insert("job:kind:1".to_string());
        let mut state = HashMap::new();
        advance_state_after_bulk(&items, &failed, &mut state);
        assert!(!state.contains_key("chunked-file"), "a partially-failed key must not advance");
    }

    #[test]
    fn advance_state_advances_a_fully_succeeded_key() {
        let items = vec![pending("plain-file", "ghidra:abc123")];
        let failed = std::collections::HashSet::new();
        let mut state = HashMap::new();
        advance_state_after_bulk(&items, &failed, &mut state);
        assert_eq!(state.get("plain-file"), Some(&1.0));
    }

    #[test]
    fn advance_state_leaves_unrelated_keys_advancing_independently() {
        let items = vec![pending("ok-file", "a:1"), pending("bad-file", "b:2")];
        let mut failed = std::collections::HashSet::new();
        failed.insert("b:2".to_string());
        let mut state = HashMap::new();
        advance_state_after_bulk(&items, &failed, &mut state);
        assert!(state.contains_key("ok-file"));
        assert!(!state.contains_key("bad-file"));
    }

    #[test]
    fn glob_matches_star_suffix_and_exact() {
        assert!(glob_matches("*", "anything"));
        assert!(glob_matches("*_ghidra.json", "abc_ghidra.json"));
        assert!(!glob_matches("*_ghidra.json", "abc_ghidra.json.bak"));
        assert!(glob_matches("metrics.json", "metrics.json"));
        assert!(!glob_matches("metrics.json", "metrics.json.bak"));
    }

    #[test]
    fn doc_id_falls_back_to_filename_stem() {
        let src = Source { id_fields: &["sha256"], ..source("X", "label", "idx", "*") };
        let id = doc_id(&src, &json!({}), Path::new("/tmp/somefile.json"));
        assert_eq!(id, "label:somefile");
    }

    #[test]
    fn doc_id_prefers_first_present_id_field() {
        let src = Source { id_fields: &["job", "sha256"], ..source("X", "sandbox", "idx", "*") };
        let id = doc_id(&src, &json!({"sha256": "deadbeef"}), Path::new("/tmp/x.json"));
        assert_eq!(id, "sandbox:deadbeef");
    }

    #[test]
    fn doc_id_coerces_a_numeric_id_field_same_as_importer_py() {
        // importer.py's doc_id() does `if value:` (any Python-truthy scalar),
        // not a string-type check — a numeric job id must still produce an id.
        let src = Source { id_fields: &["job"], ..source("X", "sandbox", "idx", "*") };
        let id = doc_id(&src, &json!({"job": 12345}), Path::new("/tmp/x.json"));
        assert_eq!(id, "sandbox:12345");
    }

    #[test]
    fn doc_id_treats_a_zero_id_field_as_falsy_same_as_python() {
        let src = Source { id_fields: &["job", "sha256"], ..source("X", "sandbox", "idx", "*") };
        let id = doc_id(&src, &json!({"job": 0, "sha256": "deadbeef"}), Path::new("/tmp/x.json"));
        assert_eq!(id, "sandbox:deadbeef");
    }

    #[test]
    fn build_document_timestamp_falls_through_an_empty_leading_field() {
        // Python's `a or b or c` treats "" as falsy and moves to the next
        // field; a naive Option::or_else on .as_str() does not, since
        // Some("") is still Some.
        let payload = json!({"completed_at": "", "updated_at": "2026-01-01T00:00:00Z"});
        let doc = build_document(&Source { id_fields: &[], ..source("X", "label", "idx", "*") }, &payload);
        assert_eq!(doc["@timestamp"], "2026-01-01T00:00:00Z");
    }

    #[test]
    fn build_document_sha256_falls_through_an_empty_leading_field() {
        let payload = json!({"sha256": "", "payload_sha256": "deadbeef"});
        let doc = build_document(&Source { id_fields: &[], ..source("X", "label", "idx", "*") }, &payload);
        assert_eq!(doc["file"]["hash"]["sha256"], "deadbeef");
    }
}
