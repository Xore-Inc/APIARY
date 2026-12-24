//! "Download all data (zip)" of a run (APIARY#4560, apiary-dashboard#578):
//! the backend builds the whole archive; the dashboard only hands it on.
//!
//! `GET /api/v1/run-reports/{kind}/{id}/zip`, an administrator's read
//! (`trust::ADMIN_READ_ROUTES`), `kind` and `id` as for the run report's LLM
//! outputs: `sandbox` and a sandbox job id, or `cape` and the sample's SHA-256.
//!
//! `GET /api/v1/run-reports/{kind}/{id}/export/{name}` is one file of the
//! archive's `report/` on its own, for any signed-in reader of the run, so the
//! page and the archive cannot disagree (apiary-dashboard#727).
//!
//! The archive holds:
//! - `report/run.json`: the run's record as stored (the sandbox export, or
//!   CAPE's whole report);
//! - `report/report.txt`, `report/summary.json`, `report/iocs.json`,
//!   `report/iocs.csv`, `report/stix-2.1.json` and `report/misp-event.json`:
//!   the text report, JSON summary, IOC list, STIX 2.1 bundle and MISP event
//!   (`run_exports`), rendered from the record;
//! - `report/summary.md` and `sigma/*.yml`: the local-LLM summary and the
//!   Sigma rules that passed the linter, when they were generated;
//! - `captures/`: every file the sandbox exported for the job (PCAPs, TLS key
//!   log, screen recording and frames, the recorded feed and connection
//!   streams, web-page analysis and HTTP bodies, the diagnostics bundle), from
//!   the export directory and the artifact store;
//! - `sample/<sha256>.malware.bin`: the submitted sample;
//! - `manifest.json`: every entry with its size, SHA-256 (of the plain
//!   content) and whether it is encrypted, plus what was left out and why;
//! - `README.txt`: the same for a person.
//!
//! Malicious content (the sample, and every capture that carries bytes the
//! sample or its network produced: PCAPs, HTTP bodies, connection streams,
//! bundles and anything not known to be a plain record) is encrypted with
//! AES-256 under the standard `infected` password, so a scanner or a double
//! click does not reach it. The reports, the LLM output, the TLS key log, the
//! recorded feed and the screen images stay readable.
//!
//! The archive is written to a temporary file (host files are streamed into
//! it in chunks, so no capture is held whole in memory; the container has
//! 1 GiB; RUN_ZIP_MAX_BYTES caps what it takes in) and streamed from it; the
//! file is removed once the response holds it open. One archive is built at a
//! time.

use std::io::{Read, Seek, Write};

use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::host_fs::{self, ListFilter, Root};
use crate::AppState;

/// The password of every encrypted entry: the convention for malware archives.
pub const PASSWORD: &str = "infected";
/// Generator id written into the manifest; bump when the layout changes.
const GENERATOR: &str = "apiary-backend run-zip 1";

/// The most the archive may take in, uncompressed (RUN_ZIP_MAX_BYTES).
fn max_input_bytes() -> u64 {
    std::env::var("RUN_ZIP_MAX_BYTES").ok().and_then(|v| v.parse().ok()).filter(|v| *v > 0).unwrap_or(768 << 20)
}

static BUILDING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// Where one entry's bytes come from.
pub enum Source {
    Bytes(Vec<u8>),
    /// A file of a host export directory, read when it is written.
    Host(Root, String),
    /// An artifact of the store (its job and filename), read when it is
    /// written, so only one is held in memory at a time.
    Stored(String, String),
}

/// One file of the archive.
pub struct Part {
    pub path: String,
    pub source: Source,
    pub encrypted: bool,
    pub what: String,
}

/// Whether a captured file is malicious content (encrypted in the archive).
/// Only the plain records are left readable; anything unknown is encrypted.
pub fn malicious_capture(name: &str) -> bool {
    const PLAIN: [&str; 8] = [".sslkeys.log", ".feed.jsonl", ".webpages.jsonl", ".png", ".jpg", ".screen.webm", ".screen.meta", ".screenshots.zip"];
    !PLAIN.iter().any(|suffix| name.ends_with(suffix))
}

/// What a captured file is, for the manifest.
pub fn capture_label(name: &str) -> &'static str {
    match name {
        n if n.ends_with(".host.pcap") => "packet capture, host side",
        n if n.ends_with(".guest.pcap") => "packet capture, guest side",
        n if n.ends_with(".pcap") => "packet capture",
        n if n.ends_with(".sslkeys.log") => "TLS key log of the intercepted connections",
        n if n.ends_with(".feed.jsonl") => "the run's recorded live feed (the replay)",
        n if n.contains(".stream-") => "one connection's bytes",
        n if n.ends_with(".webpages.jsonl") => "web-page analysis",
        n if n.ends_with(".bodies.bin") => "decoded HTTP bodies",
        n if n.ends_with(".screen.webm") => "screen recording",
        n if n.ends_with(".screen.meta") => "screen recording facts",
        n if n.ends_with(".png") => "screen frame",
        n if n.contains(".dom-") && n.ends_with(".jpg") => "page screenshot taken with a DOM snapshot",
        n if n.ends_with(".screenshots.zip") => "screenshots",
        n if n.ends_with(".diagnostics.zip") => "the run's logs: guest output, processes, sockets, strings, console, Zeek and Suricata",
        _ => "exported file",
    }
}

/// A name safe as one path segment of the archive.
pub fn safe_name(name: &str) -> String {
    let cleaned: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect();
    let trimmed = cleaned.trim_start_matches('.');
    let out: String = trimmed.chars().take(120).collect();
    if out.is_empty() {
        "file".into()
    } else {
        out
    }
}

/// The Sigma rules as one file each, named after their titles.
pub fn sigma_parts(rules: &[(String, String)]) -> Vec<Part> {
    rules
        .iter()
        .enumerate()
        .map(|(i, (title, rule))| Part {
            path: format!("sigma/{:02}-{}.yml", i + 1, safe_name(&title.to_lowercase())),
            source: Source::Bytes(rule.clone().into_bytes()),
            encrypted: false,
            what: format!("Sigma rule: {title}"),
        })
        .collect()
}

fn already_compressed(path: &str) -> bool {
    [".zip", ".png", ".webm", ".gz", ".bin", ".malware.bin"].iter().any(|s| path.ends_with(s))
}

/// Writes the archive into `out`: every part, then `manifest.json` and
/// `README.txt`. A host file that cannot be read is named in `not_included`
/// instead of failing the whole archive. Fails when the parts take in more
/// than `cap` bytes.
pub fn write_archive<W: Write + Seek>(
    out: W,
    header: &Value,
    parts: Vec<Part>,
    left_out: &[String],
    cap: u64,
) -> Result<W, String> {
    let open = |root, name: &str| host_fs::host().open(root, name);
    write_archive_with(out, header, parts, left_out, cap, open, |_, name| Err(format!("{name}: no artifact store")))
}

/// A host file's content for one entry.
enum Content {
    /// Opened for streaming, with its size.
    Open(std::fs::File, u64),
    /// Already in memory (a rendered part, or a whole read through the gateway).
    Bytes(Vec<u8>),
    /// A stored artifact, holding its share of the memory until written.
    Stored(StoredBytes),
}

/// A stored artifact's bytes as `write_archive_with` receives them.
pub type StoredBytes = Box<dyn AsRef<[u8]>>;

/// The archive's limit, as the refusal names it (answered as 413).
fn over_limit(cap: u64) -> String {
    format!("the run's data is over the {cap}-byte limit of one archive")
}

/// `write_archive`, with how a host file is opened for streaming (`open`:
/// `None` means the root is behind the gateway, which only reads whole files
/// up to `host_fs::MAX_READ_BYTES`).
///
/// APIARY#4609: a host file is streamed into its entry, so a capture larger
/// than one host read (a run's PCAPs pass 32 MiB) goes in whole. Before, the
/// capped read came back short and the whole archive was refused as over its
/// 768 MiB limit. A file the gateway can only read in part is named in
/// `not_included`; only the archive's own limit refuses the archive.
fn write_archive_with<W: Write + Seek>(
    out: W,
    header: &Value,
    parts: Vec<Part>,
    left_out: &[String],
    cap: u64,
    open: impl Fn(Root, &str) -> Option<std::io::Result<(std::fs::File, u64)>>,
    fetch: impl Fn(&str, &str) -> Result<StoredBytes, String>,
) -> Result<W, String> {
    use zip::write::SimpleFileOptions;
    let mut zip = zip::ZipWriter::new(out);
    let mut entries = Vec::new();
    let mut left_out = left_out.to_vec();
    let mut total = 0u64;
    let mut hashing = Hashing::default();
    for part in parts {
        let left = cap.saturating_sub(total);
        let content = match part.source {
            Source::Bytes(bytes) => Content::Bytes(bytes),
            Source::Stored(job, name) => match fetch(&job, &name) {
                Ok(bytes) => Content::Stored(bytes),
                Err(reason) => {
                    left_out.push(format!("{}: {reason}", part.path));
                    continue;
                }
            },
            Source::Host(root, name) => match open(root, &name) {
                Some(Ok((file, size))) => Content::Open(file, size),
                Some(Err(e)) => {
                    left_out.push(format!("{}: the backend could not read it on the host ({e})", part.path));
                    continue;
                }
                None => match host_fs::host().read(root, &name, left.saturating_add(1)) {
                    Ok((_, size)) if size > left => return Err(over_limit(cap)),
                    Ok((bytes, size)) if size > bytes.len() as u64 => {
                        left_out.push(format!(
                            "{}: {size} bytes, over the {}-byte limit of one read through the host gateway",
                            part.path,
                            host_fs::MAX_READ_BYTES
                        ));
                        continue;
                    }
                    Ok((bytes, _)) => Content::Bytes(bytes),
                    Err(e) => {
                        left_out.push(format!("{}: the backend could not read it on the host ({e})", part.path));
                        continue;
                    }
                },
            },
        };
        let size = match &content {
            Content::Open(_, size) => *size,
            Content::Bytes(bytes) => bytes.len() as u64,
            Content::Stored(bytes) => (**bytes).as_ref().len() as u64,
        };
        if size > left {
            return Err(over_limit(cap));
        }
        let method = if already_compressed(&part.path) { zip::CompressionMethod::Stored } else { zip::CompressionMethod::Deflated };
        let mut options = SimpleFileOptions::default().compression_method(method).large_file(size >= u32::MAX as u64);
        if part.encrypted {
            options = options.with_aes_encryption(zip::AesMode::Aes256, PASSWORD);
        }
        zip.start_file(part.path.as_str(), options).map_err(|e| e.to_string())?;
        let copied = match content {
            // At most `size` bytes: a file still growing cannot pass the limit checked above.
            Content::Open(file, size) => hashing.copy(file.take(size), &mut zip),
            Content::Bytes(bytes) => hashing.copy(bytes.as_slice(), &mut zip),
            Content::Stored(bytes) => hashing.copy((*bytes).as_ref(), &mut zip),
        };
        let (bytes, sha256) = copied.map_err(|e| format!("{}: {e}", part.path))?;
        total += bytes;
        entries.push(json!({
            "path": part.path,
            "bytes": bytes,
            "sha256": sha256,
            "encrypted": part.encrypted,
            "what": part.what,
        }));
    }
    let encrypted = entries.iter().filter(|e| e["encrypted"] == true).count();
    let manifest = json!({
        "generator": GENERATOR,
        "run": header,
        "password": if encrypted > 0 { json!(PASSWORD) } else { Value::Null },
        "password_note": "Entries marked encrypted hold malicious content (the sample and what it or its network produced). They are AES-256 encrypted with the password `infected`, the convention for malware archives; open them only in an analysis environment.",
        "entries": entries,
        "not_included": left_out,
    });
    let mut readme = vec![
        format!("APIARY run data: {} {}", header["kind"].as_str().unwrap_or(""), header["id"].as_str().unwrap_or("")),
        format!("Made {} by {GENERATOR}.", header["generated_at"].as_str().unwrap_or("")),
        String::new(),
    ];
    if encrypted > 0 {
        readme.push(format!("WARNING: {encrypted} entr{} hold malicious content (marked * below), AES-256 encrypted with the password \"infected\". Open them only in an analysis environment; never run the sample outside a sandbox.", if encrypted == 1 { "y" } else { "ies" }));
    } else {
        readme.push("No entry holds malicious content; nothing is encrypted.".into());
    }
    readme.push(String::new());
    readme.push("Contents (SHA-256 of the plain content, size in bytes):".into());
    for e in manifest["entries"].as_array().into_iter().flatten() {
        readme.push(format!(
            "{} {}  {}  {}  ({})",
            if e["encrypted"] == true { "*" } else { " " },
            e["path"].as_str().unwrap_or(""),
            e["sha256"].as_str().unwrap_or(""),
            e["bytes"],
            e["what"].as_str().unwrap_or("")
        ));
    }
    readme.push("  manifest.json  (this list, as JSON)".into());
    readme.push(String::new());
    readme.push("Not included:".into());
    if left_out.is_empty() {
        readme.push("  - nothing".into());
    }
    for item in left_out {
        readme.push(format!("  - {item}"));
    }
    readme.push(String::new());
    let plain = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, body) in [
        ("manifest.json", format!("{}\n", serde_json::to_string_pretty(&manifest).unwrap_or_default())),
        ("README.txt", readme.join("\n")),
    ] {
        zip.start_file(name, plain).map_err(|e| e.to_string())?;
        zip.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
    }
    zip.finish().map_err(|e| e.to_string())
}

/// Copies one entry's content into the open zip entry in chunks, and gives
/// its size and SHA-256 (of the plain content, for the manifest).
#[derive(Default)]
struct Hashing {
    buf: Vec<u8>,
}

impl Hashing {
    fn copy(&mut self, mut from: impl Read, to: &mut impl Write) -> std::io::Result<(u64, String)> {
        self.buf.resize(256 << 10, 0);
        let mut digest = Sha256::new();
        let mut bytes = 0u64;
        loop {
            let n = match from.read(&mut self.buf) {
                Ok(0) => return Ok((bytes, hex(&digest.finalize()))),
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            digest.update(&self.buf[..n]);
            to.write_all(&self.buf[..n])?;
            bytes += n as u64;
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn problem(status: StatusCode, message: impl Into<String>) -> Response {
    (status, message.into()).into_response()
}

/// The export directory a sandbox job's files are in, by its route.
fn job_root(job: &str) -> Root {
    if job.starts_with("windows-ghosts-") {
        Root::GhostsSandboxResults
    } else if job.starts_with("windows-") {
        Root::WindowsSandboxResults
    } else {
        Root::SandboxResults
    }
}

/// The sample's SHA-256 a sandbox record names, if it is one.
fn record_sha(record: &Value) -> Option<String> {
    [&record["sandbox"]["sha256"], &record["sha256"], &record["file"]["hash"]["sha256"]]
        .into_iter()
        .filter_map(Value::as_str)
        .map(str::to_ascii_lowercase)
        .find(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether a record is a URL run (its "sample" is the URL, not a file).
fn url_run(record: &Value) -> bool {
    [&record["target"]["kind"], &record["sandbox"]["target"]["kind"]].iter().any(|k| k.as_str() == Some("url"))
}

#[utoipa::path(
    get,
    path = "/api/v1/run-reports/{kind}/{id}/export/{name}",
    summary = "One export of a run, the same bytes the run archive carries under report/ (apiary-dashboard#727). Any signed-in reader who may read the run.",
    params(
        ("kind" = inline(String), Path, description = "sandbox (a sandbox job id) or cape (a CAPE SHA-256)."),
        ("id" = inline(String), Path, description = "The run's key."),
        ("name" = inline(String), Path, description = "report.txt, summary.json, iocs.json, iocs.csv, stix-2.1.json or misp-event.json."),
    ),
    responses(
        (status = 200, description = "The export.", body = Vec<u8>, content_type = "application/octet-stream"),
        (status = 404, description = "No such run or export.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed a read.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn export(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<axum::Extension<crate::trust::VerifiedActor>>,
    Path((kind, id, name)): Path<(String, String, String)>,
) -> Response {
    if !crate::run_report_llm::valid_key(&kind, &id) {
        return problem(StatusCode::NOT_FOUND, "no such run");
    }
    let record = if kind == "cape" {
        match cape_record(&state, &id).await {
            Ok(doc) => doc,
            Err((status, message)) => return problem(status, message),
        }
    } else {
        // The report's own read, so a run of another owner stays unreadable.
        match crate::detail::sandbox_run(State(state), headers, verified, Path(id.clone())).await {
            Ok(axum::Json(doc)) => doc,
            Err((status, message)) => return problem(status, message),
        }
    };
    export_response(&kind, &id, &name, &record)
}

/// The named export of a record, as an attachment.
fn export_response(kind: &str, id: &str, name: &str, record: &Value) -> Response {
    let Some(file) = crate::run_exports::build(kind, id, record)
        .into_iter()
        .find(|file| file.path.strip_prefix("report/") == Some(name))
    else {
        return problem(StatusCode::NOT_FOUND, "no such export");
    };
    let content_type = match name.rsplit_once('.').map(|(_, ext)| ext) {
        Some("json") => "application/json",
        Some("csv") => "text/csv; charset=utf-8",
        _ => "text/plain; charset=utf-8",
    };
    (
        [
            (header::CONTENT_TYPE, content_type.to_owned()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}-{name}\"", safe_name(id))),
        ],
        file.bytes,
    )
        .into_response()
}

async fn cape_record(state: &AppState, id: &str) -> Result<Value, (StatusCode, String)> {
    match state.es.get_doc("cape-analysis-v1", &format!("cape:{id}")).await {
        Ok(Some(doc)) => Ok(doc),
        Ok(None) => Err((StatusCode::NOT_FOUND, "no such run".into())),
        Err(e) => Err((StatusCode::BAD_GATEWAY, e.to_string())),
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/run-reports/{kind}/{id}/zip",
    summary = "All of a run's data as one zip, built here (APIARY#4560): its record, its text report, JSON summary, IOC list (JSON and CSV), STIX 2.1 bundle and MISP event, the local-LLM output, every exported capture and the sample, with a manifest of sizes and SHA-256s. Malicious content is AES-256 encrypted with the password `infected`. Administrators only.",
    params(
        ("kind" = inline(String), Path, description = "sandbox (a sandbox job id) or cape (a CAPE SHA-256)."),
        ("id" = inline(String), Path, description = "The run's key."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "The zip.", body = Vec<u8>, content_type = "application/zip"),
        (status = 403, description = "A viewer: the run's data is for administrators.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such run.", body = String, content_type = "text/plain"),
        (status = 413, description = "The run's data is over the archive's size limit.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed a read.", body = String, content_type = "text/plain"),
        (status = 503, description = "Another archive is being built; retry shortly.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn zip(State(state): State<AppState>, Path((kind, id)): Path<(String, String)>) -> Response {
    if !crate::run_report_llm::valid_key(&kind, &id) {
        return problem(StatusCode::NOT_FOUND, "no such run");
    }
    let Ok(_slot) = BUILDING.try_acquire() else {
        return problem(StatusCode::SERVICE_UNAVAILABLE, "another run archive is being built; retry shortly");
    };
    let bad_gateway = |e: anyhow::Error| problem(StatusCode::BAD_GATEWAY, e.to_string());
    let mut parts = Vec::new();
    let mut left_out = Vec::new();

    // The record.
    let record = if kind == "cape" {
        match cape_record(&state, &id).await {
            Ok(doc) => doc,
            Err((status, message)) => return problem(status, message),
        }
    } else {
        match crate::detail::sandbox_job(&state, &id).await {
            Ok(axum::Json(doc)) => doc,
            Err((status, message)) => return problem(status, message),
        }
    };
    parts.push(Part {
        path: "report/run.json".into(),
        source: Source::Bytes(format!("{}\n", serde_json::to_string_pretty(&record).unwrap_or_default()).into_bytes()),
        encrypted: false,
        what: if kind == "cape" { "CAPE's report as stored".into() } else { "the sandbox run's record as stored".into() },
    });

    // The reports and exports, rendered from the record (APIARY#4560).
    parts.extend(crate::run_exports::build(&kind, &id, &record).into_iter().map(|file| Part {
        path: file.path.into(),
        source: Source::Bytes(file.bytes),
        encrypted: false,
        what: file.what.into(),
    }));

    // The local-LLM output.
    match crate::run_report_llm::stored_outputs(&state, &kind, &id).await {
        Ok((summary, rules)) => {
            match summary {
                Some(text) => parts.push(Part {
                    path: "report/summary.md".into(),
                    source: Source::Bytes(text.into_bytes()),
                    encrypted: false,
                    what: "summary and recommendations by the local LLM".into(),
                }),
                None => left_out.push("the local-LLM summary: not generated for this run".into()),
            }
            if rules.is_empty() {
                left_out.push("Sigma rules: none generated for this run, or none passed the linter".into());
            }
            parts.extend(sigma_parts(&rules));
        }
        Err(e) => return bad_gateway(e),
    }

    // The captures.
    if kind == "cape" {
        left_out.push("captures: CAPE's PCAP, dumps and screenshots stay on the sample host and are not exported".into());
    } else {
        let mut local_names = std::collections::HashSet::new();
        let root = job_root(&id);
        let filter = ListFilter { prefix: format!("{id}."), files_only: true, ..Default::default() };
        match tokio::task::spawn_blocking(move || host_fs::host().list(root, &filter)).await {
            Ok(Ok(mut files)) => {
                files.sort_by(|a, b| a.name.cmp(&b.name));
                for file in files {
                    // The record itself is report/run.json; `.new` is a file still being written.
                    if file.name == format!("{id}.json") || file.name.ends_with(".new") {
                        continue;
                    }
                    local_names.insert(file.name.clone());
                    parts.push(Part {
                        path: format!("captures/{}", safe_name(&file.name)),
                        encrypted: malicious_capture(&file.name),
                        what: capture_label(&file.name).into(),
                        source: Source::Host(root, file.name),
                    });
                }
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => left_out.push("captures in the export directory: it could not be listed".into()),
        }
        match crate::artifacts::sandbox_rows(&state.es, &id).await {
            Ok(rows) => {
                // The stored sizes are checked against the archive's limit
                // before anything is read.
                let mut declared = 0u64;
                for row in rows {
                    let name = row["filename"].as_str().unwrap_or("").to_string();
                    if name.is_empty() || local_names.contains(&name) {
                        continue;
                    }
                    // One too large to reassemble is left out below, so it
                    // does not count.
                    let size = row["size_bytes"].as_u64().unwrap_or(0);
                    declared = declared.saturating_add(Some(size).filter(|s| *s <= crate::artifacts::MAX_ARTIFACT_DOWNLOAD_BYTES).unwrap_or(0));
                    if declared > max_input_bytes() {
                        return problem(StatusCode::PAYLOAD_TOO_LARGE, over_limit(max_input_bytes()));
                    }
                    parts.push(Part {
                        path: format!("captures/{}", safe_name(&name)),
                        encrypted: malicious_capture(&name),
                        what: capture_label(&name).into(),
                        source: Source::Stored(id.clone(), name),
                    });
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "run archive: the artifact store could not be listed");
                left_out.push("captures in the artifact store: it could not be listed".into());
            }
        }
        left_out.push("dropped files and memory dumps beyond what the sandbox exported: the list of files the run wrote is in report/run.json (changed_files)".into());
        if !parts.iter().any(|p| p.path.starts_with("captures/")) {
            left_out.push("captures: this run kept no PCAP, TLS keys, recording, screenshots or diagnostics".into());
        }
    }

    // The sample.
    let sha = if kind == "cape" { Some(id.clone()) } else { record_sha(&record) };
    match sha {
        _ if kind != "cape" && url_run(&record) => left_out.push("the sample: a URL run has no sample file (the URL is in report/run.json)".into()),
        None => left_out.push("the sample: the record names no SHA-256".into()),
        Some(sha) => {
            let mut doc = state.es.get_doc("dashboard-payload-bytes-v1", &sha).await.ok().flatten();
            if doc.is_none() {
                crate::payload_bytes::ensure_mirrored(&state, &sha).await;
                doc = state.es.get_doc("dashboard-payload-bytes-v1", &sha).await.ok().flatten();
            }
            use base64::Engine;
            let bytes = doc
                .filter(|d| !d["too_large"].as_bool().unwrap_or(false))
                .and_then(|d| base64::engine::general_purpose::STANDARD.decode(d["data_base64"].as_str().unwrap_or("")).ok());
            match bytes {
                Some(bytes) => parts.push(Part {
                    path: format!("sample/{sha}.malware.bin"),
                    source: Source::Bytes(bytes),
                    encrypted: true,
                    what: "the submitted sample (live malware)".into(),
                }),
                None => left_out.push("the sample: the payload store does not hold its bytes, or it is over the download size cap".into()),
            }
        }
    }

    let generated_at = chrono::Utc::now();
    let header = json!({
        "kind": kind,
        "id": id,
        "generated_at": generated_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "revision": std::env::var("GIT_SHA").unwrap_or_default(),
    });
    let stem = format!("{kind}-{}", safe_name(&id.chars().take(40).collect::<String>()));
    let tmp = std::env::temp_dir().join(format!("run-zip-{}-{}.zip", std::process::id(), generated_at.timestamp_nanos_opt().unwrap_or(0)));
    let cap = max_input_bytes();
    let tmp_build = tmp.clone();
    let es = state.es.clone();
    let runtime = tokio::runtime::Handle::current();
    let built = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let file = std::fs::OpenOptions::new().write(true).read(true).create_new(true).open(&tmp_build).map_err(|e| e.to_string())?;
        let fetch = |job: &str, name: &str| {
            runtime
                .block_on(crate::artifacts::reassemble(&es, "sandbox", job, name, true))
                .map(|artifact| Box::new(artifact) as StoredBytes)
                .map_err(|(_, reason)| reason)
        };
        let open = |root, name: &str| host_fs::host().open(root, name);
        write_archive_with(file, &header, parts, &left_out, cap, open, fetch)?.sync_all().map_err(|e| e.to_string())
    })
    .await;
    let failure = match built {
        Ok(Ok(())) => None,
        Ok(Err(message)) => Some(if message.contains("-byte limit") { (StatusCode::PAYLOAD_TOO_LARGE, message) } else { (StatusCode::INTERNAL_SERVER_ERROR, message) }),
        Err(e) => Some((StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    };
    if let Some((status, message)) = failure {
        let _ = std::fs::remove_file(&tmp);
        return problem(status, message);
    }
    // Streamed from the file; once it is open the name goes.
    let file = match tokio::fs::File::open(&tmp).await {
        Ok(file) => file,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return problem(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
    };
    let length = file.metadata().await.map(|m| m.len()).ok();
    let _ = std::fs::remove_file(&tmp);
    let stream = futures::stream::unfold(file, |mut file| async move {
        use tokio::io::AsyncReadExt;
        let mut chunk = vec![0u8; 256 << 10];
        match file.read(&mut chunk).await {
            Ok(0) => None,
            Ok(n) => {
                chunk.truncate(n);
                Some((Ok::<_, std::io::Error>(axum::body::Bytes::from(chunk)), file))
            }
            Err(e) => Some((Err(e), file)),
        }
    });
    let mut response = Response::new(Body::from_stream(stream));
    let h = response.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/zip"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Some(length) = length {
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    }
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{stem}.zip\"")) {
        h.insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read};

    #[tokio::test]
    async fn an_export_is_the_archives_own_file() {
        let record = json!({"sandbox": {"risk_score": 0, "iocs": {"dns_domains": ["example.org"]}}});
        for file in crate::run_exports::build("sandbox", "linux-1", &record) {
            let name = file.path.trim_start_matches("report/");
            let response = export_response("sandbox", "linux-1", name, &record);
            assert_eq!(response.status(), StatusCode::OK, "{name}");
            assert_eq!(response.headers()[header::CONTENT_DISPOSITION], format!("attachment; filename=\"linux-1-{name}\""));
            let body = axum::body::to_bytes(response.into_body(), 1 << 20).await.expect("body");
            assert_eq!(body.as_ref(), file.bytes.as_slice(), "{name}");
        }
        for name in ["run.json", "report/misp-event.json", "../misp-event.json"] {
            assert_eq!(export_response("sandbox", "linux-1", name, &record).status(), StatusCode::NOT_FOUND, "{name}");
        }
    }

    fn read(zip: &mut zip::ZipArchive<Cursor<Vec<u8>>>, name: &str, password: Option<&str>) -> Vec<u8> {
        let mut out = Vec::new();
        match password {
            Some(p) => zip.by_name_decrypt(name, p.as_bytes()).expect("entry").read_to_end(&mut out).expect("read"),
            None => zip.by_name(name).expect("entry").read_to_end(&mut out).expect("read"),
        };
        out
    }

    /// A stored artifact is read when its entry is written, and one the store
    /// cannot give is named as left out.
    #[test]
    fn stored_artifacts_are_read_one_at_a_time() {
        let part = |name: &str| Part {
            path: format!("captures/{name}"),
            source: Source::Stored("linux-1".into(), name.into()),
            encrypted: false,
            what: "exported file".into(),
        };
        let asked = std::cell::RefCell::new(Vec::new());
        let built = write_archive_with(Cursor::new(Vec::new()), &json!({}), vec![part("a.png"), part("b.png")], &[], 1 << 20, |_, _| None, |job, name| {
            asked.borrow_mut().push(format!("{job}/{name}"));
            match name {
                "a.png" => Ok(Box::new(b"frame".to_vec()) as StoredBytes),
                _ => Err("the artifact store is unavailable".into()),
            }
        });
        let mut zip = zip::ZipArchive::new(Cursor::new(built.expect("built").into_inner())).expect("a zip");
        assert_eq!(asked.into_inner(), ["linux-1/a.png", "linux-1/b.png"]);
        assert!(zip.by_name("captures/a.png").is_ok());
        assert!(zip.by_name("captures/b.png").is_err());
        let mut manifest = String::new();
        std::io::Read::read_to_string(&mut zip.by_name("manifest.json").unwrap(), &mut manifest).unwrap();
        assert!(manifest.contains("captures/b.png: the artifact store is unavailable"), "{manifest}");
    }

    #[test]
    fn malicious_entries_are_encrypted_with_infected_and_the_manifest_hashes_them() {
        let parts = vec![
            Part { path: "report/run.json".into(), source: Source::Bytes(b"{}\n".to_vec()), encrypted: false, what: "record".into() },
            Part { path: "captures/linux-1.host.pcap".into(), source: Source::Bytes(b"pcap".to_vec()), encrypted: malicious_capture("linux-1.host.pcap"), what: "pcap".into() },
            Part { path: "sample/aa.malware.bin".into(), source: Source::Bytes(b"MZ evil".to_vec()), encrypted: true, what: "sample".into() },
        ];
        let header = json!({"kind": "sandbox", "id": "linux-1", "generated_at": "2026-12-13T00:00:00Z"});
        let left = vec!["the local-LLM summary: not generated for this run".to_string()];
        let bytes = write_archive(Cursor::new(Vec::new()), &header, parts, &left, 1 << 20).expect("built").into_inner();
        let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).expect("a zip");
        assert_eq!(read(&mut zip, "report/run.json", None), b"{}\n");
        assert!(zip.by_name("sample/aa.malware.bin").is_err(), "no plain read of the sample");
        assert_eq!(read(&mut zip, "sample/aa.malware.bin", Some("infected")), b"MZ evil");
        assert_eq!(read(&mut zip, "captures/linux-1.host.pcap", Some("infected")), b"pcap");
        assert!(zip.by_name_decrypt("sample/aa.malware.bin", b"wrong").is_err());
        let manifest: Value = serde_json::from_slice(&read(&mut zip, "manifest.json", None)).expect("json");
        let entries = manifest["entries"].as_array().expect("entries");
        assert_eq!(entries.len(), 3);
        let sample = entries.iter().find(|e| e["path"] == "sample/aa.malware.bin").expect("sample");
        assert_eq!(sample["sha256"], hex(&Sha256::digest(b"MZ evil")));
        assert_eq!(sample["encrypted"], true);
        assert_eq!(manifest["password"], "infected");
        assert_eq!(manifest["not_included"][0], "the local-LLM summary: not generated for this run");
        let readme = String::from_utf8(read(&mut zip, "README.txt", None)).expect("utf-8");
        assert!(readme.contains("* sample/aa.malware.bin"), "{readme}");
        assert!(readme.contains("  report/run.json"), "{readme}");
    }

    #[test]
    fn a_host_file_it_cannot_read_is_named_not_fatal() {
        let parts = vec![
            Part { path: "report/run.json".into(), source: Source::Bytes(b"{}".to_vec()), encrypted: false, what: "record".into() },
            Part {
                path: "captures/no-such-run-4560.screen.meta".into(),
                source: Source::Host(Root::SandboxResults, "no-such-run-4560.screen.meta".into()),
                encrypted: false,
                what: "screen recording facts".into(),
            },
        ];
        let bytes = write_archive(Cursor::new(Vec::new()), &json!({}), parts, &[], 1 << 20).expect("built").into_inner();
        let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).expect("a zip");
        assert!(zip.by_name("captures/no-such-run-4560.screen.meta").is_err());
        let manifest: Value = serde_json::from_slice(&read(&mut zip, "manifest.json", None)).expect("json");
        assert_eq!(manifest["entries"].as_array().map(Vec::len), Some(1));
        let note = manifest["not_included"][0].as_str().unwrap_or("");
        assert!(note.starts_with("captures/no-such-run-4560.screen.meta: the backend could not read it"), "{note}");
        let readme = String::from_utf8(read(&mut zip, "README.txt", None)).expect("utf-8");
        assert!(readme.contains("no-such-run-4560.screen.meta: the backend could not read it"), "{readme}");
    }

    /// A temporary file of `size` bytes with a repeating pattern, removed on drop.
    struct TempCapture(std::path::PathBuf);

    impl TempCapture {
        fn new(tag: &str, size: usize) -> Self {
            let path = std::env::temp_dir().join(format!("run-zip-test-{tag}-{}", std::process::id()));
            let body: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            std::fs::write(&path, body).expect("write");
            Self(path)
        }

        fn open(&self) -> Option<std::io::Result<(std::fs::File, u64)>> {
            Some(std::fs::File::open(&self.0).and_then(|f| f.metadata().map(|m| (f, m.len()))))
        }
    }

    impl Drop for TempCapture {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn a_capture_larger_than_one_host_read_goes_in_whole() {
        // APIARY#4609: a 35 MB guest PCAP came back cut at the 32 MiB read cap,
        // and the whole archive was refused as over its own limit.
        let size = host_fs::MAX_READ_BYTES as usize + 4097;
        let capture = TempCapture::new("4609", size);
        let parts = vec![Part {
            path: "captures/linux-1.guest.pcap".into(),
            source: Source::Host(Root::SandboxResults, "linux-1.guest.pcap".into()),
            encrypted: true,
            what: "pcap".into(),
        }];
        let built = write_archive_with(Cursor::new(Vec::new()), &json!({}), parts, &[], 768 << 20, |_, _| capture.open(), |_, _| Err(String::new()));
        let mut zip = zip::ZipArchive::new(Cursor::new(built.expect("built").into_inner())).expect("a zip");
        let expected = std::fs::read(&capture.0).expect("read");
        assert_eq!(read(&mut zip, "captures/linux-1.guest.pcap", Some("infected")), expected);
        let manifest: Value = serde_json::from_slice(&read(&mut zip, "manifest.json", None)).expect("json");
        assert_eq!(manifest["entries"][0]["bytes"], size as u64);
        assert_eq!(manifest["entries"][0]["sha256"], hex(&Sha256::digest(&expected)));
        assert_eq!(manifest["not_included"].as_array().map(Vec::len), Some(0));
    }

    #[test]
    fn a_host_file_over_what_the_archive_has_left_is_refused_before_it_is_read() {
        let capture = TempCapture::new("4609-cap", 4096);
        let parts = vec![
            Part { path: "report/run.json".into(), source: Source::Bytes(vec![b'x'; 100]), encrypted: false, what: "record".into() },
            Part {
                path: "captures/linux-1.host.pcap".into(),
                source: Source::Host(Root::SandboxResults, "linux-1.host.pcap".into()),
                encrypted: true,
                what: "pcap".into(),
            },
        ];
        let err = write_archive_with(Cursor::new(Vec::new()), &json!({}), parts, &[], 4096, |_, _| capture.open(), |_, _| Err(String::new())).expect_err("refused");
        assert!(err.contains("-byte limit"), "{err}");
    }

    #[test]
    fn an_archive_over_its_limit_is_refused() {
        let parts = vec![Part { path: "captures/x.bin".into(), source: Source::Bytes(vec![0; 64]), encrypted: true, what: "x".into() }];
        let err = write_archive(Cursor::new(Vec::new()), &json!({}), parts, &[], 10).expect_err("refused");
        assert!(err.contains("-byte limit"), "{err}");
    }

    #[test]
    fn only_plain_records_stay_readable() {
        for name in ["j.host.pcap", "j.guest.pcap", "j.bodies.bin", "j.stream-tcp-0123456789abcd.jsonl", "j.diagnostics.zip", "j.unknown"] {
            assert!(malicious_capture(name), "{name}");
        }
        for name in ["j.sslkeys.log", "j.feed.jsonl", "j.webpages.jsonl", "j.shot-01.png", "j.screen.webm", "j.screen.meta"] {
            assert!(!malicious_capture(name), "{name}");
        }
    }

    #[test]
    fn names_are_single_safe_segments() {
        assert_eq!(safe_name("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(safe_name("..."), "file");
        assert_eq!(sigma_parts(&[("Proc Spawns/Shell".into(), "title: x".into())])[0].path, "sigma/01-proc_spawns_shell.yml");
    }

    #[test]
    fn the_sample_hash_and_url_runs_come_from_the_record() {
        assert_eq!(record_sha(&json!({"sandbox": {"sha256": "AB".repeat(32)}})), Some("ab".repeat(32)));
        assert_eq!(record_sha(&json!({"sha256": "nothex"})), None);
        assert!(url_run(&json!({"target": {"kind": "url"}})));
        assert_eq!(job_root("windows-ghosts-1"), Root::GhostsSandboxResults);
        assert_eq!(job_root("windows-1"), Root::WindowsSandboxResults);
        assert_eq!(job_root("linux-1"), Root::SandboxResults);
    }
}
