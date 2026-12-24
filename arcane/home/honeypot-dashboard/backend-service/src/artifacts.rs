//! Analysis artifact stores: ghidra-report-artifacts-v1 (one doc per
//! artifact) and sandbox-export-artifacts-v1 (chunked — reassembled here
//! by chunk_index). List endpoints exclude the data; download endpoints
//! stream the decoded bytes with the stored content type.

use crate::contract;
use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};
use base64::Engine;
use serde_json::{json, Value};

use crate::AppState;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// What a caller is told when the store fails. The store's own words go to
/// the log.
const STORE_UNAVAILABLE: &str = "artifact store unavailable";

fn store_failed(error: anyhow::Error) -> (StatusCode, String) {
    tracing::error!(error = %error, "artifact store read failed");
    (StatusCode::BAD_GATEWAY, STORE_UNAVAILABLE.to_string())
}

fn store_for(kind: &str) -> Option<(&'static str, &'static str)> {
    // (index, key field)
    match kind {
        "ghidra" => Some(("ghidra-report-artifacts-v1", "sha256")),
        "sandbox" => Some(("sandbox-export-artifacts-v1", "job")),
        _ => None,
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/artifacts/{kind}/{key}",
    summary = "Artifacts a run produced, one row per filename.",
    params(
        ("kind" = inline(contract::ArtifactKind), Path, description = "Artifact family."),
        ("key" = inline(String), Path, description = "Run id the artifacts belong to (a sha256 for ghidra, a job id for sandbox)."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list(
    State(state): State<AppState>,
    Path((kind, key)): Path<(String, String)>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let (index, field) = store_for(&kind).ok_or((StatusCode::NOT_FOUND, "unknown artifact kind".to_string()))?;
    let rows = rows(&state.es, index, field, &key).await.map_err(store_failed)?;
    Ok(Json(json!({"rows": rows})))
}

/// The sandbox artifacts one job exported, one row per filename, newest
/// first (the run view's artifact list, #4182).
pub async fn sandbox_rows(es: &crate::es::Es, job: &str) -> anyhow::Result<Vec<Value>> {
    let (index, field) = store_for("sandbox").expect("sandbox store");
    rows(es, index, field, job).await
}

async fn rows(es: &crate::es::Es, index: &str, field: &str, key: &str) -> anyhow::Result<Vec<Value>> {
    let body = json!({
        "size": 100,
        "_source": {"excludes": ["data_base64"]},
        "query": {"term": {field: key}},
        "sort": [{"imported_at": {"order": "desc", "unmapped_type": "date"}}]
    });
    let result = es.search_index(&[index], body).await?;
    // Chunked artifacts collapse to one row per filename.
    let mut rows: Vec<Value> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for hit in result["hits"]["hits"].as_array().into_iter().flatten() {
        let source = &hit["_source"];
        let filename = source["filename"].as_str().unwrap_or("").to_string();
        if filename.is_empty() || !seen.insert(filename.clone()) {
            continue;
        }
        rows.push(json!({
            "filename": filename,
            "kind": source["kind"],
            "content_type": source["content_type"],
            "size_bytes": source["size_bytes"],
            "imported_at": source["imported_at"],
        }));
    }
    Ok(rows)
}

#[utoipa::path(
    get,
    path = "/api/v1/artifacts/{kind}/{key}/{filename}",
    summary = "Download one artifact of a run.",
    params(
        ("kind" = inline(contract::ArtifactKind), Path, description = "Artifact family."),
        ("key" = inline(String), Path, description = "Run id the artifacts belong to."),
        ("filename" = inline(String), Path, description = "Exact stored filename; the handler refuses a path separator or a name outside this key."),
    ),
    responses(
        (status = 200, description = "The stored artifact bytes.", body = inline(serde_json::Value), content_type = "application/octet-stream"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 413, description = "The stored artifact is larger than this endpoint will serve.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 503, description = "A dependency this route needs is not configured or not reachable, or other downloads are using the memory set aside for them; retry shortly.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn download(
    State(state): State<AppState>,
    Path((kind, key, filename)): Path<(String, String, String)>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let artifact = reassemble(&state.es, &kind, &key, &filename, false).await?;
    let safe_name = filename.replace(['"', '\\', '\n', '\r', '/'], "_");
    let headers = [
        (header::CONTENT_TYPE, artifact.content_type.clone()),
        (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{safe_name}\"")),
        (header::CONTENT_LENGTH, artifact.bytes.len().to_string()),
    ];
    Ok((headers, held_body(artifact.bytes, artifact.held)))
}

/// One reassembled artifact. The memory it takes stays reserved until this is
/// dropped.
pub(crate) struct Artifact {
    pub(crate) bytes: Vec<u8>,
    pub(crate) content_type: String,
    held: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Artifact {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// One stored artifact's bytes and content type, its chunks checked and
/// reassembled (#2111). The stored size is checked, and its memory reserved,
/// before any of its bytes are read; the reservations of all downloads
/// together stay within one artifact's limit (#3977). `wait` queues for the
/// memory (the run zip, APIARY#4560), otherwise the caller is told to retry.
/// 404 when the store holds no such artifact.
pub(crate) async fn reassemble(
    es: &crate::es::Es,
    kind: &str,
    key: &str,
    filename: &str,
    wait: bool,
) -> Result<Artifact, (StatusCode, String)> {
    let (index, field) = store_for(kind).ok_or((StatusCode::NOT_FOUND, "unknown artifact kind".to_string()))?;
    let body = json!({
        "size": 1000,
        "_source": {"excludes": ["data_base64"]},
        "query": {"bool": {"filter": [
            {"term": {field: key}},
            {"term": {"filename": filename}}
        ]}},
        "sort": [{"chunk_index": {"order": "asc", "unmapped_type": "long"}}]
    });
    let result = es.search_index(&[index], body).await.map_err(store_failed)?;
    let hits = result["hits"]["hits"].as_array().cloned().unwrap_or_default();
    if hits.is_empty() {
        return Err((StatusCode::NOT_FOUND, "no such artifact".into()));
    }

    // #2111: validate the chunk set BEFORE decoding anything into the
    // response. A partially indexed artifact — reachable while #764's
    // per-file retry loop is still failing (#2109's oversized-bulk loop is
    // one standing way it keeps failing) — used to be served as a 200 OK
    // truncated pcap. Now the operator gets an explicit retry-later error
    // naming the gap instead of evidence bytes that lie.
    let sources: Vec<&Value> = hits.iter().map(|hit| &hit["_source"]).collect();
    let (_, declared_size) =
        validated_chunk_set(&sources).map_err(|message| (StatusCode::SERVICE_UNAVAILABLE, message))?;

    // The import tiers cap stored artifacts at MAX_CHUNKED_ARTIFACT_BYTES
    // (es_importer.rs and importer.py share the constant's semantics); refuse
    // anything declaring larger before reading it, so drift between the tiers'
    // caps fails loudly here instead of inside an OOM kill.
    if let Some(size) = declared_size.filter(|size| *size > MAX_ARTIFACT_DOWNLOAD_BYTES) {
        return Err(too_large(format!("artifact declares {size} bytes")));
    }

    // An artifact that declares no size is taken to be as large as allowed.
    let share = memory_share(declared_size.unwrap_or(MAX_ARTIFACT_DOWNLOAD_BYTES));
    let memory = ARTIFACT_MEMORY.clone();
    let held = if wait {
        memory
            .acquire_many_owned(share)
            .await
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "artifact reassembly is closed".to_string()))?
    } else {
        memory.try_acquire_many_owned(share).map_err(|_| {
            (StatusCode::SERVICE_UNAVAILABLE, "other artifact downloads are in progress; retry shortly".to_string())
        })?
    };

    let mut bytes: Vec<u8> = Vec::with_capacity(declared_size.unwrap_or(0) as usize);
    let mut content_type = "application/octet-stream".to_string();
    // One chunk at a time, so the store's answer is never larger than one.
    for hit in &hits {
        if let Some(ct) = hit["_source"]["content_type"].as_str() {
            content_type = ct.to_string();
        }
        let id = hit["_id"].as_str().unwrap_or_default();
        let one = json!({"size": 1, "_source": ["data_base64"], "query": {"ids": {"values": [id]}}});
        let answer = es.search_index(&[index], one).await.map_err(store_failed)?;
        let encoded = answer["hits"]["hits"][0]["_source"]["data_base64"].as_str().unwrap_or("");
        let chunk = base64::engine::general_purpose::STANDARD.decode(encoded).map_err(|error| {
            tracing::error!(error = %error, "artifact chunk does not decode");
            (StatusCode::BAD_GATEWAY, "a stored chunk of this artifact does not decode".to_string())
        })?;
        // Never past what was reserved, whatever the manifest said.
        let limit = declared_size.unwrap_or(MAX_ARTIFACT_DOWNLOAD_BYTES);
        if (bytes.len() + chunk.len()) as u64 > limit {
            return Err(match declared_size {
                Some(size) => (StatusCode::BAD_GATEWAY, format!("artifact holds more than the {size} bytes its manifest declares")),
                None => too_large("artifact".to_string()),
            });
        }
        bytes.extend_from_slice(&chunk);
    }
    // Manifest cross-check: size_bytes describes the whole artifact, so the
    // reassembled byte count must agree even when the chunk COUNT was right.
    if let Some(size) = declared_size {
        if size != bytes.len() as u64 {
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("artifact reassembled to {} bytes but its manifest declares {size}", bytes.len()),
            ));
        }
    }
    Ok(Artifact { bytes, content_type, held })
}

fn too_large(what: String) -> (StatusCode, String) {
    (StatusCode::PAYLOAD_TOO_LARGE, format!("{what}, over the {MAX_ARTIFACT_DOWNLOAD_BYTES}-byte reassembly cap"))
}

/// Upper bound on a single download's reassembled buffer — mirrors
/// MAX_CHUNKED_ARTIFACT_BYTES in es_importer.rs (kept a literal here so the
/// serving tier's contract doesn't move silently with the import tier's).
pub(crate) const MAX_ARTIFACT_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// The memory all reassembled artifacts may take together, in MiB: one of the
/// largest, or many small ones.
const MEMORY_MIB: u32 = (MAX_ARTIFACT_DOWNLOAD_BYTES >> 20) as u32;

static ARTIFACT_MEMORY: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(MEMORY_MIB as usize)));

fn memory_share(size: u64) -> u32 {
    size.div_ceil(1 << 20).clamp(1, MEMORY_MIB as u64) as u32
}

/// The piece of a download handed to the connection at a time.
const SEND_BYTES: usize = 64 * 1024;
/// A caller that takes nothing for this long is given up on.
const SEND_STALL: Duration = Duration::from_secs(60);
/// The longest one download may hold its memory.
const SEND_DEADLINE: Duration = Duration::from_secs(30 * 60);

/// The response body of a reassembled artifact. The bytes and their reserved
/// memory are released when the last piece is handed over, when the caller
/// goes away, or when it stops reading; a body given up on ends in an error,
/// so it cannot pass for the whole file.
fn held_body(bytes: Vec<u8>, held: OwnedSemaphorePermit) -> axum::body::Body {
    held_body_within(bytes, held, SEND_STALL, SEND_DEADLINE)
}

fn held_body_within(bytes: Vec<u8>, held: OwnedSemaphorePermit, stall: Duration, longest: Duration) -> axum::body::Body {
    let total = bytes.len();
    let (sender, receiver) = tokio::sync::mpsc::channel::<axum::body::Bytes>(1);
    tokio::spawn(async move {
        let _held = held;
        let deadline = Instant::now() + longest;
        // Copies, so a piece still queued does not keep the whole buffer alive.
        for piece in bytes.chunks(SEND_BYTES) {
            let wait = stall.min(deadline.saturating_duration_since(Instant::now()));
            let piece = axum::body::Bytes::copy_from_slice(piece);
            if tokio::time::timeout(wait, sender.send(piece)).await.map_or(true, |sent| sent.is_err()) {
                break;
            }
        }
    });
    axum::body::Body::from_stream(futures::stream::unfold((receiver, 0usize, false), move |(mut receiver, sent, ended)| async move {
        if ended {
            return None;
        }
        match receiver.recv().await {
            Some(piece) => {
                let sent = sent + piece.len();
                Some((Ok(piece), (receiver, sent, false)))
            }
            None if sent < total => Some((Err(std::io::Error::other("download given up on")), (receiver, sent, true))),
            None => None,
        }
    }))
}

/// Chunk-set validation for download (#2111). Every chunk carries
/// chunk_index/total_chunks (and the manifest's size_bytes rides along on
/// each), so a reader CAN tell a partial set from a complete one — this is
/// the check the writer's own comment always assumed someone does. Returns
/// `(total_chunks, manifest size_bytes)` or an operator-facing description
/// of exactly what is wrong with the set. Input must be sorted by
/// chunk_index ascending, as the download query guarantees.
fn validated_chunk_set(sources: &[&Value]) -> Result<(u64, Option<u64>), String> {
    // A whole-document artifact: the importer writes the Ghidra report and the
    // callgraph as one document each, with no chunk fields at all. One such
    // document is the complete artifact, and its size_bytes is checked against
    // the decoded bytes by the caller. Before this, the reader refused every
    // one of them (503) as a chunk set missing its total_chunks stamp.
    if sources.len() == 1 && sources[0]["total_chunks"].is_null() && sources[0]["chunk_index"].is_null() {
        return Ok((1, sources[0]["size_bytes"].as_u64()));
    }
    let mut total_chunks: Option<u64> = None;
    let mut declared_size: Option<u64> = None;
    let mut indices: Vec<u64> = Vec::with_capacity(sources.len());
    for source in sources {
        let total = source["total_chunks"].as_u64().unwrap_or(0);
        if total == 0 {
            return Err("artifact chunk is missing its total_chunks stamp".to_string());
        }
        if total_chunks.is_some_and(|known| known != total) {
            return Err(format!(
                "artifact chunks disagree on total_chunks ({total} vs {})",
                total_chunks.unwrap_or(0)
            ));
        }
        total_chunks = Some(total);
        let index = source["chunk_index"].as_u64().unwrap_or(u64::MAX);
        if indices.contains(&index) {
            return Err(format!("artifact holds chunk {index} twice"));
        }
        indices.push(index);
        declared_size = source["size_bytes"].as_u64().or(declared_size);
    }
    let total = total_chunks.unwrap_or_default();
    if indices.len() as u64 != total {
        let have: std::collections::HashSet<u64> = indices.iter().copied().collect();
        let missing: Vec<String> =
            (0..total).filter(|index| !have.contains(index)).map(|index| index.to_string()).collect();
        return Err(format!(
            "artifact is only partially indexed: have {} of {total} chunks (missing {}); retry after the next import pass",
            indices.len(),
            missing.join(", ")
        ));
    }
    if indices.iter().enumerate().any(|(position, &index)| index != position as u64) {
        return Err("artifact chunk indices are not contiguous from zero".to_string());
    }
    Ok((total, declared_size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn chunk(index: u64, total: u64, size: u64) -> Value {
        json!({"chunk_index": index, "total_chunks": total, "size_bytes": size, "data_base64": ""})
    }

    /// An Elasticsearch holding one artifact in `chunks`, declaring `size`
    /// bytes; `loaded` counts the reads that asked for its bytes.
    async fn store(chunks: Vec<&'static [u8]>, size: u64) -> (crate::es::Es, Arc<AtomicUsize>) {
        let loaded = Arc::new(AtomicUsize::new(0));
        let counted = loaded.clone();
        let answer = move |body: String| async move {
            let body: Value = serde_json::from_str(&body).unwrap_or_default();
            let total = chunks.len();
            let meta = |i: usize| json!({"chunk_index": i, "total_chunks": total, "size_bytes": size});
            let hits: Vec<Value> = if let Some(id) = body["query"]["ids"]["values"][0].as_str() {
                counted.fetch_add(1, Ordering::SeqCst);
                let i: usize = id.parse().unwrap();
                let data = base64::engine::general_purpose::STANDARD.encode(chunks[i]);
                vec![json!({"_id": id, "_source": {"data_base64": data}})]
            } else {
                if body["_source"]["excludes"][0] != "data_base64" {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
                (0..total).map(|i| json!({"_id": i.to_string(), "_source": meta(i)})).collect()
            };
            axum::Json(json!({"hits": {"hits": hits}, "_shards": {"failed": 0}}))
        };
        let app = axum::Router::new().route("/{index}/_search", axum::routing::post(answer));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (crate::es::Es::connect(&url).expect("client"), loaded)
    }

    /// The memory budget is one for the process, so the tests that take from it
    /// run one after another in here.
    #[tokio::test]
    async fn the_size_is_checked_and_reserved_before_any_bytes_are_read() {
        // Over the cap: refused on the metadata alone.
        let (es, loaded) = store(vec![b"abc"], MAX_ARTIFACT_DOWNLOAD_BYTES + 1).await;
        let (status, _) = reassemble(&es, "sandbox", "job", "a.pcap", false).await.err().expect("refused");
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(loaded.load(Ordering::SeqCst), 0);

        // No memory left: told to retry, still without reading any bytes.
        let (es, loaded) = store(vec![b"abc", b"def"], 6).await;
        let all = ARTIFACT_MEMORY.clone().acquire_many_owned(MEMORY_MIB).await.unwrap();
        let (status, message) = reassemble(&es, "sandbox", "job", "a.pcap", false).await.err().expect("busy");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{message}");
        assert_eq!(loaded.load(Ordering::SeqCst), 0);
        drop(all);

        // Chunk by chunk, and the share stays taken while the artifact lives.
        let artifact = reassemble(&es, "sandbox", "job", "a.pcap", false).await.expect("assembled");
        assert_eq!(artifact.bytes, b"abcdef");
        assert_eq!(loaded.load(Ordering::SeqCst), 2);
        assert_eq!(ARTIFACT_MEMORY.available_permits(), MEMORY_MIB as usize - 1);
        // ... and on into the response, until it has been taken.
        let body = held_body(artifact.bytes, artifact.held);
        assert_eq!(axum::body::to_bytes(body, 1024).await.unwrap().as_ref(), b"abcdef");

        // A store holding more than it declares is not read past that.
        let (es, _) = store(vec![b"abc", b"def"], 4).await;
        let (status, _) = reassemble(&es, "sandbox", "job", "a.pcap", false).await.err().expect("refused");
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        all_released().await;

        // A caller that stops reading is given up on: the memory comes back
        // and the body does not end as if it were whole.
        let held = ARTIFACT_MEMORY.clone().acquire_many_owned(MEMORY_MIB).await.unwrap();
        let body = held_body_within(vec![7u8; SEND_BYTES * 8], held, Duration::from_millis(50), SEND_DEADLINE);
        all_released().await;
        assert!(axum::body::to_bytes(body, usize::MAX).await.is_err());
    }

    async fn all_released() {
        let all = tokio::time::timeout(Duration::from_secs(5), ARTIFACT_MEMORY.acquire_many(MEMORY_MIB)).await;
        drop(all.expect("the memory is released").unwrap());
    }

    #[test]
    fn a_whole_document_artifact_validates_without_chunk_fields() {
        // The Ghidra report and callgraph: one document, no chunk fields.
        let whole = json!({"data_base64": "aGk=", "size_bytes": 2, "content_type": "text/html"});
        assert_eq!(validated_chunk_set(&[&whole]), Ok((1, Some(2))));
        // Several documents that lack the stamp are still refused.
        let stamped_less = json!({"data_base64": "aGk="});
        assert!(validated_chunk_set(&[&stamped_less, &stamped_less]).is_err());
    }

    #[test]
    fn a_complete_contiguous_set_validates() {
        let sources = [chunk(0, 3, 90), chunk(1, 3, 90), chunk(2, 3, 90)];
        let (total, size) = validated_chunk_set(&sources.iter().collect::<Vec<_>>()).expect("complete set");
        assert_eq!(total, 3);
        assert_eq!(size, Some(90));
    }

    #[test]
    fn a_missing_middle_chunk_is_named_in_the_error() {
        let sources = [chunk(0, 3, 90), chunk(2, 3, 90)];
        let message = validated_chunk_set(&sources.iter().collect::<Vec<_>>()).unwrap_err();
        assert!(message.contains("1 of 3 chunks missing") || message.contains("missing 1"), "{message}");
        assert!(message.contains("partially indexed"), "{message}");
    }

    #[test]
    fn a_missing_tail_chunk_is_rejected_too() {
        // The shape #764/#2109 retry loops actually produce: a prefix of
        // chunks lands, the rest never do until the next successful pass.
        let sources = [chunk(0, 4, 40), chunk(1, 4, 40), chunk(2, 4, 40)];
        let message = validated_chunk_set(&sources.iter().collect::<Vec<_>>()).unwrap_err();
        assert!(message.contains("3 of 4"), "{message}");
        assert!(message.contains("missing 3"), "{message}");
    }

    #[test]
    fn a_duplicate_index_cannot_pass_as_a_full_set() {
        let sources = [chunk(0, 3, 30), chunk(1, 3, 30), chunk(1, 3, 30)];
        let message = validated_chunk_set(&sources.iter().collect::<Vec<_>>()).unwrap_err();
        assert!(message.contains("twice"), "{message}");
    }

    #[test]
    fn chunks_disagreeing_on_total_are_rejected() {
        let sources = [chunk(0, 3, 30), chunk(1, 5, 30)];
        let message = validated_chunk_set(&sources.iter().collect::<Vec<_>>()).unwrap_err();
        assert!(message.contains("disagree"), "{message}");
    }

    #[test]
    fn a_chunk_without_the_total_stamp_is_rejected() {
        let sources = [json!({"chunk_index": 0, "data_base64": ""})];
        let message = validated_chunk_set(&sources.iter().collect::<Vec<_>>()).unwrap_err();
        assert!(message.contains("total_chunks"), "{message}");
    }
}
