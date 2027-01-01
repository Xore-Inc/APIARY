#!/usr/bin/env python3
"""Ship Zeek's wire-extracted files into Elasticsearch (#1738, decision 5).

Zeek writes two halves of the same fact and neither is much use alone: a
files.log row carrying the hashes, mime type and the connection uid, and the
bytes themselves under an opaque per-file name. This joins them and stores
both, so the artefact survives the VPS being wiped or rebuilt -- which
disk-only storage does not.

Deliberately not a Filebeat input. Filebeat ships lines; this has to read a
second file per line, base64 it, and pair the two. That is an importer's job,
and the existing es-results-importer sets the precedent for one.

What this does NOT do, on purpose:

  * decompress, unpack, parse or execute anything. These are attacker-supplied
    binaries; the only operation performed on the bytes is base64.
  * trust the filename from the wire. Zeek names extracted files by its own
    file id, and only that name is ever used to open anything.
  * re-send. The index is asked for every content before it is stored, and the
    document id is the content's sha256, so a restart or a re-read of the log
    does not duplicate, and a content whose record has expired is stored again
    (#5562).

A line that is read goes onto a list that is saved with the read position, and
leaves it only when it is stored, refused for good, or its file has been missing
for GIVE_UP_SECONDS (#5477). The list has a limit; when it is full no further
lines are read. The sensor's logs and carved files are removed after their
retention whatever this has done with them, so the status document counts what
was given up and the logs that went before they were read to their end.
"""

import base64
import hashlib
import http.client
import json
import os
import ssl
import sys
import time
from pathlib import Path
from urllib import error, request

ES_URL = os.environ.get("ES_URL", "http://elasticsearch:9200")
FILES_LOG_DIR = Path(os.environ.get("ZEEK_LOG_DIR", "/logs/zeek"))
EXTRACT_DIR = Path(os.environ.get("ZEEK_EXTRACT_DIR", "/logs/zeek-extract"))
STATE_PATH = Path(os.environ.get("STATE_PATH", "/state/extracted-files.json"))
INTERVAL = int(os.environ.get("IMPORT_INTERVAL", "60"))

# Must not exceed the extraction policy's own per-file cap, or this would
# happily ship something that policy meant to bound. Kept slightly above it so
# a policy change upward is visible as a skip rather than silent truncation.
MAX_BYTES = int(os.environ.get("MAX_FILE_BYTES", str(16 * 1024 * 1024)))

# #5477: the saved list of lines that are read and not yet stored.
QUEUE_MAX = int(os.environ.get("QUEUE_MAX", "5000"))
# A file that is not there or cannot be read is given up after this long. A
# store that does not answer is never a reason to give up.
GIVE_UP_SECONDS = 24 * 3600
# HTTP answers that say this document will never be accepted.
REFUSED_FOR_GOOD = (400, 413)
# A request that got no answer, or one that cannot be read.
NO_ANSWER = (OSError, http.client.HTTPException, ValueError)
CHUNK = 100
STATUS_PATH = "/dashboard-extracted-files-status-v1/_doc/importer"


def _es_auth_header() -> str:
    """#3981: ES_USERNAME with ES_PASSWORD or ES_PASSWORD_FILE, or a curl
    config file (ES_CURL_CONFIG, `user = "name:password"`). Empty = anonymous."""
    user = os.environ.get("ES_USERNAME", "").strip()
    password = os.environ.get("ES_PASSWORD", "").strip()
    password_file = os.environ.get("ES_PASSWORD_FILE", "").strip()
    config = os.environ.get("ES_CURL_CONFIG", "").strip()
    if not password and password_file:
        with open(password_file, encoding="utf-8") as fh:
            password = fh.read().strip()
    if not user and config and os.path.isfile(config):
        with open(config, encoding="utf-8") as fh:
            for line in fh:
                key, _, value = line.partition("=")
                if key.strip() == "user":
                    user, _, password = value.strip().strip('"').partition(":")
    if not (user and password):
        return ""
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def _es_ssl_context(url: str):
    """The APIARY CA (ES_CA_CERT) for an https ES URL, TLS 1.2 minimum."""
    if not url.startswith("https:"):
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ca = os.environ.get("ES_CA_CERT", "").strip()
    if ca:
        ctx.load_verify_locations(cafile=ca)
    else:
        ctx.load_default_certs()
    return ctx


def log(message: str) -> None:
    print(f"extracted-file-importer: {message}", file=sys.stderr, flush=True)


def load_state() -> dict:
    try:
        data = json.loads(STATE_PATH.read_text())
    except (OSError, ValueError):
        data = {}
    return {
        # Per log file, by inode: how far it is read (#5593).
        "files": data.get("files", {}),
        # The read lines that are not stored yet, oldest first.
        "queue": data.get("queue", []),
        "refused": int(data.get("refused", 0)),
        "gone": int(data.get("gone", 0)),
        "unread_logs": int(data.get("unread_logs", 0)),
        "last_error": data.get("last_error", ""),
        # The positions by name of a state from before, taken over once.
        "offsets": {k: int(v) for k, v in data.get("offsets", {}).items()},
    }


def save_state(state: dict) -> None:
    try:
        STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        # Written beside it and renamed: a half-written state would lose the list.
        new = STATE_PATH.with_name(STATE_PATH.name + ".new")
        new.write_text(json.dumps(state))
        os.replace(new, STATE_PATH)
    except OSError as exc:
        log(f"could not persist state: {exc}")


def iso(seconds: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def status(state: dict) -> dict:
    """What is waiting, for the page about the captures."""
    queue = state["queue"]
    return {
        "@timestamp": iso(time.time()),
        "waiting": len(queue),
        "waiting_max": QUEUE_MAX,
        "oldest_since": iso(min(item["since"] for item in queue)) if queue else None,
        "reading_paused": len(queue) >= QUEUE_MAX,
        "refused": state["refused"],
        "gone": state["gone"],
        "unread_logs_removed": state["unread_logs"],
        "last_error": state["last_error"] if queue else "",
    }


def es_post(path: str, body: bytes, content_type: str = "application/json"):
    req = request.Request(f"{ES_URL}{path}", data=body, method="POST")
    req.add_header("Content-Type", content_type)
    auth = _es_auth_header()
    if auth:
        req.add_header("Authorization", auth)
    with request.urlopen(req, timeout=30, context=_es_ssl_context(ES_URL)) as response:
        return json.loads(response.read())


def indexed(digests: list) -> set:
    """Which of `digests` have a record. The index is the authority, not the
    state file: a content whose record has expired is stored again (#5562)."""
    query = json.dumps(
        {
            "size": 0,
            "query": {"terms": {"file.hash.sha256": digests}},
            "aggs": {"stored": {"terms": {"field": "file.hash.sha256", "size": len(digests)}}},
        }
    )
    try:
        result = es_post("/extracted-files-v1-*/_search", query.encode())
    except error.HTTPError as exc:
        # A missing index is not an error: nothing has been shipped yet.
        if exc.code == 404:
            return set()
        raise
    buckets = result.get("aggregations", {}).get("stored", {}).get("buckets", [])
    return {bucket["key"] for bucket in buckets}


def head_of(handle, length: int) -> str:
    handle.seek(0)
    return hashlib.sha256(handle.read(length)).hexdigest()


def read_files_log(state: dict, room: int) -> list:
    """Up to `room` new lines from every files.log Zeek has written, including
    rotated ones -- an artefact extracted just before a rotation would
    otherwise never be paired.

    A read position per file, so that each cycle reads only what is new
    (#2645). The file is known by its inode and its first bytes, not its name
    (#5593): a renamed log is finished where it stopped, and a new or rewritten
    one under an old name is read from its start.
    """
    records = []
    known, files, old = state["files"], {}, state["offsets"]

    def unread(entry: dict) -> bool:
        return entry["offset"] < entry.get("size", 0)

    for path in sorted(FILES_LOG_DIR.glob("files*.log")):
        try:
            with path.open("rb") as handle:
                info = os.fstat(handle.fileno())
                key = str(info.st_ino)
                entry = known.get(key)
                if entry and (
                    info.st_size < entry["offset"] or head_of(handle, entry["n"]) != entry["head"]
                ):
                    # Another file under this inode: the old one is gone.
                    state["unread_logs"] += unread(entry)
                    entry = None
                if entry:
                    start = entry["offset"]
                else:
                    start = old.get(path.name, 0) if not known else 0
                    start = start if start <= info.st_size else 0
                handle.seek(start)
                while len(records) < room:
                    line = handle.readline()
                    # A trailing partial line means Zeek is mid-write; it is
                    # read whole the next time.
                    if not line.endswith(b"\n"):
                        break
                    start += len(line)
                    line = line.strip()
                    if not line or line.startswith(b"#"):
                        continue
                    try:
                        record = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(record, dict) and (
                        record.get("extracted") or find_extracted(record)
                    ):
                        records.append(record)
                length = min(info.st_size, 1024)
                files[key] = {
                    "name": path.name,
                    "size": info.st_size,
                    "offset": start,
                    "n": length,
                    "head": head_of(handle, length),
                }
        except OSError as exc:
            log(f"could not read {path}: {exc}")
            key = next((k for k, v in known.items() if v["name"] == path.name), None)
            if key:
                files[key] = known[key]
    state["unread_logs"] += sum(unread(entry) for key, entry in known.items() if key not in files)
    state["files"], state["offsets"] = files, {}
    return records


def find_extracted(record: dict) -> Path | None:
    """Locate the bytes for a files.log row.

    Only Zeek's own identifiers are used to build the path. The filename the
    wire supplied is never touched -- it is attacker-controlled input, and the
    whole point of Zeek's naming is that it is not.
    """
    name = record.get("extracted")
    if name:
        candidate = EXTRACT_DIR / Path(name).name
        if candidate.is_file():
            return candidate
    fuid = record.get("fuid")
    if fuid:
        candidate = EXTRACT_DIR / f"{Path(fuid).name}.bin"
        if candidate.is_file():
            return candidate
    return None


def _first(value):
    """Zeek's older files.log schema used sets for the connection fields; the
    current one uses scalars. Accept either."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


def hash_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    """sha256 of a file read in fixed-size windows, so a single artefact --
    including one over MAX_BYTES -- never has to be held whole in memory
    just to identify it."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def build_document(record: dict, path: Path, sha256: str, size: int, raw: bytes | None) -> dict:
    file_doc = {
        "hash": {
            "sha256": sha256,
            "md5": record.get("md5"),
            "sha1": record.get("sha1"),
        },
        "size": size,
        "mime_type": record.get("mime_type"),
        "source": record.get("source"),
        "extracted_name": path.name,
    }
    # #4670: the hashes above are of the bytes on disk. After a cutoff or a gap
    # those are not the file's content, so the record must say so.
    if record.get("extracted_cutoff") or record.get("missing_bytes"):
        file_doc["partial"] = True
    if raw is None:
        # #2645: over MAX_BYTES. The bytes are deliberately never shipped
        # (that is the whole point of the cap), but the artefact's
        # existence must still be auditable instead of vanishing with no
        # trace -- see the module docstring's "re-send" note for why
        # sha256 is the identity key either way.
        file_doc["oversized"] = True
    else:
        file_doc["bytes"] = base64.b64encode(raw).decode("ascii")
    return {
        "@timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
        "event": {"sensor": "zeek", "category": "extracted_file"},
        "file": file_doc,
        # Field names verified against real Zeek 8 JSON output rather than
        # assumed: this schema carries `uid` and `id.orig_h`/`id.resp_h`, not
        # the `conn_uids`/`tx_hosts`/`rx_hosts` of older documentation. The
        # older names are accepted as a fallback so a schema change in either
        # direction degrades to a missing field rather than a wrong one.
        "network": {
            "session_id": record.get("uid") or _first(record.get("conn_uids")),
            "transport": "tcp",
        },
        "source": {
            "ip": record.get("id.orig_h") or _first(record.get("tx_hosts")),
            "port": record.get("id.orig_p"),
        },
        "destination": {
            "ip": record.get("id.resp_h") or _first(record.get("rx_hosts")),
            "port": record.get("id.resp_p"),
        },
    }


def document_of(path: Path, item: dict, size: int) -> dict:
    raw = path.read_bytes() if size <= MAX_BYTES else None
    sha256 = item["sha256"]
    if raw is not None and hashlib.sha256(raw).hexdigest() != sha256:
        del item["sha256"]
        raise OSError("the file changed while it was read")
    return build_document(item["record"], path, sha256, size, raw)


def create(sha256: str, document: dict) -> None:
    """Store one document under its content's sha256."""
    index = "extracted-files-v1-" + time.strftime("%Y.%m.%d", time.gmtime())
    try:
        es_post(f"/{index}/_create/{sha256}", json.dumps(document).encode())
    except error.HTTPError as exc:
        if exc.code != 409:  # 409: it is there already.
            raise


def resolve(item: dict) -> tuple:
    """The item's file, its size and, on the item, its sha256."""
    path = find_extracted(item["record"])
    if path is None:
        raise OSError("the extracted file is not there")
    size = path.stat().st_size
    if size and "sha256" not in item:
        # In fixed windows, so an oversized file is never held whole (#2645).
        item["sha256"] = hash_file(path)
    return path, size


def process_chunk(state: dict, chunk: list) -> tuple:
    """Store what of `chunk` is not stored. Returns how many were stored, the
    items that stay and whether the store answered."""
    ready, stay = [], []

    def wait_for_file(item, exc):
        state["last_error"] = str(exc)[:300]
        if time.time() - item["since"] >= GIVE_UP_SECONDS:
            state["gone"] += 1
            log(f"gave up on {item['record'].get('extracted')}: {exc}")
        else:
            stay.append(item)

    for item in chunk:
        try:
            path, size = resolve(item)
        except OSError as exc:
            wait_for_file(item, exc)
            continue
        if size:  # an empty file is nothing to keep
            ready.append((item, path, size))
    try:
        stored = indexed(sorted({item["sha256"] for item, _, _ in ready})) if ready else set()
    except NO_ANSWER as exc:
        state["last_error"] = str(exc)[:300]
        return 0, stay + [item for item, _, _ in ready], False
    shipped = 0
    for at, (item, path, size) in enumerate(ready):
        if item["sha256"] in stored:
            continue
        if size > MAX_BYTES:
            log(f"{path.name}: {size} bytes exceeds the {MAX_BYTES} cap; indexing metadata only")
        try:
            document = document_of(path, item, size)
        except OSError as exc:
            log(f"could not read {path}: {exc}")
            wait_for_file(item, exc)
            continue
        sha256 = item["sha256"]
        try:
            create(sha256, document)
        except error.HTTPError as exc:
            state["last_error"] = str(exc)[:300]
            if exc.code in REFUSED_FOR_GOOD:
                state["refused"] += 1
                log(f"{path.name}: refused for good: {exc}")
            else:
                log(f"could not ship {path.name}: {exc}")
                stay.append(item)
        except NO_ANSWER as exc:
            state["last_error"] = str(exc)[:300]
            rest = [other for other, _, _ in ready[at:] if other["sha256"] not in stored]
            return shipped, stay + rest, False
        else:
            stored.add(sha256)
            shipped += 1
    return shipped, stay, True


def import_once(state: dict) -> int:
    now = time.time()
    room = max(QUEUE_MAX - len(state["queue"]), 0)
    state["queue"] += [{"record": record, "since": now} for record in read_files_log(state, room)]
    # The position and the list are saved together before anything is stored.
    save_state(state)
    shipped, left, queue = 0, [], state["queue"]
    for at in range(0, len(queue), CHUNK):
        done, stay, answered = process_chunk(state, queue[at : at + CHUNK])
        shipped += done
        left += stay
        if not answered:
            # Everything from here stays.
            left += queue[at + CHUNK :]
            log(f"store unavailable, {len(left)} waiting: {state['last_error']}")
            break
    state["queue"] = left
    try:
        es_post(STATUS_PATH, json.dumps(status(state)).encode())
    except NO_ANSWER as exc:
        log(f"could not write the status: {exc}")
    return shipped


def main() -> int:
    log(f"watching {EXTRACT_DIR} against {FILES_LOG_DIR}, every {INTERVAL}s")
    state = load_state()
    while True:
        try:
            shipped = import_once(state)
            if shipped:
                log(f"shipped {shipped} artefact(s)")
        except Exception as exc:  # keep the loop alive; a bad cycle is not fatal
            log(f"cycle failed: {exc}")
        # Always persist: offsets must survive a restart even on a cycle
        # that shipped nothing, or a restart forces a full log re-scan.
        save_state(state)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    sys.exit(main())
