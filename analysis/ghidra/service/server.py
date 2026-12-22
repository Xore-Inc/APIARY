#!/usr/bin/env python3
"""Replacement Ghidra headless analysis service (#245).

Drop-in for biniamfd/ghidra-headless-rest's 5 routes that
analysis/ghidra/worker/ghidra-worker.py's GhidraClient actually calls
(confirmed directly against its own docstring, not assumed):

    GET  /v1/health
    POST /analyze                  multipart field "file"
    GET  /status/{job_id}
    GET  /results/{job_id}/functions?offset=&limit=
    GET  /results/{job_id}/strings
    GET  /results/{job_id}/imports

Also covers the extra surface a locally-evaluated Rev·Deck rewrite (#1164)
needs and our own minimal service didn't have before (verified live against
that rewrite's webui/app.py and webui/ghidra_assistant.py, not guessed at):

    POST /analyze_b64              JSON {file_b64, filename, persist}
    GET  /jobs
    DELETE /jobs/{job_id}
    POST /tools/status              JSON {job_id}
    POST /tools/list_functions      JSON {job_id, offset, limit}
    POST /tools/list_imports        JSON {job_id}
    POST /tools/list_strings        JSON {job_id, min_length}
    POST /tools/query_artifacts     JSON {job_id, query, regex}
    POST /tools/decompile_function  JSON {job_id, addr}
    POST /tools/get_xrefs           JSON {job_id, addr}

Every route except GET /v1/health needs `Authorization: Bearer <token>`
(#3974). GHIDRA_SERVICE_TOKENS_FILE names one client per line (`<client>
<token>`); the service refuses to start without it. A job belongs to the
client that uploaded it, and other clients get the same 404 as for a job that
does not exist. Uploading the same bytes shares the existing job, since that
client already holds the sample. Uploads are bounded by size, by queued jobs
per client, by concurrent uploads and by free disk space.

Deliberately stdlib-only, matching worker/ghidra-worker.py's own rule for
the same reason: this replaces a single-maintainer third-party dependency,
so it should not trade that risk for a pip dependency tree of its own.
Runs `support/analyzeHeadless` as a subprocess with -postScript
export_json.py (this directory) -- the actual decompilation/extraction
logic lives entirely in that Jython script via Ghidra's own public
scripting API, not here.
"""

import base64
import binascii
import concurrent.futures
import contextlib
import hashlib
import hmac
import http.server
import io
import json
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from pathlib import Path
from urllib.parse import parse_qsl

import security_index

GHIDRA_BIN = os.environ.get("GHIDRA_ANALYZE_HEADLESS", "/opt/ghidra/support/analyzeHeadless")
SCRIPT_DIR = os.environ.get("GHIDRA_SCRIPT_DIR", "/opt/service")
DATA_DIR = Path(os.environ.get("GHIDRA_DATA_DIR", "/data/ghidra_projects"))
# Functions of every program analysed here, for "seen before" (#4631). Derived
# data: deleting it only forgets, and analysing a sample again adds it back.
BSIM_DATABASE = DATA_DIR / "bsim" / "apiary"
ANALYSIS_TIMEOUT = int(os.environ.get("ANALYSIS_TIMEOUT", "3600"))
PORT = int(os.environ.get("PORT", "9090"))
# Mirrors export_json.py's own MAX_DECOMPILE_FUNCTIONS env var (same name,
# same default) -- read here only to report an honest decompile-coverage
# ratio in the security index (#1180), never to change what gets exported.
GHIDRA_MAX_DECOMPILE_FUNCTIONS = int(os.environ.get("GHIDRA_MAX_DECOMPILE_FUNCTIONS", "500"))
# #2983: the directory Dockerfile unzips the official release into (the same
# root GHIDRA_BIN and export_json.py's own scripting API both run against),
# not a separately-tracked value -- if this ever drifted from the actual
# install, GHIDRA_BIN would already be broken.
GHIDRA_INSTALL_DIR = os.environ.get("GHIDRA_INSTALL_DIR", "/opt/ghidra")

TOKENS_FILE = os.environ.get("GHIDRA_SERVICE_TOKENS_FILE", "/run/secrets/ghidra_service_tokens")
MIN_TOKEN_LENGTH = 32

# Admission limits (#3974). Analysis is serial, so a waiting job costs only its
# sample on disk, but nothing else stops a client from filling that disk.
MAX_UPLOAD_BYTES = int(os.environ.get("GHIDRA_MAX_UPLOAD_BYTES", str(256 * 1024 * 1024)))
MAX_JSON_BYTES = int(os.environ.get("GHIDRA_MAX_JSON_BYTES", str(1024 * 1024)))
MAX_PENDING_JOBS = int(os.environ.get("GHIDRA_MAX_PENDING_JOBS", "16"))  # per client
MAX_CONCURRENT_UPLOADS = int(os.environ.get("GHIDRA_MAX_CONCURRENT_UPLOADS", "4"))
MIN_FREE_BYTES = int(os.environ.get("GHIDRA_MIN_FREE_BYTES", str(5 * 1024 * 1024 * 1024)))
RETRY_AFTER_SECONDS = 30

REQUIRED_ARTIFACTS = ("functions.json", "strings.json", "imports.json")

# The 3 real artifact files a route can ever be asked to read, keyed by the
# same literal alternation the /results/{job}/{kind} route regex matches --
# an explicit allow-list dict, not an f-string built from the request path,
# so "kind" can never become an arbitrary filename regardless of what a
# future route change might accidentally let through.
ARTIFACT_FILES = {
    "functions": "functions.json",
    "strings": "strings.json",
    "imports": "imports.json",
}

_JOB_ID_RE = re.compile(r"^[a-f0-9]{32}$")

_lock = threading.RLock()
_jobs: dict[str, dict] = {}
_queue: "queue.Queue[str]" = queue.Queue()
# The Popen for whichever job is currently running, keyed by job_id (#1164's
# POST /v1/jobs/{id}/cancel needs a live handle to actually kill it -- a
# queued-but-not-yet-started job has no entry here, see _run_job's own
# cancelled-status check for that half of cancellation).
_running_processes: dict[str, subprocess.Popen] = {}
# sha256 -> job_id, for start_job's dedup (#1164's "deduplication" capability).
# In-memory only, same lifetime as _jobs itself -- this service has never
# persisted job state across restarts, dedup doesn't need to be the first
# exception to that.
_hash_to_job: dict[str, str] = {}
# job_id -> the clients that uploaded its sample (#3974). Kept apart from _jobs
# so a status document never says who else submitted the same bytes.
_job_owners: dict[str, set[str]] = {}
# The job the worker thread is on, from claim to the last write into its
# directory. "cancelled" is set while the killed process is still unwinding, so
# the status alone does not say the directory is free to delete.
_active_job: str | None = None
_upload_slots = threading.BoundedSemaphore(MAX_CONCURRENT_UPLOADS)
# sha256(token) -> client name, filled by main().
_clients: dict[bytes, str] = {}

TERMINAL_STATUSES = ("done", "failed", "cancelled")
PENDING_STATUSES = ("queued", "running")


class RequestRejected(Exception):
    """A request refused before its route ran; carries the HTTP answer."""

    def __init__(self, status: int, error: str, headers: dict[str, str] | None = None) -> None:
        super().__init__(error)
        self.status = status
        self.error = error
        self.headers = headers or {}


def load_clients(path: str) -> dict[bytes, str]:
    clients: dict[bytes, str] = {}
    for number, line in enumerate(Path(path).read_text().splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) != 2 or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", fields[0]):
            raise ValueError(f"line {number}: expected `<client> <token>`")
        name, token = fields
        if len(token) < MIN_TOKEN_LENGTH:
            raise ValueError(f"line {number}: token shorter than {MIN_TOKEN_LENGTH} characters")
        digest = hashlib.sha256(token.encode()).digest()
        if digest in clients or name in clients.values():
            raise ValueError(f"line {number}: client or token listed twice")
        clients[digest] = name
    if not clients:
        raise ValueError("no clients listed")
    return clients


def authenticate(header: str | None) -> str | None:
    scheme, _, token = (header or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None
    presented = hashlib.sha256(token.strip().encode()).digest()
    client = None
    for digest, name in _clients.items():
        if hmac.compare_digest(digest, presented):
            client = name
    return client


def _assert_within_data_dir(path: Path) -> Path:
    # Every job_id reaching here already passed _JOB_ID_RE (^[a-f0-9]{32}$)
    # at the route regex and again in job_dir() -- this is a second,
    # independent containment check against the trusted root, real defense
    # in depth even though the value can't structurally contain "/" or "..".
    # CodeQL's py/path-injection query still flags this (and every caller)
    # because it doesn't model a regex-match guard as a sanitizer across
    # function boundaries, and it treats resolve() itself as a sink since it
    # touches the filesystem. Reviewed and accepted: this is an internal,
    # docker-network-only analysis service with no untrusted job_id source.
    resolved = path.resolve()
    if not resolved.is_relative_to(DATA_DIR.resolve()):
        raise ValueError(f"path escapes data dir: {path}")
    return resolved


def job_dir(job_id: str) -> Path:
    # Re-validated here, not just at the route regex that produced job_id --
    # this is the actual trust boundary before the value touches a
    # filesystem path, and every caller (including internal ones from the
    # worker thread) goes through this one function.
    if not _JOB_ID_RE.match(job_id):
        raise ValueError(f"invalid job_id: {job_id!r}")
    return _assert_within_data_dir(DATA_DIR / job_id)


def _owners_path(job_id: str) -> Path:
    return job_dir(job_id) / "owners.json"


def _save_owners(job_id: str, owners: set[str]) -> None:
    # On disk as well, so an owner can still delete its job's directory after a
    # restart dropped the in-memory registry.
    _assert_within_data_dir(_owners_path(job_id)).write_text(json.dumps(sorted(owners)))


def _load_owners(job_id: str) -> set[str]:
    try:
        owners = json.loads(_assert_within_data_dir(_owners_path(job_id)).read_text())
    except (OSError, ValueError):
        return set()
    return {o for o in owners if isinstance(o, str)} if isinstance(owners, list) else set()


def owned_job(job_id: str, client: str) -> dict | None:
    with _lock:
        return _jobs.get(job_id) if client in _job_owners.get(job_id, ()) else None


def owned_jobs(client: str) -> list[dict]:
    with _lock:
        return [dict(job) for job_id, job in _jobs.items() if client in _job_owners[job_id]]


def start_job(content: bytes, client: str, dedupe: bool = True) -> dict:
    # Shared by /analyze (multipart), /analyze_b64 (JSON), and POST /v1/jobs
    # (multipart, #1164) -- all three just need the raw sample bytes on disk
    # and a job queued; they differ only in how "content" comes out of the
    # request body.
    sha256 = hashlib.sha256(content).hexdigest()
    job_id = uuid.uuid4().hex
    with _lock:
        existing_id = _hash_to_job.get(sha256) if dedupe else None
        existing = _jobs.get(existing_id) if existing_id else None
        # A previously failed/cancelled run of this same sample is not
        # reused -- an operator resubmitting after a failure means "try
        # again", not "show me the same failure".
        if existing is not None and existing.get("status") in ("queued", "running", "done"):
            if client not in _job_owners[existing_id]:
                _job_owners[existing_id].add(client)
                if job_dir(existing_id).is_dir():
                    _save_owners(existing_id, _job_owners[existing_id])
            return {
                "job_id": existing_id,
                "reused_job_id": existing_id,
                "status": existing["status"],
            }

        # Checked and reserved under one lock, before any scratch space is
        # taken, so parallel uploads cannot pass the limit together.
        pending = sum(
            1
            for known_id, job in _jobs.items()
            if job["status"] in PENDING_STATUSES and client in _job_owners[known_id]
        )
        if pending >= MAX_PENDING_JOBS:
            raise RequestRejected(
                429,
                f"{pending} jobs are already waiting (limit {MAX_PENDING_JOBS})",
                {"Retry-After": str(RETRY_AFTER_SECONDS)},
            )
        if shutil.disk_usage(DATA_DIR).free - len(content) < MIN_FREE_BYTES:
            raise RequestRejected(507, "not enough free disk space for a new analysis")
        _jobs[job_id] = {
            "job_id": job_id,
            "status": "queued",
            "created_at": time.time(),
            "sha256": sha256,
        }
        _job_owners[job_id] = {client}
        _hash_to_job[sha256] = job_id

    jdir = job_dir(job_id)
    try:
        (jdir / "artifacts").mkdir(parents=True)
        (jdir / "sample.bin").write_bytes(content)
        with _lock:
            _save_owners(job_id, _job_owners.get(job_id, {client}))
    except OSError:
        with _lock:
            _forget_job(job_id)
        shutil.rmtree(jdir, ignore_errors=True)
        raise
    _queue.put(job_id)
    return {"job_id": job_id, "status": "queued"}


def _forget_job(job_id: str) -> None:
    # Caller holds _lock.
    job = _jobs.pop(job_id, None)
    _job_owners.pop(job_id, None)
    if job is not None and _hash_to_job.get(job["sha256"]) == job_id:
        del _hash_to_job[job["sha256"]]


# --- annotations (#1164) ---------------------------------------------------
# A per-job sidecar overlay -- never edits to the exported analysis
# artifacts themselves, which stay read-only outputs of one analyzeHeadless
# run. Lives directly in the job dir (not under artifacts/), guarded by the
# same _lock as everything else here: writes are human-paced (an analyst or
# the chat loop annotating a handful of functions), not a throughput path,
# so one coarse lock is simpler than a per-job one and costs nothing real.
def _annotations_path(job_id: str) -> Path:
    return job_dir(job_id) / "annotations.json"


def _load_annotations(job_id: str) -> dict:
    path = _assert_within_data_dir(_annotations_path(job_id))
    try:
        data = json.loads(path.read_text())
        if isinstance(data, dict) and isinstance(data.get("entries"), dict):
            return data
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        pass
    return {"revision": 0, "entries": {}}


def _save_annotations(job_id: str, data: dict) -> None:
    _assert_within_data_dir(_annotations_path(job_id)).write_text(json.dumps(data))


def worker_loop() -> None:
    while True:
        job_id = _queue.get()
        try:
            _run_job(job_id)
        except Exception as exc:  # noqa: BLE001 - this is the only worker thread
            print(f"job {job_id}: {exc!r}", file=sys.stderr, flush=True)
            _finish_job(job_id, "failed", error_code="internal_error", message=str(exc)[:512])
        finally:
            _queue.task_done()


def _finish_job(job_id: str, status: str, **changes) -> bool:
    """The only way into a terminal status. The first one wins, so a cancelled
    job can never turn into "done" or "failed" afterwards."""
    with _lock:
        job = _jobs.get(job_id)
        if job is None or job["status"] in TERMINAL_STATUSES:
            return False
        job.update(changes, status=status, completed_at=time.time())
        return True


def _kill_group(proc: subprocess.Popen) -> None:
    # analyzeHeadless is a shell script that starts java. Killing only the
    # script leaves java running with the output pipes open, and communicate()
    # then waits for the whole analysis after all.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _run_job(job_id: str) -> None:
    global _active_job
    with _lock:
        job = _jobs.get(job_id)
        # Cancelled or deleted while it was still queued.
        if job is None or job["status"] != "queued":
            return
        job.update(status="running", started_at=time.time())
        _active_job = job_id
    try:
        _analyze(job_id)
    finally:
        # Ghidra's -deleteProject only runs on a normal exit; a killed run
        # leaves a project behind that nothing reads again.
        shutil.rmtree(job_dir(job_id) / "project", ignore_errors=True)
        with _lock:
            _active_job = None


def _command(job_id, sha256, sample_path, project_dir, artifacts_dir) -> list[str]:
    """Identification first, then the export everything depends on, then what
    only adds to it (#4631)."""
    return [
        GHIDRA_BIN,
        str(project_dir),
        f"proj_{job_id}",
        "-import",
        str(sample_path),
        "-scriptPath",
        SCRIPT_DIR,
        "-preScript",
        "enable_analyzers.py",
        "-postScript",
        "go_symbols.py",
        "-postScript",
        "export_json.py",
        str(artifacts_dir),
        "-postScript",
        "BSimLocal.java",
        str(BSIM_DATABASE),
        str(artifacts_dir / "bsim.json"),
        sha256,
        "-deleteProject",
    ]


def _analyze(job_id: str) -> None:
    jdir = job_dir(job_id)
    artifacts_dir = jdir / "artifacts"
    sample_path = jdir / "sample.bin"
    project_dir = jdir / "project"
    project_dir.mkdir(parents=True, exist_ok=True)

    BSIM_DATABASE.parent.mkdir(parents=True, exist_ok=True)
    command = _command(job_id, _jobs[job_id]["sha256"], sample_path, project_dir, artifacts_dir)
    with _lock:
        # Cancelled between the claim and here: there was no process to kill.
        if _jobs[job_id]["status"] != "running":
            return
        proc = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True
        )
        _running_processes[job_id] = proc

    timed_out = False
    try:
        try:
            stdout, stderr = proc.communicate(timeout=ANALYSIS_TIMEOUT)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_group(proc)
            stdout, stderr = proc.communicate()
    finally:
        with _lock:
            _running_processes.pop(job_id, None)

    (jdir / "analysis.log").write_bytes(stdout + b"\n--- stderr ---\n" + stderr)
    if timed_out:
        _finish_job(job_id, "failed", error_code="timeout", message="Ghidra analysis timed out")
    elif proc.returncode != 0:
        _finish_job(job_id, "failed", error_code="process_error", message="Ghidra analysis failed")
    elif not all((artifacts_dir / name).is_file() for name in REQUIRED_ARTIFACTS):
        _finish_job(
            job_id,
            "failed",
            error_code="export_error",
            message="export did not produce required artifacts",
        )
    else:
        _finish_job(job_id, "done")


# --- minimal multipart/form-data parser (single "file" field only) --------
# ghidra-worker.py's own analyze() constructs exactly this shape (one file
# part, no other fields) -- see its own multipart-building code. A general
# multipart parser is not needed for a client this project also controls.
def parse_multipart_file(body: bytes, content_type: str) -> tuple[str, bytes] | None:
    match = re.search(r'boundary="?([^";]+)"?', content_type)
    if not match:
        return None
    boundary = ("--" + match.group(1)).encode()
    parts = body.split(boundary)
    for part in parts:
        part = part.strip(b"\r\n")
        if not part or part == b"--":
            continue
        header_end = part.find(b"\r\n\r\n")
        if header_end == -1:
            continue
        headers = part[:header_end].decode("latin-1")
        content = part[header_end + 4 :]
        if content.endswith(b"\r\n"):
            content = content[:-2]
        filename = _extract_file_filename(headers)
        if filename is not None:
            return filename or "sample.bin", content
    return None


def _extract_file_filename(headers: str) -> str | None:
    """Pull filename="..." out of the "file" field's Content-Disposition
    line, via plain string search rather than a regex -- headers is
    attacker-controlled (part of the request body), and a backtracking
    regex over it is exactly the shape a polynomial ReDoS needs.
    """
    for line in headers.split("\r\n"):
        if 'name="file"' not in line:
            continue
        marker = 'filename="'
        start = line.find(marker)
        if start == -1:
            return None
        start += len(marker)
        end = line.find('"', start)
        if end == -1:
            return None
        return line[start:end]
    return None


# --- /tools/{endpoint} (#1164) --------------------------------------------
# A locally-evaluated Rev·Deck rewrite's chat tool-calling loop
# (webui/ghidra_assistant.py's TOOLS + call_ghidra_tool) POSTs JSON here,
# one endpoint per tool. Every handler below reads from the same artifact
# files /results/{job}/{kind} already reads (plus xrefs.json/decompiled.json,
# #1164/export_json.py) -- no live Ghidra process involved, so these stay as
# fast as the existing routes.

TOOL_ARTIFACT_FILES = {
    "functions.json",
    "strings.json",
    "imports.json",
    "xrefs.json",
    "decompiled.json",
    "globals.json",
    "types.json",
    "memory_map.json",
    "analyzers.json",
    "bsim.json",
}


def _read_job_artifact(job_id: str, filename: str):
    # filename is always one of the literal strings in TOOL_ARTIFACT_FILES
    # above, never derived from request input -- job_id is the only
    # attacker-influenced part of this path, and job_dir() already
    # re-validates it. The normpath+startswith check is defense in depth,
    # not load-bearing the way it is for /results/{job}/{kind} (there,
    # "kind" comes from the request path).
    assert filename in TOOL_ARTIFACT_FILES
    artifacts_root = os.path.normpath(str(job_dir(job_id) / "artifacts"))
    artifact_path = os.path.normpath(os.path.join(artifacts_root, filename))
    if not artifact_path.startswith(artifacts_root + os.sep):
        return None
    try:
        return json.loads(Path(artifact_path).read_text())
    except (FileNotFoundError, json.JSONDecodeError, ValueError, OSError):
        return None


def _normalize_addr(value) -> str | None:
    # Chat-supplied addresses arrive in whatever case/leading-zero shape the
    # model or analyst typed ("0x00401000", "401000", "0X401000", ...);
    # decompiled.json/xrefs.json are keyed by addr_str()'s own canonical
    # form (export_json.py: "0x%x" % offset, lowercase, no leading zeros).
    if not isinstance(value, str):
        return None
    value = value.strip()
    if value.lower().startswith("0x"):
        value = value[2:]
    if not value:
        return None
    try:
        return "0x%x" % int(value, 16)
    except ValueError:
        return None


def _tool_status(job_id: str, payload: dict):
    # The route already refused a job this client does not own.
    with _lock:
        job = _jobs.get(job_id)
        return (200, dict(job)) if job else (404, {"error": "job not found"})


def _tool_list_functions(job_id: str, payload: dict):
    data = _read_job_artifact(job_id, "functions.json")
    if data is None:
        return 404, {"error": "result not available"}
    offset = int(payload.get("offset") or 0)
    limit = int(payload.get("limit") or 100)
    all_functions = data.get("functions", [])
    # q (#1164/main's fetch_functions "q" param, v1 route only -- the older
    # chat tool-calling schema never sends it): a case-insensitive substring
    # match against the function name, applied before offset/limit so
    # pagination is over the filtered set, not the full one.
    query = (payload.get("q") or "").strip().lower()
    if query:
        all_functions = [fn for fn in all_functions if query in fn.get("name", "").lower()]
    return 200, {
        "total": len(all_functions),
        "offset": offset,
        "limit": limit,
        "functions": all_functions[offset : offset + limit],
    }


def _tool_list_imports(job_id: str, payload: dict):
    data = _read_job_artifact(job_id, "imports.json")
    if data is None:
        return 404, {"error": "result not available"}
    # offset/limit are v1-route-only (main's fetch_imports paginates; the
    # older tools/list_imports caller never sends them, and omitting both
    # here returns the whole list unsliced, matching that caller's
    # expectations).
    if "offset" in payload or "limit" in payload:
        offset = int(payload.get("offset") or 0)
        limit = int(payload.get("limit") or 100)
        return 200, {
            "total": len(data),
            "offset": offset,
            "limit": limit,
            "imports": data[offset : offset + limit],
        }
    return 200, {"imports": data}


def _tool_list_strings(job_id: str, payload: dict):
    data = _read_job_artifact(job_id, "strings.json")
    if data is None:
        return 404, {"error": "result not available"}
    min_length = int(payload.get("min_length") or 0)
    strings = [s for s in data.get("strings", []) if len(s.get("s", "")) >= min_length]
    # offset/limit are v1-route-only, same reasoning as _tool_list_imports.
    if "offset" in payload or "limit" in payload:
        offset = int(payload.get("offset") or 0)
        limit = int(payload.get("limit") or 100)
        return 200, {
            "count": len(strings),
            "offset": offset,
            "limit": limit,
            "strings": strings[offset : offset + limit],
        }
    return 200, {"count": len(strings), "strings": strings}


def _v1_list_types(job_id: str, params: dict):
    # No legacy tools/* equivalent (#1164/main's fetch_types has no
    # synthesis fallback), so this reads types.json directly rather than
    # going through a shared _tool_* handler the way functions/imports/
    # strings do -- there is no second caller to keep compatible with.
    data = _read_job_artifact(job_id, "types.json")
    if data is None:
        return 404, {"error": "result not available"}
    offset = int(params.get("offset") or 0)
    limit = int(params.get("limit") or 100)
    all_types = data.get("types", [])
    return 200, {
        "total": len(all_types),
        "offset": offset,
        "limit": limit,
        "types": all_types[offset : offset + limit],
    }


def _v1_list_globals(job_id: str, params: dict):
    data = _read_job_artifact(job_id, "globals.json")
    if data is None:
        return 404, {"error": "result not available"}
    offset = int(params.get("offset") or 0)
    limit = int(params.get("limit") or 100)
    all_globals = data.get("globals", [])
    return 200, {
        "total": len(all_globals),
        "offset": offset,
        "limit": limit,
        "globals": all_globals[offset : offset + limit],
    }


def _v1_list_memory(job_id: str):
    # #1167: block metadata only (name/start/end/size) -- file_offset is
    # meaningless outside this service (it's an offset into this job's own
    # memory.bin on disk, not the target program's address space) and
    # _v1_hexdump below is the only thing that needs it, internally.
    # Unlike types/globals/functions there's no offset/limit here: a
    # program's initialized memory blocks are naturally few (sections like
    # .text/.data/.rdata), nothing like the thousands of functions/globals
    # those endpoints paginate.
    data = _read_job_artifact(job_id, "memory_map.json")
    if data is None:
        return 404, {"error": "result not available"}
    blocks = [
        {
            "name": b.get("name", ""),
            "start": b.get("start", ""),
            "end": b.get("end", ""),
            "size": b.get("size", 0),
        }
        for b in data.get("blocks", [])
    ]
    return 200, {"blocks": blocks, "total_bytes": data.get("total_bytes", 0)}


def _v1_hexdump(job_id: str, addr: str, length: int):
    norm_addr = _normalize_addr(addr)
    if norm_addr is None:
        return 400, {"error": "addr is not a valid hex address"}
    length = max(1, min(int(length), 4096))

    mem_map = _read_job_artifact(job_id, "memory_map.json")
    if mem_map is None:
        return 404, {"error": "result not available"}

    target = int(norm_addr, 16)
    block = None
    for candidate in mem_map.get("blocks", []):
        start = int(candidate["start"], 16)
        end = int(candidate["end"], 16)
        if start <= target <= end:
            block = candidate
            break
    if block is None:
        return 404, {"error": "the requested address was not exported for this program"}

    block_start = int(block["start"], 16)
    available = block["size"] - (target - block_start)
    if available <= 0:
        return 404, {"error": "the requested address was not exported for this program"}
    read_length = min(length, available)
    file_offset = block["file_offset"] + (target - block_start)

    memory_path = _assert_within_data_dir(job_dir(job_id) / "artifacts" / "memory.bin")
    try:
        with open(memory_path, "rb") as f:
            f.seek(file_offset)
            data = f.read(read_length)
    except (FileNotFoundError, OSError):
        return 404, {"error": "result not available"}

    return 200, {
        "addr": norm_addr,
        "length": len(data),
        "hex": data.hex(),
        "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in data),
    }


_ENTRY_FIELDS = ("display_name", "comment", "tags", "confidence")


def _v1_get_annotations(job_id: str, addr_filter: str | None):
    with _lock:
        data = _load_annotations(job_id)
    if addr_filter:
        norm = _normalize_addr(addr_filter)
        entries = {norm: data["entries"][norm]} if norm and norm in data["entries"] else {}
        return 200, {"revision": data["revision"], "entries": entries}
    return 200, dict(data)


def _v1_put_annotation(job_id: str, addr: str, payload: dict, if_match: str | None):
    norm = _normalize_addr(addr)
    if norm is None:
        return 400, {"error": "addr is not a valid hex address"}

    expected = None
    if if_match:
        expected = if_match.strip('"')
    elif isinstance(payload.get("revision"), (int, str)):
        expected = str(payload["revision"])

    with _lock:
        data = _load_annotations(job_id)
        if expected is not None and expected != str(data["revision"]):
            return 409, {"error": "conflict", "revision": data["revision"]}
        entry = dict(data["entries"].get(norm) or {})
        for key in _ENTRY_FIELDS:
            if key in payload:
                entry[key] = payload[key]
        data["entries"][norm] = entry
        data["revision"] += 1
        _save_annotations(job_id, data)
        result = dict(entry)
        result["addr"] = norm
        result["revision"] = data["revision"]
        return 200, result


def _v1_patch_annotations(job_id: str, entries_payload, if_match: str | None):
    if not isinstance(entries_payload, list):
        return 400, {"error": "annotations must be a list"}
    expected = if_match.strip('"') if if_match else None
    with _lock:
        data = _load_annotations(job_id)
        if expected is not None and expected != str(data["revision"]):
            return 409, {"error": "conflict", "revision": data["revision"]}
        updated = []
        for raw in entries_payload:
            if not isinstance(raw, dict):
                continue
            norm = _normalize_addr(raw.get("entity_id") or raw.get("addr"))
            if norm is None:
                continue
            entry = dict(data["entries"].get(norm) or {})
            for key in _ENTRY_FIELDS:
                if key in raw:
                    entry[key] = raw[key]
            data["entries"][norm] = entry
            updated.append(dict(entry, addr=norm))
        data["revision"] += 1
        _save_annotations(job_id, data)
        return 200, {"revision": data["revision"], "annotations": updated}


def _delete_job(job_id: str, client: str):
    # Shared by the legacy DELETE /jobs/{id} and the v1 DELETE /v1/jobs/{id}
    # -- same removal, two paths in. The capture itself is evidence, not
    # scratch state, so this removes the job's tracking entry and on-disk
    # directory (sample, artifacts, project files) rather than leaving
    # orphaned data with no way to reach it through /status or /results.
    jdir = job_dir(job_id)
    with _lock:
        owners = _job_owners.get(job_id)
        if owners is None:
            owners = _load_owners(job_id)
        if client not in owners:
            return 404, {"error": "job not found"}
        # A running job is cancelled first, never pulled out from under the
        # worker thread.
        if job_id == _active_job:
            return 409, {"error": "job is running; cancel it before deleting it"}
        if len(owners) > 1:
            # Another client uploaded the same sample and still uses this job.
            owners.discard(client)
            _save_owners(job_id, owners)
            return 200, {"job_id": job_id, "deleted": True}
        _forget_job(job_id)
    shutil.rmtree(jdir, ignore_errors=True)
    return 200, {"job_id": job_id, "deleted": True}


def _v1_cancel_job(job_id: str, client: str):
    with _lock:
        job = owned_job(job_id, client)
        if job is None:
            return 404, {"error": "job not found"}
        if job["status"] in PENDING_STATUSES and len(_job_owners[job_id]) > 1:
            return 409, {"error": "another client is waiting for this analysis"}
        if not _finish_job(job_id, "cancelled"):
            return 409, {"error": "job already reached a terminal state"}
        proc = _running_processes.get(job_id)
        if proc is not None:
            _kill_group(proc)
        return 200, dict(job)


def _v1_export_job(job_id: str):
    artifacts_dir = _assert_within_data_dir(job_dir(job_id) / "artifacts")
    if not artifacts_dir.is_dir():
        return None
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(artifacts_dir.iterdir()):
            if path.is_file():
                zf.write(path, arcname=path.name)
        annotations_path = _assert_within_data_dir(_annotations_path(job_id))
        if annotations_path.is_file():
            zf.write(annotations_path, arcname="annotations.json")
    return buf.getvalue()


# A regex query's pattern AND target text are both attacker-controlled (the
# uploaded sample drives function/string names) -- catastrophic backtracking
# is a real risk here, not a hypothetical one. Python's re module has no
# built-in execution budget, so the whole filter pass runs in a worker
# thread with a hard wall-clock cap; a runaway match times out the request
# instead of hanging the handler (the thread itself can't be killed, but it
# no longer blocks a response).
_QUERY_TIMEOUT_SECONDS = float(os.environ.get("GHIDRA_QUERY_TIMEOUT_SECONDS", "2"))
_query_executor = concurrent.futures.ThreadPoolExecutor(
    max_workers=8, thread_name_prefix="query-filter"
)


def _tool_query_artifacts(job_id: str, payload: dict):
    query = payload.get("query") or ""
    if not query:
        return 400, {"error": "query is required"}
    use_regex = bool(payload.get("regex"))
    if use_regex and len(query) > 200:
        return 400, {"error": "regex query is too long (max 200 chars)"}
    try:
        matcher = re.compile(query) if use_regex else None
    except re.error as exc:
        return 400, {"error": f"invalid regex: {exc}"}

    def matches(text: str) -> bool:
        # regex=true is an intentional, documented feature of this query tool
        # (an analyst searching function/string names) -- a length cap plus a
        # hard wall-clock timeout on the whole filter pass (see run_filter()
        # below) already bounds the catastrophic-backtracking blast radius.
        return bool(matcher.search(text)) if matcher else query.lower() in text.lower()

    functions_data = _read_job_artifact(job_id, "functions.json") or {"functions": []}
    strings_data = _read_job_artifact(job_id, "strings.json") or {"strings": []}

    def run_filter():
        matched_functions = [
            fn for fn in functions_data.get("functions", []) if matches(fn.get("name", ""))
        ]
        matched_strings = [s for s in strings_data.get("strings", []) if matches(s.get("s", ""))]
        return matched_functions, matched_strings

    future = _query_executor.submit(run_filter)
    try:
        matched_functions, matched_strings = future.result(timeout=_QUERY_TIMEOUT_SECONDS)
    except concurrent.futures.TimeoutError:
        return 408, {"error": "query took too long to evaluate (pattern may be pathological)"}

    return 200, {
        "query": query,
        "regex": use_regex,
        "matches": {"functions": matched_functions[:200], "strings": matched_strings[:200]},
    }


def _tool_decompile_function(job_id: str, payload: dict):
    addr = _normalize_addr(payload.get("addr"))
    if addr is None:
        return 400, {"error": "addr is required and must be a hex address"}
    data = _read_job_artifact(job_id, "decompiled.json")
    if data is None:
        return 404, {"error": "result not available"}
    entry = (data.get("functions") or {}).get(addr)
    if entry is None:
        return 404, {
            "error": f"no decompilation for {addr} (may be past the per-job decompile cap)"
        }
    result = dict(entry)
    result["addr"] = addr
    return 200, result


def _tool_get_xrefs(job_id: str, payload: dict):
    addr = _normalize_addr(payload.get("addr"))
    if addr is None:
        return 400, {"error": "addr is required and must be a hex address"}
    data = _read_job_artifact(job_id, "xrefs.json")
    if data is None:
        return 404, {"error": "result not available"}
    entry = data.get(addr)
    if entry is None:
        return 404, {"error": f"no xrefs recorded for {addr}"}
    result = dict(entry)
    result["addr"] = addr
    return 200, result


TOOL_HANDLERS = {
    "status": _tool_status,
    "list_functions": _tool_list_functions,
    "list_imports": _tool_list_imports,
    "list_strings": _tool_list_strings,
    "query_artifacts": _tool_query_artifacts,
    "decompile_function": _tool_decompile_function,
    "get_xrefs": _tool_get_xrefs,
}

# --- /v1/* (#1164) ---------------------------------------------------------
# A second, richer contract a locally-evaluated Rev·Deck rewrite's own main
# branch (not the PR this service's /tools/* and /analyze_b64 above were
# built against) prefers when present, falling back to the /tools/*
# endpoints above on 404/405 route-by-route -- verified against a real
# clone of that branch's webui/ghidra_client.py, not guessed at. Every v1
# route here is additive: nothing above changes shape or behavior.

# Service-vocabulary capability names this build actually implements.
# string_references (data-xref reverse lookup) is deliberately left False
# -- it needs real new analysis methodology and is out of scope here.
# security_index (attack-surface/vulnerability triage scoring) is real as
# of #1180: see security_index.py's own module docstring for the
# methodology and its deliberate scope limits. Every other v1 route below
# is a real implementation too, not a stub that returns empty data.
V1_CAPABILITIES = {
    "summary": True,
    "types": True,
    "globals": True,
    "annotations": True,
    "graph_neighborhood": True,
    "multipart_upload": True,
    "hexdump": True,
    "export": True,
    "cancellation": True,
    "deduplication": True,
    "string_references": False,
    "security_index": True,
    "analyzers": True,
    "related": True,
}


def _read_ghidra_version() -> str | None:
    """The Ghidra release this container actually runs, from its own install.

    #2983: the container knew its version all along -- Ghidra ships it in
    application.properties, the same file the launcher reads -- but the API
    never said it, so every consumer had to be told out of band. Read the
    install rather than an environment variable: an env value is whatever the
    operator typed, and a cache key built from it silently mislabels evidence
    when the two drift.

    Returns None rather than raising: an unreadable properties file must not
    stop the service from serving, and a caller that needs the version can
    still fall back (see benchmarks/ghidra_cache.py:service_version).
    """
    path = os.path.join(GHIDRA_INSTALL_DIR, "Ghidra", "application.properties")
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                key, sep, value = line.partition("=")
                if sep and key.strip() == "application.version":
                    return value.strip() or None
    except OSError:
        return None
    return None


# Resolved once at import, not per request: the install cannot change under a
# running container, and /v1/capabilities is on the hot path for every client
# that probes before uploading.
GHIDRA_VERSION = _read_ghidra_version()


def _build_summary(job_id: str) -> dict:
    with _lock:
        job = dict(_jobs.get(job_id) or {})
    functions_data = _read_job_artifact(job_id, "functions.json") or {}
    strings_data = _read_job_artifact(job_id, "strings.json") or {}
    imports_data = _read_job_artifact(job_id, "imports.json")
    globals_data = _read_job_artifact(job_id, "globals.json") or {}
    types_data = _read_job_artifact(job_id, "types.json") or {}
    xrefs_data = _read_job_artifact(job_id, "xrefs.json") or {}
    return {
        "job_id": job_id,
        "status": job.get("status"),
        "program": job.get("filename"),
        "counts": {
            "functions": functions_data.get("total", 0),
            "strings": strings_data.get("count", 0),
            "imports": len(imports_data) if isinstance(imports_data, list) else 0,
            "globals": globals_data.get("total", 0),
            "types": types_data.get("total", 0),
            "functions_with_xrefs": len(xrefs_data),
        },
        "source": "v1",
    }


def _build_security_index(job_id: str):
    """Returns security_index.build_security_index()'s own dict, or None if
    the artifacts it needs (functions.json/imports.json/xrefs.json) are not
    all present -- the same "have the required files" gate every other v1
    route already uses, no separate rescore/build lifecycle (#1180's own
    issue text explains why: this is computed fresh from data that's
    already exactly synchronized with the job's own completed artifacts,
    every time, not cached against a separately-versioned index)."""
    functions_data = _read_job_artifact(job_id, "functions.json")
    imports_data = _read_job_artifact(job_id, "imports.json")
    xrefs_data = _read_job_artifact(job_id, "xrefs.json")
    if functions_data is None or imports_data is None or xrefs_data is None:
        return None
    # decompiled.json + the uncapped envelope total feed the coverage block's
    # success ratio and truncation flags (#2068) -- the scorer needs the
    # attempts' outcomes, not just the cap. Missing decompiled.json (a job
    # old enough to predate it) scores via the legacy budget-ratio fallback.
    return security_index.build_security_index(
        functions_data.get("functions", []),
        imports_data if isinstance(imports_data, list) else [],
        xrefs_data,
        max_decompile_functions=GHIDRA_MAX_DECOMPILE_FUNCTIONS,
        decompiled_data=_read_job_artifact(job_id, "decompiled.json"),
        functions_total=functions_data.get("total"),
    )


def _v1_security_summary(job_id: str):
    index = _build_security_index(job_id)
    if index is None:
        return 200, {"available": False, "status": "missing", "rescore_available": False}
    return 200, {
        "available": True,
        "schema_version": security_index.SCHEMA_VERSION,
        "scorer_version": security_index.SCORER_VERSION,
        "weights_version": security_index.WEIGHTS_VERSION,
        "summary": index["summary"],
        "coverage": index["coverage"],
        "metadata": index["metadata"],
    }


def _v1_security_functions(job_id: str, params: dict):
    index = _build_security_index(job_id)
    if index is None:
        return 409, {"available": False, "status": "missing", "rescore_available": False}
    items = index["scored"]

    band = (params.get("band") or "").strip().lower()
    if band:
        items = [it for it in items if it["band"] == band]
    category = (params.get("category") or "").strip().lower()
    if category:
        items = [it for it in items if category in it["categories"]]
    min_score_raw = params.get("min_score")
    if min_score_raw not in (None, ""):
        try:
            min_score = float(min_score_raw)
        except ValueError:
            return 422, {"error": "min_score must be a number"}
        items = [it for it in items if it["score"] >= min_score]
    query = (params.get("q") or "").strip().lower()
    if query:
        items = [it for it in items if query in (it.get("name") or "").lower()]
    rank_raw = params.get("rank")
    if rank_raw not in (None, ""):
        try:
            rank = int(rank_raw)
        except ValueError:
            return 422, {"error": "rank must be an integer"}
        items = [it for it in items if it["rank"] == rank]

    sort_key = params.get("sort") or "score"
    if sort_key not in ("score", "rank", "name"):
        return 422, {"error": "sort must be one of score, rank, name"}
    order = params.get("order") or "desc"
    if order not in ("asc", "desc"):
        return 422, {"error": "order must be asc or desc"}
    items = sorted(items, key=lambda it: it.get(sort_key) or 0, reverse=(order == "desc"))

    total = len(items)
    try:
        offset = int(params.get("offset") or 0)
        limit = int(params.get("limit") or 25)
    except ValueError:
        return 422, {"error": "offset/limit must be integers"}
    page = items[offset : offset + limit]
    return 200, {
        "items": [
            {
                "rank": it["rank"],
                "addr": it["addr"],
                "name": it["name"],
                "score": it["score"],
                "band": it["band"],
                "confidence": it["confidence"],
                "categories": it["categories"],
            }
            for it in page
        ],
        "pagination": {"total": total, "offset": offset, "limit": limit},
    }


def _v1_security_function_detail(job_id: str, addr: str):
    norm_addr = _normalize_addr(addr)
    if norm_addr is None:
        return 400, {"error": "addr is not a valid hex address"}
    index = _build_security_index(job_id)
    if index is None:
        return 409, {"available": False, "status": "missing", "rescore_available": False}
    for it in index["scored"]:
        if it["addr"] == norm_addr:
            return 200, {
                "rank": it["rank"],
                "addr": it["addr"],
                "name": it["name"],
                "score": it["score"],
                "band": it["band"],
                "confidence": it["confidence"],
                "categories": it["categories"],
                "signals": it["signals"],
            }
    return 404, {"error": f"no security explanation for {norm_addr} (zero signals detected)"}


def _v1_query(job_id: str, payload: dict):
    # _tool_query_artifacts' {"matches": {"functions":[...], "strings":[...]}}
    # shape is what the legacy chat tool-calling loop expects -- main's own
    # ghidra_client._normalize_query wants a flat list instead (falls back
    # to an empty result otherwise, since it only recognizes "matches" as a
    # list, never a dict), so this adapts the same underlying search into
    # the v1 shape rather than duplicating the search logic itself.
    status, result = _tool_query_artifacts(job_id, payload)
    if status != 200:
        return status, result
    matches = [dict(fn, type="function") for fn in result["matches"]["functions"]]
    matches += [dict(s, type="string") for s in result["matches"]["strings"]]
    return 200, {
        "query": result["query"],
        "regex": result["regex"],
        "matches": matches,
        "count": len(matches),
    }


def _build_callgraph(job_id: str, addr: str, depth: int, max_nodes: int, max_edges: int):
    # Native server-side counterpart to ghidra_client._synthesize_callgraph
    # -- same bounded-BFS algorithm and same node/edge caps, just run here
    # (one request, reading xrefs.json directly) instead of the client
    # doing it itself over N separate get_xrefs round-trips.
    xrefs_data = _read_job_artifact(job_id, "xrefs.json")
    if xrefs_data is None:
        return 404, {"error": "result not available"}

    depth = max(0, min(depth, 4))
    max_nodes = max(1, min(max_nodes, 200))
    max_edges = max(1, min(max_edges, 400))

    nodes = {addr}
    node_names = {}
    edges = []
    edge_seen = set()
    visited = set()
    queue = [(addr, depth)]
    truncated = False

    while queue:
        current, hops = queue.pop(0)
        if hops <= 0 or current in visited:
            continue
        visited.add(current)
        entry = xrefs_data.get(current)
        if entry is None:
            continue
        for caller in entry.get("callers", []):
            caddr, cname = caller.get("addr"), caller.get("name")
            if not caddr:
                continue
            edge_key = (caddr, current)
            if edge_key not in edge_seen:
                if len(edges) >= max_edges:
                    truncated = True
                    continue
                edge_seen.add(edge_key)
                edges.append({"from": caddr, "to": current})
            if cname:
                node_names[caddr] = cname
            if caddr not in nodes:
                if len(nodes) >= max_nodes:
                    truncated = True
                    continue
                nodes.add(caddr)
                queue.append((caddr, hops - 1))
        for callee in entry.get("callees", []):
            eaddr, ename = callee.get("addr"), callee.get("name")
            if not eaddr:
                continue
            edge_key = (current, eaddr)
            if edge_key not in edge_seen:
                if len(edges) >= max_edges:
                    truncated = True
                    continue
                edge_seen.add(edge_key)
                edges.append({"from": current, "to": eaddr})
            if ename:
                node_names[eaddr] = ename
            if eaddr not in nodes:
                if len(nodes) >= max_nodes:
                    truncated = True
                    continue
                nodes.add(eaddr)
                queue.append((eaddr, hops - 1))

    return 200, {
        "root": addr,
        "nodes": sorted(nodes),
        "node_names": node_names,
        "edges": edges,
        "depth": depth,
        "truncated": truncated,
        "source": "v1",
    }


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Socket timeout: a client that stops sending must not hold its thread.
    timeout = 120
    client = ""

    def _json(self, status: int, payload, headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _binary(
        self, status: int, content_type: str, body: bytes, filename: str | None = None
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if filename:
            safe_filename = filename.replace('"', "").replace("\r", "").replace("\n", "")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_filename}"')
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self, limit: int = MAX_JSON_BYTES) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            raise RequestRejected(411, "Content-Length is required")
        declared = self.headers.get("Content-Length", "0")
        if not re.fullmatch(r"[0-9]{1,15}", declared):
            raise RequestRejected(400, "invalid Content-Length")
        length = int(declared)
        if length > limit:
            raise RequestRejected(413, f"request body is larger than {limit} bytes")
        body = self.rfile.read(length) if length else b""
        if len(body) != length:
            raise RequestRejected(400, "request body ended early")
        self._body_read = True
        return body

    @contextlib.contextmanager
    def _upload_slot(self):
        # Held from reading the body until the sample is on disk: that is how
        # long an upload sits in memory.
        if not _upload_slots.acquire(blocking=False):
            raise RequestRejected(
                503, "too many uploads at once", {"Retry-After": str(RETRY_AFTER_SECONDS)}
            )
        try:
            yield
        finally:
            _upload_slots.release()

    def _dispatch(self, route) -> None:
        """Authenticate, run the route, and answer whatever goes wrong.

        A bug in any one route handler must not turn into a dropped/reset
        connection for that request -- http.server's default behavior on an
        uncaught exception is to close the socket with no response at all,
        which every client here (the worker, revdeck's own webui) would see
        as a connection error indistinguishable from the service being down.
        A clean 500 is diagnosable; a reset connection is not.
        """
        self._body_read = False
        try:
            # Health is the one open route: the container healthcheck has no
            # token, and the answer says nothing about any job.
            if not (self.command == "GET" and self.path == "/v1/health"):
                client = authenticate(self.headers.get("Authorization"))
                if client is None:
                    raise RequestRejected(
                        401, "authentication required", {"WWW-Authenticate": "Bearer"}
                    )
                self.client = client
            route()
        except RequestRejected as exc:
            headers = dict(exc.headers)
            if not self._body_read:
                # The unread body would be parsed as the next request.
                self.close_connection = True
                headers["Connection"] = "close"
            self._json(exc.status, {"error": exc.error}, headers)
        except Exception as exc:  # noqa: BLE001 - last-resort route safety net
            self._json(500, {"error": "internal error", "detail": str(exc)[:200]})

    def do_GET(self) -> None:  # noqa: N802 - stdlib method name
        self._dispatch(self._do_GET)

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch(self._do_POST)

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch(self._do_DELETE)

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch(self._do_PUT)

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch(self._do_PATCH)

    def _do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        # parse_qsl url-decodes (needed for the free-text "q" search param
        # below) and handles a repeated key sanely, unlike the old hand-
        # split version this replaces -- every existing caller only ever
        # sent plain-ASCII digits (offset/limit), so this is behavior-
        # preserving for them.
        params = dict(parse_qsl(query))

        if path == "/v1/health":
            self._json(200, {"status": "ok"})
            return

        if path == "/v1/capabilities":
            # ghidra_version is a SIBLING of "capabilities", not a member of
            # it (#2983): "capabilities" is documented as a flat name->bool
            # map, and ghidra_cache.py reads the version off the top-level
            # object. Omitted entirely when unreadable, so a client can tell
            # "this build does not report it" from "it reported nothing".
            payload = {"capabilities": V1_CAPABILITIES}
            if GHIDRA_VERSION:
                payload["ghidra_version"] = GHIDRA_VERSION
            self._json(200, payload)
            return

        match = re.match(r"^/v1/results/([a-f0-9]{32})/(functions|imports|strings|summary)$", path)
        if match:
            job_id, kind = match.groups()
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            if kind == "summary":
                self._json(200, _build_summary(job_id))
                return
            tool_name = {
                "functions": "list_functions",
                "imports": "list_imports",
                "strings": "list_strings",
            }[kind]
            status, result = TOOL_HANDLERS[tool_name](job_id, params)
            self._json(status, result)
            return

        match = re.match(r"^/v1/jobs/([a-f0-9]{32})/summary$", path)
        if match:
            job_id = match.group(1)
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            self._json(200, _build_summary(job_id))
            return

        match = re.match(r"^/v1/jobs/([a-f0-9]{32})/annotations$", path)
        if match:
            job_id = match.group(1)
            job = owned_job(job_id, self.client)
            if job is None:
                self._json(404, {"error": "job not found"})
                return
            status, result = _v1_get_annotations(job_id, params.get("addr"))
            self._json(status, result)
            return

        match = re.match(r"^/v1/results/([a-f0-9]{32})/function/([0-9a-fA-Fx]+)/decompile$", path)
        if match:
            job_id, addr = match.groups()
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            status, result = _tool_decompile_function(job_id, {"addr": addr})
            self._json(status, result)
            return

        match = re.match(r"^/v1/results/([a-f0-9]{32})/xrefs/([0-9a-fA-Fx]+)$", path)
        if match:
            job_id, addr = match.groups()
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            status, result = _tool_get_xrefs(job_id, {"addr": addr})
            self._json(status, result)
            return

        match = re.match(r"^/v1/results/([a-f0-9]{32})/graph/([0-9a-fA-Fx]+)$", path)
        if match:
            job_id, addr = match.groups()
            norm_addr = _normalize_addr(addr)
            if norm_addr is None:
                self._json(400, {"error": "addr is not a valid hex address"})
                return
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            try:
                depth = int(params.get("depth", 2))
            except ValueError:
                depth = 2
            try:
                limit = int(params.get("limit", 40))
            except ValueError:
                limit = 40
            status, result = _build_callgraph(job_id, norm_addr, depth, limit, max_edges=80)
            self._json(status, result)
            return

        match = re.match(r"^/v1/results/([a-f0-9]{32})/(types|globals)$", path)
        if match:
            job_id, kind = match.groups()
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            handler = _v1_list_types if kind == "types" else _v1_list_globals
            status, result = handler(job_id, params)
            self._json(status, result)
            return

        # #4631: which analyzers could run, which ran, and for how long; and
        # the programs analysed before that share functions with this one.
        match = re.match(r"^/v1/results/([a-f0-9]{32})/(analyzers|related)$", path)
        if match:
            job_id, kind = match.groups()
            job = owned_job(job_id, self.client)
            name = "analyzers.json" if kind == "analyzers" else "bsim.json"
            data = _read_job_artifact(job_id, name) if job else None
            if job is None or job.get("status") != "done" or data is None:
                self._json(404, {"error": "result not available"})
                return
            self._json(200, data)
            return

        # #1167: memory_map block metadata -- a prerequisite for the
        # dashboard's own bounded hexdump preview (deep_dive() calls this,
        # then _v1_hexdump above per block), and useful standalone too.
        match = re.match(r"^/v1/results/([a-f0-9]{32})/memory$", path)
        if match:
            job_id = match.group(1)
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            status, result = _v1_list_memory(job_id)
            self._json(status, result)
            return

        # #1180: security_index -- attack-surface/vulnerability-triage
        # scoring. summary/functions gate on job existence but NOT on
        # V1_CAPABILITIES the way a client-side capability_required error
        # implies -- the capability flag is what tells the client whether
        # to call these at all; a build that still had it False would 404
        # here anyway (route wouldn't exist), matching that contract.
        match = re.match(r"^/v1/results/([a-f0-9]{32})/security/summary$", path)
        if match:
            job_id = match.group(1)
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            status, result = _v1_security_summary(job_id)
            self._json(status, result)
            return

        match = re.match(r"^/v1/results/([a-f0-9]{32})/security/functions/([0-9a-fA-Fx]+)$", path)
        if match:
            job_id, addr = match.groups()
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            status, result = _v1_security_function_detail(job_id, addr)
            self._json(status, result)
            return

        match = re.match(r"^/v1/results/([a-f0-9]{32})/security/functions$", path)
        if match:
            job_id = match.group(1)
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            status, result = _v1_security_functions(job_id, params)
            self._json(status, result)
            return

        match = re.match(r"^/v1/results/([a-f0-9]{32})/hexdump/([0-9a-fA-Fx]+)$", path)
        if match:
            job_id, addr = match.groups()
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            try:
                length = int(params.get("length", 16))
            except ValueError:
                length = 16
            status, result = _v1_hexdump(job_id, addr, length)
            self._json(status, result)
            return

        if path == "/jobs":
            # #1164: called with a 0.5s client-side timeout (revdeck's own
            # GHIDRA_FAST_TIMEOUT_SECONDS) and falls back to its local job
            # cache on any failure -- an in-memory dict copy is well inside
            # that budget, no artifact-file reads needed here.
            jobs = owned_jobs(self.client)
            self._json(200, jobs)
            return

        if path == "/v1/jobs":
            jobs = owned_jobs(self.client)
            self._json(200, {"items": jobs})
            return

        match = re.match(r"^/v1/jobs/([a-f0-9]{32})/export$", path)
        if match:
            job_id = match.group(1)
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            archive = _v1_export_job(job_id)
            if archive is None:
                self._json(404, {"error": "result not available"})
                return
            self._binary(200, "application/zip", archive, filename=f"{job_id}.zip")
            return

        match = re.match(r"^/v1/jobs/([a-f0-9]{32})$", path)
        if match:
            job_id = match.group(1)
            job = owned_job(job_id, self.client)
            if job is None:
                self._json(404, {"error": "job not found"})
                return
            self._json(200, job)
            return

        match = re.match(r"^/status/([a-f0-9]{32})$", path)
        if match:
            job_id = match.group(1)
            job = owned_job(job_id, self.client)
            if job is None:
                self._json(404, {"error": "job not found"})
                return
            self._json(200, job)
            return

        match = re.match(r"^/results/([a-f0-9]{32})/(functions|strings|imports)$", path)
        if match:
            job_id, kind = match.groups()
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            # job_dir()'s regex check and ARTIFACT_FILES' allow-list already
            # make this safe, but CodeQL's py/path-injection query doesn't
            # trace a sanitizer through a helper function call, and doesn't
            # recognize an equality check against a recomputed path as a
            # sanitizer either -- it wants the exact normalize-then-
            # startswith-a-known-root shape its own alert recommendation
            # shows, evaluated inline at the read site.
            artifacts_root = os.path.normpath(str(job_dir(job_id) / "artifacts"))
            artifact_path = os.path.normpath(os.path.join(artifacts_root, ARTIFACT_FILES[kind]))
            if not artifact_path.startswith(artifacts_root + os.sep):
                self._json(404, {"error": "artifact missing"})
                return
            artifact = Path(artifact_path)
            try:
                data = json.loads(artifact.read_text())
            except (FileNotFoundError, json.JSONDecodeError):
                self._json(404, {"error": "artifact missing"})
                return
            if kind == "functions":
                offset = int(params.get("offset", 0))
                limit = int(params.get("limit", 100))
                all_functions = data.get("functions", [])
                self._json(
                    200,
                    {
                        "total": len(all_functions),
                        "offset": offset,
                        "limit": limit,
                        "functions": all_functions[offset : offset + limit],
                    },
                )
                return
            self._json(200, data)
            return

        self._json(404, {"error": "not found"})

    def _upload_multipart(self) -> None:
        with self._upload_slot():
            body = self._read_body(MAX_UPLOAD_BYTES)
            parsed = parse_multipart_file(body, self.headers.get("Content-Type", ""))
            if parsed is None:
                self._json(400, {"error": "no file field in multipart body"})
                return
            _filename, content = parsed
            self._json(200, start_job(content, self.client))

    def _upload_base64(self) -> None:
        with self._upload_slot():
            # base64 is 4/3 of the sample; the rest is the JSON around it.
            body = self._read_body(MAX_UPLOAD_BYTES * 4 // 3 + MAX_JSON_BYTES)
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON body"})
                return
            if not isinstance(payload, dict):
                self._json(400, {"error": "JSON body must be an object"})
                return
            file_b64 = payload.get("file_b64")
            if not isinstance(file_b64, str) or not file_b64:
                self._json(400, {"error": "file_b64 is required"})
                return
            try:
                content = base64.b64decode(file_b64, validate=True)
            except (binascii.Error, ValueError):
                self._json(400, {"error": "file_b64 is not valid base64"})
                return
            self._json(200, start_job(content, self.client))

    def _do_POST(self) -> None:
        if self.path == "/analyze":
            self._upload_multipart()
            return

        if self.path == "/v1/jobs":
            # #1164's own upload_binary() prefers this (multipart, same as
            # legacy /analyze) over the analyze_b64 JSON/base64 fallback
            # when the multipart_upload capability is advertised.
            self._upload_multipart()
            return

        match = re.match(r"^/v1/jobs/([a-f0-9]{32})/cancel$", self.path)
        if match:
            status, result = _v1_cancel_job(match.group(1), self.client)
            self._json(status, result)
            return

        if self.path == "/analyze_b64":
            # #1164: a locally-evaluated Rev·Deck rewrite's own /upload
            # proxies here instead of /analyze -- verified live against its
            # webui/app.py, not guessed at. "persist" is accepted (its
            # sender always sets it true) but not acted on: every sample
            # this service ever receives is retained regardless, same as
            # /analyze, since a captured payload is evidence, not scratch
            # data.
            self._upload_base64()
            return

        match = re.match(r"^/tools/([a-z_]+)$", self.path)
        if match:
            handler = TOOL_HANDLERS.get(match.group(1))
            if handler is None:
                self._json(404, {"error": "unknown tool"})
                return
            body = self._read_body()
            try:
                payload = json.loads(body) if body else {}
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON body"})
                return
            if not isinstance(payload, dict):
                self._json(400, {"error": "JSON body must be an object"})
                return
            job_id = payload.get("job_id")
            if not isinstance(job_id, str) or not _JOB_ID_RE.match(job_id):
                self._json(400, {"error": "job_id is required"})
                return
            job = owned_job(job_id, self.client)
            if job is None and match.group(1) == "status":
                self._json(404, {"error": "job not found"})
                return
            # status is the one tool meaningful before a job finishes;
            # every other tool reads artifacts that only exist once done.
            if match.group(1) != "status" and (job is None or job.get("status") != "done"):
                self._json(404, {"error": "result not available"})
                return
            status, result = handler(job_id, payload)
            self._json(status, result)
            return

        if self.path == "/v1/query":
            body = self._read_body()
            try:
                payload = json.loads(body) if body else {}
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON body"})
                return
            if not isinstance(payload, dict):
                self._json(400, {"error": "JSON body must be an object"})
                return
            job_id = payload.get("job_id")
            if not isinstance(job_id, str) or not _JOB_ID_RE.match(job_id):
                self._json(400, {"error": "job_id is required"})
                return
            job = owned_job(job_id, self.client)
            if job is None or job.get("status") != "done":
                self._json(404, {"error": "result not available"})
                return
            status, result = _v1_query(job_id, payload)
            self._json(status, result)
            return

        self._json(404, {"error": "not found"})

    def _do_DELETE(self) -> None:
        # #1164: revdeck's own DELETE /jobs/{id} treats 200/202/204/404/405
        # all as "fine" and degrades to a local-only delete on anything
        # else, so there is no wrong status to fear here beyond a genuine
        # 500. The v1 client instead requires v1 for delete_job() outright
        # (no legacy fallback) -- either way it's the same _delete_job.
        match = re.match(r"^/(?:v1/)?jobs/([a-f0-9]{32})$", self.path)
        if not match:
            self._json(404, {"error": "not found"})
            return
        status, result = _delete_job(match.group(1), self.client)
        self._json(status, result)

    def _do_PUT(self) -> None:
        match = re.match(r"^/v1/jobs/([a-f0-9]{32})/annotations/([0-9a-fA-Fx]+)$", self.path)
        if not match:
            self._json(404, {"error": "not found"})
            return
        job_id, addr = match.groups()
        job = owned_job(job_id, self.client)
        if job is None:
            self._json(404, {"error": "job not found"})
            return
        body = self._read_body()
        try:
            payload = json.loads(body) if body else {}
        except json.JSONDecodeError:
            self._json(400, {"error": "invalid JSON body"})
            return
        if not isinstance(payload, dict):
            self._json(400, {"error": "JSON body must be an object"})
            return
        status, result = _v1_put_annotation(job_id, addr, payload, self.headers.get("If-Match"))
        self._json(status, result)

    def _do_PATCH(self) -> None:
        # #1164: the collection-PATCH fallback put_annotation() only tries
        # after a PUT 404s/405s -- unreachable through the client's own
        # primary path now that _do_PUT above handles PUT directly, kept
        # for parity with the documented v1 contract regardless.
        match = re.match(r"^/v1/jobs/([a-f0-9]{32})/annotations$", self.path)
        if not match:
            self._json(404, {"error": "not found"})
            return
        job_id = match.group(1)
        job = owned_job(job_id, self.client)
        if job is None:
            self._json(404, {"error": "job not found"})
            return
        body = self._read_body()
        try:
            payload = json.loads(body) if body else {}
        except json.JSONDecodeError:
            self._json(400, {"error": "invalid JSON body"})
            return
        if not isinstance(payload, dict):
            self._json(400, {"error": "JSON body must be an object"})
            return
        status, result = _v1_patch_annotations(
            job_id, payload.get("annotations"), self.headers.get("If-Match")
        )
        self._json(status, result)

    def log_message(self, fmt, *args) -> None:  # noqa: A003 - stdlib signature
        pass  # container logs already capture stdout; avoid double-logging every request


def main() -> None:
    try:
        _clients.update(load_clients(TOKENS_FILE))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"{TOKENS_FILE}: {exc}; refusing to start without clients") from None
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    threading.Thread(target=worker_loop, daemon=True).start()
    server = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler)  # noqa: S104 - listens inside its container
    server.serve_forever()


if __name__ == "__main__":
    main()
