#!/usr/bin/env python3
"""Drain the CAPE sandbox request spool.

The dashboard writes {sha256}.request into CAPE_REQUEST_DIR and never talks
to CAPE's own web/API service directly -- same trust boundary as every other
sandbox worker in this repo (a dashboard RCE must not reach the detonation
infrastructure). A systemd path unit notices the new file and runs this
script, which submits each pending sample to CAPE's REST API, polls until
CAPE finishes analysing it, and writes {sha256}_cape.json into
CAPE_RESULTS_DIR for the dashboard to read back.

Mirrors analysis/ghidra/worker/ghidra-worker.py's own drain loop (non-blocking
lock so overlapping path-unit triggers collapse into one drain, a request
moved out of the spool before it runs so a crash cannot replay the same
sample forever, the hash re-validated here rather than trusted from the
spool) and sandbox/windows/run_pending.sh's claim-before-work discipline.
Stdlib only, deliberately: this runs on the host outside any container, and
a worker that needs pip install before it can drain a queue is a worker that
will be broken after the next OS upgrade -- same reasoning ghidra-worker.py
gives for its own stdlib-only rule.

API CONTRACT -- #318: verified live, 2026-08-08, against a real win11-cape
detonation (`--selftest --round-trip`, tasks 8 and 9, both reached
"reported" and a fetchable report). Same lesson ghidra-worker.py's own
header already recorded once ("the endpoints originally taken from the
plan documents were wrong") -- two of the endpoints assumed from CAPEv2's
documented apiv2 shape (web/apiv2/views.py upstream) needed a real
correction before this actually worked:

- `CapeClient.ready()` treated `/apiv2/cuckoo/status/` reporting itself
  disabled (`{"error": true, "error_value": "Cuckoo Status API is
  disabled"}` -- this host's api.conf has [cuckoostatus] off, an
  unrelated per-endpoint opt-in flag) as CAPE being unreachable. It is not:
  a disabled-endpoint response is still proof of a live, correctly routing
  service. See ready()'s own docstring for what actually gates the three
  endpoints this worker's real path depends on.
- `CapeClient.report()`'s URL was wrong: the real route is
  `/apiv2/tasks/get/report/<id>/json/` (an extra `get/` segment), not
  `/apiv2/tasks/report/<id>/json/`. Caught by a live 404 against a task
  that had already reached "reported" -- submit() and wait() needed no
  correction, only this one.

The round-trip probe file took two more live corrections to land on (see
ROUND_TRIP_PROBE's own comment below): a real /bin/true submission was
rejected as unsupported (this host has no Linux CAPE guest, only
win11-cape), and a plain .txt was rejected by CAPE's own filename-based
junk-file filter before it ever reached platform detection.

RESOURCE COEXISTENCE (#320): CAPE's guest and win11-sandbox both run as
KVM/QEMU domains on this host. 16 logical CPUs total; win11-sandbox alone is
already configured for 8 vCPU. Two full-sized concurrent detonations would
fully claim the host's CPU (and the host's swap is already under real
pressure at idle -- see docs/sandbox/cape/IMPLEMENTATION_PLAN.md's Host
Constraints section for the numbers this was decided from). Decision:
simplest option, a single host-wide lock shared with the Windows sandbox
worker -- only one KVM-backed detonation runs at a time, across BOTH
pipelines, not just within this one. See CAPE_KVM_SHARED_LOCK below and the
matching acquisition in sandbox/windows/run_pending.sh.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import mimetypes
import os
import re
import shutil
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
RESULT_VERSION = 1

REQUEST_DIR = Path(os.environ.get("CAPE_REQUEST_DIR", "/cape-requests"))
RESULTS_DIR = Path(os.environ.get("CAPE_RESULTS_DIR", "/cape-results"))
SAMPLES_DIR = Path(os.environ.get("CAPE_SAMPLES_DIR", "/var/lib/honeypot-sandbox/inbox/samples"))
# #4049: the dashboard writes only {sha256}.request, never sample bytes, and
# nothing staged them into SAMPLES_DIR for CAPE, so a workbench run could
# only ever end as .request.missing-sample. The same capture roots
# ghidra-worker.py's resolve_sample() searches (#1114) are searched here.
COWRIE_DOWNLOADS_DIR = Path(
    os.environ.get("CAPE_COWRIE_DOWNLOADS_DIR", "/opt/stacks/apiary/logs/cowrie/downloads")
)
DIONAEA_VOLUME = os.environ.get("CAPE_DIONAEA_VOLUME", "dionaea-lib")
DASHBOARD_STATE_VOLUME = os.environ.get("CAPE_DASHBOARD_STATE_VOLUME", "dashboard-state")

# CAPE web's default apiv2 port (utils/api.py, Django devserver / gunicorn in
# front of it -- see docs/sandbox/cape/IMPLEMENTATION_PLAN.md Phase 4).
API_BASE = os.environ.get("CAPE_API_BASE", "http://127.0.0.1:8000").rstrip("/")
API_AUTH = os.environ.get("CAPE_API_TOKEN", "")

# This worker's own lock: collapses overlapping path-unit triggers into one
# drain, same as every other worker in this repo.
LOCK_FILE = Path(os.environ.get("CAPE_LOCK", "/run/lock/honeypot-cape-worker.lock"))

# #320's cross-pipeline lock, shared with sandbox/windows/run_pending.sh.
# Held only while a detonation is actually in flight (submit -> report
# fetched), not for the whole drain loop, so an idle worker never blocks the
# other pipeline. Empty disables it -- only meaningful on a single-host
# deployment where both guests really do compete for the same CPUs; a
# distributed deployment (CAPE workers on their own hardware) has no reason
# to serialize against win11-sandbox at all.
KVM_SHARED_LOCK = Path(
    os.environ.get("CAPE_KVM_SHARED_LOCK", "/run/lock/honeypot-kvm-detonation.lock")
)

# Per-sample budget, in seconds. CAPE's own analysis timeout (analysis.conf
# [analysis] timeout, typically 200s) plus its own processing/reporting time
# on top -- generous so a slow-but-progressing job isn't killed by the
# client while CAPE is still working, same reasoning
# GHIDRA_ANALYSIS_TIMEOUT uses.
ANALYSIS_TIMEOUT = int(os.environ.get("CAPE_ANALYSIS_TIMEOUT", "1200"))
POLL_INTERVAL = int(os.environ.get("CAPE_POLL_INTERVAL", "10"))
HTTP_TIMEOUT = int(os.environ.get("CAPE_HTTP_TIMEOUT", "60"))
SUBMIT_TIMEOUT = int(os.environ.get("CAPE_SUBMIT_TIMEOUT", "120"))

# #2246: a claim (*.request.running) abandoned by a dead drain -- OOM kill,
# SIGKILL, power loss -- is older than this on the next drain start and gets
# converted to .failed plus an interrupted-error result instead of sitting in
# the spool invisible: no *.request glob ever sees it again, write_status()
# counts it as running forever, and recovery was a manual rm. Deliberately
# 2x ANALYSIS_TIMEOUT rather than exactly it: the mtime survives
# claim-by-rename, so age measures time since the request file was written,
# not since someone actually picked it up. A live drain holds LOCK_FILE for
# its whole run and overlapping path-unit triggers collapse onto it, so
# anything still .running past two full analysis budgets has no living owner.
STALE_RUNNING_SECS = int(os.environ.get("CAPE_STALE_RUNNING_SECS", str(ANALYSIS_TIMEOUT * 2)))

# Routing-mode decision (#316): internet/VPN are ruled out by this repo's
# blanket no-outbound-network posture. drop is the default, matching every
# other detonation route's default (win11-sandbox, the Linux runner).
# inetsim is CAPE's own alternative, deliberately not pointed at the
# existing docker-compose.sandbox.yml INetSim instance the other two
# guests share -- see sandbox/cape/network.xml's header for why.
# #4049: on this host CAPE's rooter routing is off (routing.conf.d: route =
# none) and the host table plus INetSim do the containment, so "none".
ROUTE = os.environ.get("CAPE_ROUTE", "none")

# #4102 phase 3: per-run network modes. The gateway tool starts the mode's
# gateway on virbr-cape (in place of the always-on INetSim) and tears it down
# after the analysis; it runs as a transient root unit because this worker's
# own unit is read-only (ProtectSystem=strict).
NETGW = os.environ.get("CAPE_NETGW", "/usr/local/libexec/honeypot-sandbox/netgw.py")
NETGW_RUNS = Path(os.environ.get("CAPE_NETGW_RUNS", "/var/lib/honeypot-cape/netgw-runs"))
# #4220: the live view and screen recording of one CAPE task run in a transient
# root unit (live_session.py), outside this worker's read-only sandbox.
LIVE_SESSION = os.environ.get(
    "CAPE_LIVE_SESSION", "/usr/local/libexec/honeypot-sandbox/live/live_session.py"
)
CAPE_DOMAIN = os.environ.get("CAPE_VM_DOMAIN", "win11-cape")
RUN_ID_RE = re.compile(r"^run_[0-9a-f]{8,64}$")
EXPIRY_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$")
CAPE_ANALYSES = Path(os.environ.get("CAPE_ANALYSES_DIR", "/opt/CAPEv2/storage/analyses"))
# #4369: Suricata over the task's capture (sandbox/ids/sbx_ids.py offline), run
# as a transient root unit like netgw.py: CAPE's dump.pcap belongs to CAPE and
# the pass runs a container. The guest's address is conf/kvm.conf's [cuckoo1] ip.
IDS_PY = os.environ.get("CAPE_IDS_PY", "/usr/local/libexec/honeypot-sandbox/ids/sbx_ids.py")
CAPE_GUEST_IP = os.environ.get("CAPE_GUEST_IP", "10.40.50.50")
NETWORK_MODES = ("isolated", "fakenet", "mitm", "tor", "guarded", "proxy")
TOR_COUNTRY_RE = re.compile(r"^(any|[a-z]{2})$")
MAX_MITM_FLOWS = 300
MAX_PREVIEW_B64 = 2732

# #4057: CAPE's INetSim forks a DNS child per query and never reaps it; the
# zombies fill the container's pids_limit and DNS dies ("cannot fork") after
# a few hundred queries, i.e. within a run or two. A fresh INetSim before
# every analysis keeps DNS answering and gives each run its own INetSim log
# directory (the unit's ExecStart makes a dated one). Empty disables it.
INETSIM_UNIT = os.environ.get("CAPE_INETSIM_UNIT", "honeypot-cape-inetsim.service")


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


# #4102: run options. The dashboard writes them as JSON into the request
# (version 1, the normalized options it already validated). This worker checks
# the shape again and maps each option onto what CAPE really accepts:
#   duration_seconds  -> task timeout (multipart "timeout")
#   change_extension  -> submitted filename gets .exe (the exe package)
#   hide_source       -> submitted filename is neutral (sample.exe)
#   command_line      -> option "arguments" (PE executables only, no commas)
#   start_location    -> option "appdata=1" for AppData; others refused upstream
#   interactivity     -> option "nohuman=1" when off; the human module is on by default
#   control_mode      -> (#4370) manual/hybrid: option "apiary_control=<mode>", which
#                        makes APIARY's auxiliary module in CAPE's analyzer
#                        (apiary_hostkeys.py) pause and resume CAPE's human module
#                        on the host's F13/F14 keys; manual starts it paused
RUN_OPTIONS_VERSION = 1
CONTROL_MODES = ("automatic", "manual", "hybrid")
MAX_IDLE_FALLBACK = 3600
CAPE_DEFAULT_TIMEOUT = int(os.environ.get("RUN_DURATION_CAPE_DEFAULT_SECONDS", "120"))
CAPE_MAX_TIMEOUT = int(os.environ.get("RUN_DURATION_CAPE_MAX_SECONDS", "300"))


def pe_is_dll(sample: Path) -> bool:
    """True when the sample is a PE DLL (COFF Characteristics bit 0x2000). Reads the header only."""
    try:
        with sample.open("rb") as handle:
            head = handle.read(4096)
    except OSError:
        return False
    if len(head) < 0x40 or head[:2] != b"MZ":
        return False
    offset = int.from_bytes(head[0x3C:0x40], "little")
    if offset + 24 > len(head) or head[offset : offset + 4] != b"PE\0\0":
        return False
    return bool(int.from_bytes(head[offset + 22 : offset + 24], "little") & 0x2000)


class RunPlan:
    """What one CAPE task is asked to do, from one request's run options."""

    def __init__(self, requested: dict, sample: Path) -> None:
        self.requested = requested
        self.sample = sample
        self.is_dll = pe_is_dll(sample)
        duration = int(requested.get("duration_seconds") or CAPE_DEFAULT_TIMEOUT)
        self.timeout = max(30, min(duration, CAPE_MAX_TIMEOUT, 600))
        stem = sample.stem if sample.suffix else sample.name
        ext = ".dll" if self.is_dll else ".exe"
        if requested.get("hide_source"):
            self.filename = f"sample{ext}"
        elif requested.get("change_extension"):
            self.filename = f"{stem}{ext}"
        else:
            self.filename = sample.name
        parts: list[str] = []
        command_line = str(requested.get("command_line") or "").strip()
        # CAPE's exe package takes arguments and appdata; its DLL package takes neither,
        # so for a DLL they are left out and the record says so.
        self.arguments_applied = bool(command_line) and not self.is_dll
        if self.arguments_applied:
            parts.append(f"arguments={command_line}")
        self.appdata_applied = requested.get("start_location") == "appdata" and not self.is_dll
        if self.appdata_applied:
            parts.append("appdata=1")
        # #4220: "live" hands mouse and keyboard to the analyst in the live view,
        # so CAPE's own human module stays off.
        interactivity = str(requested.get("interactivity") or "automated")
        if interactivity not in ("automated", "off", "live", "default"):
            raise CapeError(f"unknown interactivity {interactivity!r}")
        self.live_video = bool(requested.get("live_video", False))
        if interactivity == "live" and not self.live_video:
            raise CapeError("interactivity live needs live_video")
        self.live_interactive = interactivity == "live"
        # #4370: who drives. Automatic keeps CAPE's own behaviour (its human module
        # drives, or nobody with interactivity off, or the analyst for the whole
        # run with interactivity live). Manual and hybrid hand the guest back and
        # forth between the analyst and CAPE's human module.
        self.control_mode = str(requested.get("control_mode") or "automatic")
        if self.control_mode not in CONTROL_MODES:
            raise CapeError(f"unknown control mode {self.control_mode!r}")
        if self.control_mode != "automatic" and not (self.live_video and self.live_interactive):
            raise CapeError(
                f"control mode {self.control_mode} needs live video with analyst control"
            )
        idle = requested.get("idle_fallback_seconds") or 120
        if (
            not isinstance(idle, int)
            or isinstance(idle, bool)
            or not 15 <= idle <= MAX_IDLE_FALLBACK
        ):
            raise CapeError(f"bad idle fallback {idle!r}")
        self.idle_fallback = idle
        if self.control_mode != "automatic":
            parts.append(f"apiary_control={self.control_mode}")
        elif interactivity in ("off", "live"):
            parts.append("nohuman=1")
        self.run_id = ""
        self.recording_expires_at = ""
        self.options = ",".join(parts)
        # #4102 phase 3: the network mode is checked again here; a value this
        # worker does not know is refused, never defaulted to something open.
        self.network_mode = str(requested.get("network_mode") or "isolated")
        if self.network_mode not in NETWORK_MODES:
            raise CapeError(f"unknown network mode {self.network_mode!r}")
        self.tls_intercept = bool(requested.get("tls_intercept", False))
        self.tor_exit_country = str(requested.get("tor_exit_country") or "any").lower()
        if not TOR_COUNTRY_RE.match(self.tor_exit_country):
            raise CapeError(f"bad Tor exit country {self.tor_exit_country!r}")
        if self.tls_intercept and self.network_mode != "guarded":
            raise CapeError("tls_intercept applies to guarded mode only")

    @classmethod
    def from_request(cls, request: Path, sample: Path) -> RunPlan | None:
        """The plan for one request file, or None when it carries no options."""
        try:
            body = request.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):
            return None
        if not body:
            return None
        try:
            value = json.loads(body)
        except json.JSONDecodeError:
            log(f"  [!] {request.name}: run options are not JSON; running with defaults")
            return None
        if not isinstance(value, dict) or value.get("version") != RUN_OPTIONS_VERSION:
            log(f"  [!] {request.name}: unknown run-options version; running with defaults")
            return None
        options = value.get("options")
        if not isinstance(options, dict):
            return None
        plan = cls(options, sample)
        run_id = str(value.get("run_id") or "")
        plan.run_id = run_id if RUN_ID_RE.match(run_id) else ""
        expires = str(value.get("recording_expires_at") or "")
        plan.recording_expires_at = expires if EXPIRY_RE.match(expires) else ""
        return plan

    def who_drives(self) -> str:
        if self.control_mode == "manual":
            return (
                "the analyst from the start; CAPE's human module takes over after "
                f"{self.idle_fallback} s without analyst input"
            )
        if self.control_mode == "hybrid":
            return "CAPE's human module; the analyst can take control and hand it back"
        interactivity = str(self.requested.get("interactivity") or "automated")
        if interactivity == "live":
            return "the analyst for the whole run (CAPE's human module off)"
        if interactivity == "off":
            return "nobody (CAPE's human module off)"
        return "CAPE's human module"

    def describe(self) -> dict:
        return {
            "version": RUN_OPTIONS_VERSION,
            "requested": self.requested,
            "applied": {
                "task_timeout_seconds": self.timeout,
                "submitted_filename": self.filename,
                "cape_options": self.options,
                "pe_kind": "dll" if self.is_dll else "exe",
                "arguments_applied": self.arguments_applied,
                "appdata_applied": self.appdata_applied,
                "human_module": self.requested.get("interactivity") not in ("off", "live")
                or self.control_mode != "automatic",
                "live_video": self.live_video,
                "analyst_control": self.live_interactive,
                "control_mode": self.control_mode,
                "who_drives": self.who_drives(),
                "idle_fallback_seconds": self.idle_fallback if self.control_mode == "manual" else 0,
                "automation_profile": (
                    "not applied: CAPE's own human module drives a CAPE run; APIARY's automation profiles "
                    "drive the Windows and Linux sandboxes"
                )
                if self.requested.get("automation_profile")
                else "",
                "network_mode": self.network_mode,
                "tls_intercept": self.tls_intercept,
                "tor_exit_country": self.tor_exit_country,
            },
        }


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


class CapeError(RuntimeError):
    """Anything that means this sample did not get analysed."""


class CapeClient:
    """Every call to CAPE's own REST API lives here.

    Verified live against a real win11-cape detonation, 2026-08-08 -- see
    this file's module docstring for the result. `/apiv2/tasks/create/file/`
    and `/apiv2/tasks/status/<id>/` matched the originally-assumed
    documented shape exactly; `/apiv2/tasks/report/<id>/json/` did not --
    the real route has an extra `get/` segment
    (`/apiv2/tasks/get/report/<id>/json/`, per apiv2/urls.py), corrected
    below after a live 404 caught it. Token auth via `Authorization: Token
    <key>` (CAPE_API_TOKEN, empty for a loopback-only deployment where the
    web service has no auth configured).
    """

    def __init__(self, base: str, token: str) -> None:
        self.base = base
        self.token = token

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        content_type: str | None = None,
        timeout: int | None = None,
    ):
        req = urllib.request.Request(f"{self.base}{path}", data=body, method=method)
        if content_type:
            req.add_header("Content-Type", content_type)
        if self.token:
            req.add_header("Authorization", f"Token {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=timeout or HTTP_TIMEOUT) as r:
                raw = r.read()
                if not raw:
                    return None
                ctype = r.headers.get("Content-Type", "")
                if "json" in ctype:
                    return json.loads(raw)
                return raw
        except urllib.error.HTTPError as e:
            raise CapeError(f"{method} {path} -> HTTP {e.code}: {e.read()[:200]!r}") from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise CapeError(f"{method} {path} -> {e}") from e

    def ready(self) -> bool:
        """/apiv2/cuckoo/status/. False on any failure, not just a clean 200.

        #318, confirmed live: this endpoint is one of several apiv2 routes
        CAPE gates behind its own per-endpoint enable flag
        (api.conf's [cuckoostatus] section, off by default) -- unrelated to
        whether the service itself is up. A disabled response is still a
        well-formed JSON reply from a live, correctly routing Django app
        ({"error": true, "error_value": "Cuckoo Status API is disabled"}),
        the same proof of reachability a populated "data" key would be. Only
        a connection failure, timeout, or non-JSON/5xx response (all raised
        as CapeError by _request) means the service is actually unreachable.
        The three endpoints this worker's real submit/wait/report path
        depends on ([filecreate]/[taskstatus]/[taskreport]) are enabled by
        default on this deployment -- confirmed against the live
        /opt/CAPEv2/conf/api.conf, not assumed -- so this check only needs
        to prove the API is answering at all, not that this specific
        optional status endpoint is turned on.
        """
        try:
            resp = self._request("GET", "/apiv2/cuckoo/status/", timeout=10)
            return isinstance(resp, dict) and "error" in resp
        except CapeError:
            return False

    def submit(self, sample: Path, plan: RunPlan | None = None) -> int:
        """Upload a sample. Returns the numeric task id.

        Multipart POST, field "file" plus the routing-mode option -- the
        same shape ghidra-worker.py's GhidraClient.analyze() and
        _revdeck_upload() already use for their own multipart bodies in this
        repo, kept consistent rather than reaching for a third convention.
        A RunPlan (#4102) adds the filename CAPE sees, the task timeout and
        the analysis options; without one the request is the one it always was.
        """
        boundary = uuid.uuid4().hex
        filename = plan.filename if plan else sample.name
        ctype = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        parts = [
            f"--{boundary}\r\n".encode(),
            (f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n').encode(),
            f"Content-Type: {ctype}\r\n\r\n".encode(),
            sample.read_bytes(),
            f"\r\n--{boundary}\r\n".encode(),
            b'Content-Disposition: form-data; name="route"\r\n\r\n',
            ROUTE.encode(),
        ]
        if plan:
            parts += [
                f"\r\n--{boundary}\r\n".encode(),
                b'Content-Disposition: form-data; name="timeout"\r\n\r\n',
                str(plan.timeout).encode(),
                f"\r\n--{boundary}\r\n".encode(),
                b'Content-Disposition: form-data; name="options"\r\n\r\n',
                plan.options.encode(),
            ]
        parts.append(f"\r\n--{boundary}--\r\n".encode())
        resp = self._request(
            "POST",
            "/apiv2/tasks/create/file/",
            body=b"".join(parts),
            content_type=f"multipart/form-data; boundary={boundary}",
            timeout=SUBMIT_TIMEOUT,
        )
        data = (resp or {}).get("data") if isinstance(resp, dict) else None
        task_ids = (data or {}).get("task_ids") if isinstance(data, dict) else None
        if task_ids:
            return int(task_ids[0])
        raise CapeError(f"/apiv2/tasks/create/file/ gave no task_ids: {resp!r}")

    def wait(self, task_id: int) -> str:
        """Block until the task reaches a terminal state. Returns that state.

        Observed CAPE states: pending -> running -> completed -> reported
        (or "failed_analysis"/"failed_processing"/"failed_reporting"/
        "banned"). "reported" is the only state a report can actually be
        fetched for; "completed" alone means processing hasn't run yet.
        """
        deadline = time.monotonic() + ANALYSIS_TIMEOUT
        last_status = "unknown"
        while time.monotonic() < deadline:
            resp = self._request("GET", f"/apiv2/tasks/status/{task_id}/")
            data = (resp or {}).get("data") if isinstance(resp, dict) else None
            last_status = data if isinstance(data, str) else "unknown"
            if last_status == "reported":
                return last_status
            if last_status.startswith("failed") or last_status == "banned":
                raise CapeError(f"task {task_id} ended in state {last_status!r}")
            time.sleep(POLL_INTERVAL)
        raise CapeError(
            f"task {task_id} did not reach 'reported' within "
            f"{ANALYSIS_TIMEOUT}s (last seen: {last_status!r})"
        )

    def report(self, task_id: int) -> dict:
        """Fetch the full JSON report for a reported task."""
        resp = self._request(
            "GET", f"/apiv2/tasks/get/report/{task_id}/json/", timeout=ANALYSIS_TIMEOUT
        )
        if isinstance(resp, dict):
            return resp
        raise CapeError(f"task {task_id} report was not a JSON object: {resp!r}")


def acquire_kvm_lock():
    """Best-effort acquisition of the cross-pipeline detonation lock (#320).

    Blocking, not non-blocking -- unlike this worker's own LOCK_FILE (where
    a second overlapping trigger should just no-op), here waiting is the
    entire point: a queued CAPE sample should detonate once win11-sandbox's
    current job finishes, not bail out and leave the request stuck. Returns
    the open file handle (keep it referenced for the lock's lifetime) or
    None if CAPE_KVM_SHARED_LOCK is empty.
    """
    if not str(KVM_SHARED_LOCK):
        return None
    KVM_SHARED_LOCK.parent.mkdir(parents=True, exist_ok=True)
    handle = open(KVM_SHARED_LOCK, "w")
    fcntl.flock(handle, fcntl.LOCK_EX)  # blocking
    return handle


ISOLATION_GATE = os.environ.get(
    "CAPE_ISOLATION_GATE", "/usr/local/libexec/honeypot-sandbox/bridge-isolation.sh"
)


def isolation_problem() -> str | None:
    """#4049: None when virbr-cape's host isolation verifies, else why not.

    Checked before anything is handed to CAPE, in addition to the same gate in
    the machinery (capekvm.py) right before each boot: a request is never
    submitted while the bridge is not isolated. Fails closed: a missing
    script or a timeout is a problem, not a pass."""
    import subprocess

    try:
        subprocess.run(
            [ISOLATION_GATE, "pin-sysctl", "cape"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        result = subprocess.run(
            [ISOLATION_GATE, "verify", "cape"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"isolation gate did not run: {error}"
    if result.returncode == 0:
        return None
    failed = [line for line in result.stdout.splitlines() if line.startswith("FAIL")]
    return "; ".join(failed[:5]) or result.stderr.strip() or "verify failed"


def fresh_inetsim() -> None:
    """Restart CAPE's INetSim (#4057). Raises CapeError when it does not come
    back: a run without a working fake internet would only record noise."""
    if not INETSIM_UNIT:
        return
    try:
        done = subprocess.run(
            ["systemctl", "restart", INETSIM_UNIT],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise CapeError(f"could not restart {INETSIM_UNIT}: {error}") from error
    if done.returncode != 0:
        raise CapeError(
            f"{INETSIM_UNIT} did not restart: {(done.stderr or done.stdout).strip()[:200]}"
        )
    log(f"  [+] fresh {INETSIM_UNIT} for this analysis")


# A CAPE report's API call trace grows with the run: one WannaCry detonation produced an
# 87 MB result, and reading it while reconciling the run OOM-killed the dashboard backend
# (1 GiB) in a loop until the run timed out (APIARY #4196). The stored copy is bounded; the
# complete report stays in CAPE's own storage for the task.
MAX_REPORT_BYTES = int(os.environ.get("CAPE_MAX_REPORT_BYTES", str(16 * 1024 * 1024)))
CALLS_KEPT_PER_PROCESS = 300


def bound_report(report: dict, limit: int = MAX_REPORT_BYTES) -> dict:
    """Returns the report with each process's call list cut when the report is over the limit,
    and says so in `report_truncated`. Process lists, counts, summaries and signatures stay."""
    size = len(json.dumps(report, separators=(",", ":")))
    if size <= limit:
        return report
    processes = (report.get("behavior") or {}).get("processes") or []
    for keep in (CALLS_KEPT_PER_PROCESS, 0):
        for process in processes:
            calls = process.get("calls")
            if isinstance(calls, list) and len(calls) > keep:
                process.setdefault("calls_total", len(calls))
                process["calls"] = calls[:keep]
                process["calls_truncated"] = True
        if len(json.dumps(report, separators=(",", ":"))) <= limit:
            break
    report["report_truncated"] = {
        "reason": f"the report was {size} bytes, over the {limit}-byte limit for the stored copy",
        "original_bytes": size,
        "calls_kept_per_process": keep,
        "complete_report": "CAPE's own storage for the task",
    }
    return report


def netgw_call(args: list[str], job: str, timeout: int = 600) -> subprocess.CompletedProcess:
    """Runs netgw.py as a transient root unit, outside this worker's read-only sandbox.

    systemd-run's --pipe cannot hand this unit's stdio to PID 1 ("Remote peer
    disconnected", reproduced under the same ProtectSystem/PrivateTmp settings), so
    the unit writes its output to a log next to the run's artifacts and the
    caller reads the tail from there."""
    script = 'mkdir -p "$NETGW_LOGDIR" && exec /usr/bin/python3 -I "$0" "$@" >"$NETGW_LOGDIR/$NETGW_JOB.log" 2>&1'
    return subprocess.run(
        [
            "systemd-run",
            "--quiet",
            "--wait",
            "--collect",
            "--property=TimeoutStartSec=900",
            f"--setenv=NETGW_LOGDIR={NETGW_RUNS}",
            f"--setenv=NETGW_JOB={job}",
            "/bin/sh",
            "-c",
            script,
            NETGW,
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def live_unit_name(job: str) -> str:
    return "apiary-live-" + re.sub(r"[^A-Za-z0-9_-]", "-", job)[:80]


def live_feeds(task_id: int, run_dir: Path, ids_eve: str = "") -> dict:
    """#4370: the running task's live sources, all on this host: CAPE's own
    capture (its tcpdump writes it with -U), the monitor's per-process logs and
    files.json, the Suricata pass's eve.json, the action log, the domain's
    CPU and memory."""
    task = CAPE_ANALYSES / str(task_id)
    feeds = {
        "pcap": str(task / "dump.pcap"),
        "cape_logs": str(task / "logs"),
        "cape_files": str(task / "files.json"),
        "actions": str(run_dir / "actions.jsonl"),
        "stats_domain": CAPE_DOMAIN,
        "guest_net": CAPE_GUEST_IP.rsplit(".", 1)[0] + ".",
    }
    if ids_eve:
        feeds["eve"] = ids_eve
    return feeds


def live_start(
    plan: RunPlan,
    sha: str,
    job: str,
    task_id: int | None = None,
    run_dir: Path | None = None,
    ids_eve: str = "",
) -> str:
    """Starts the task's live view + recording unit; returns its name, or "" when
    it could not start (the analysis goes on without it). #4370: with the task
    id, the live feed (behaviour, network, threats) and the control session."""
    unit = live_unit_name(job)
    args = [
        "--route",
        "cape",
        "--domain",
        CAPE_DOMAIN,
        "--job",
        job,
        "--out",
        str(RESULTS_DIR / f"{sha}.screen.webm"),
        "--max-seconds",
        str(int(plan.timeout) + 300),
        "--interactive",
        "1" if plan.live_interactive else "0",
    ]
    if plan.run_id and task_id is not None and run_dir is not None:
        # The run directory is made by the root unit (this worker's view of it is read-only).
        args += [
            "--feeds-json",
            json.dumps(live_feeds(task_id, run_dir, ids_eve)),
            "--control-mode",
            plan.control_mode,
            "--duration",
            str(int(plan.timeout)),
            "--idle-fallback",
            str(plan.idle_fallback),
            "--actions",
            str(run_dir / "actions.jsonl"),
        ]
    if plan.run_id:
        args += ["--run-id", plan.run_id]
    if plan.recording_expires_at:
        args += ["--expires-at", plan.recording_expires_at]
    script = 'mkdir -p "$NETGW_LOGDIR" && exec /usr/bin/python3 -I "$0" "$@" >"$NETGW_LOGDIR/$LIVE_JOB.live.log" 2>&1'
    done = subprocess.run(
        # A transient unit runs as initrc_t, from which virsh transitions to
        # virsh_t, which may not write the recorder's frames: every screenshot
        # failed with "cannot create file". The same context as the other
        # sandbox worker services instead.
        [
            "systemd-run",
            "--quiet",
            "--collect",
            f"--unit={unit}",
            "--property=TimeoutStopSec=420",  # the recording and the replay (#4429)
            "--property=SELinuxContext=system_u:system_r:unconfined_service_t:s0",
            f"--setenv=NETGW_LOGDIR={NETGW_RUNS}",
            f"--setenv=LIVE_JOB={job}",
            "/bin/sh",
            "-c",
            script,
            LIVE_SESSION,
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if done.returncode != 0:
        log(f"  [!] live view unit did not start: {(done.stderr or done.stdout).strip()[:200]}")
        return ""
    log(
        f"  [+] live view + recording unit {unit} started (run {plan.run_id or 'none'}, control {plan.live_interactive})"
    )
    return unit


def collect_replay(job: str) -> dict | None:
    """#4429: the replay the live unit recorded when the task ended
    (<job>.feed.jsonl and <job>.stream-<conn>.jsonl beside the recording): the
    backend may read them, and their facts go into the result as `replay`."""
    meta = RESULTS_DIR / f"{job}.replay.meta"
    try:
        if meta.is_symlink():
            return None
        facts = json.loads(meta.read_text()[:65536])
    except (OSError, ValueError):
        return None
    finally:
        meta.unlink(missing_ok=True)
    if not isinstance(facts, dict):
        return None
    for path in [RESULTS_DIR / f"{job}.feed.jsonl", *RESULTS_DIR.glob(f"{job}.stream-*.jsonl")]:
        if path.is_file() and not path.is_symlink():
            path.chmod(0o600)
            grant_backend(path, f"u:{BACKEND_UID}:r,mask::r")
    return facts


def live_stop(unit: str, sha: str) -> dict | None:
    """Stops the unit (the recording is finished on SIGTERM) and returns the
    recording's facts for the result, or None."""
    subprocess.run(
        ["systemctl", "stop", unit], capture_output=True, text=True, timeout=480, check=False
    )
    meta = RESULTS_DIR / f"{sha}.screen.meta"
    video = RESULTS_DIR / f"{sha}.screen.webm"
    try:
        facts = json.loads(meta.read_text()[:65536])
    except (OSError, ValueError):
        return None
    if not isinstance(facts, dict) or not video.is_file():
        return None
    for path in (video, meta):
        path.chmod(0o600)
        grant_backend(path, f"u:{BACKEND_UID}:r,mask::r")
    keep = (
        "bytes",
        "frames",
        "fps",
        "seconds",
        "max_bytes",
        "truncated",
        "stopped_by",
        "content_type",
        "expires_at",
        "started_at",
        "run_id",
    )
    out = {key: facts.get(key) for key in keep}
    out["file"] = video.name
    return out


def netgw_log_tail(job: str, lines: int = 3) -> str:
    try:
        text = (NETGW_RUNS / f"{job}.log").read_text(errors="replace")
    except OSError:
        return ""
    return "; ".join(text.strip().splitlines()[-lines:])


def netgw_up(plan: RunPlan, sha: str, job: str, run_dir: Path) -> None:
    """Starts the mode's gateway for one analysis. Fails closed: when the gate or the
    gateway does not come up the analysis does not start."""
    cap = int(plan.timeout) + 300
    args = [
        "up",
        "cape",
        "--mode",
        plan.network_mode,
        "--job",
        job,
        "--result-dir",
        str(run_dir),
        "--cap-seconds",
        str(cap),
    ]
    if plan.tls_intercept:
        args.append("--tls-intercept")
    if plan.network_mode == "tor":
        args += ["--tor-country", plan.tor_exit_country]
    done = netgw_call(args, job, timeout=900)
    if done.returncode != 0:
        tail = netgw_log_tail(job) or "; ".join(
            (done.stdout + done.stderr).strip().splitlines()[-3:]
        )
        raise CapeError(f"the {plan.network_mode} network gateway did not start: {tail[:300]}")
    log(f"  [+] {plan.network_mode} gateway up for {job}")


def netgw_down(job: str, run_dir: Path) -> None:
    done = netgw_call(["down", "cape", "--result-dir", str(run_dir)], f"{job}-down", timeout=300)
    if done.returncode != 0:
        log(
            f"  [!] gateway teardown for {job} returned {done.returncode}: {(netgw_log_tail(f'{job}-down') or done.stderr or done.stdout).strip()[:200]}"
        )
    else:
        log(f"  [+] gateway for {job} removed; the always-on INetSim is back")


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def collect_netgw(sha: str, plan: RunPlan, run_dir: Path, task_id: int) -> dict:
    """What the network mode produced, in the shape the run report reads (the same
    object the Linux sandbox export carries), plus the TLS key log and the
    capture as downloads next to the result."""
    base = run_dir / "netgw"
    verdict = read_json(base / "egress-verdict.json")
    counters = read_json(base / "guard-counters.json")
    out: dict = {
        "mode": plan.network_mode,
        "tls_intercept": plan.tls_intercept,
        "tor_exit_country": plan.tor_exit_country,
        "egress": {"verdict": "", "summary": {}},
        "guard": {},
        "mitm": None,
    }
    if verdict:
        out["egress"]["summary"] = {
            k: verdict.get(k)
            for k in (
                "packets",
                "expectation",
                "destinations",
                "top_destinations",
                "tcp_dst_ports",
                "unmatched",
                "tor_relays_contacted",
            )
            if k in verdict
        }
        out["egress"]["verdict"] = (
            f"matches the {plan.network_mode} mode: {verdict.get('packets', 0)} packets, {verdict.get('destinations', 0)} destinations"
            if verdict.get("match")
            else "VIOLATION: " + "; ".join(verdict.get("reasons", [])[:4])
        )
    elif plan.network_mode == "isolated":
        out["egress"]["verdict"] = "no egress: the isolated mode has no route out"
    if counters:
        out["guard"] = {
            "gateway_drops": counters.get("gateway_drops", {}),
            "host_guard_drops": counters.get("host_guard_drops", {}),
            "killed": bool(counters.get("killed")),
        }
    flows_file = base / "mitm" / "flows.jsonl"
    keys = base / "mitm" / "sslkeys.log"
    if flows_file.exists():
        flows: list = []
        total = 0
        for line in flows_file.read_bytes()[:8_000_000].decode("utf-8", "replace").splitlines():
            try:
                flow = json.loads(line)
            except ValueError:
                continue
            total += 1
            if len(flows) >= MAX_MITM_FLOWS:
                continue
            for key in ("request_body", "response_body"):
                body = flow.get(key)
                if isinstance(body, dict) and len(body.get("preview_b64", "")) > MAX_PREVIEW_B64:
                    body["preview_b64"] = body["preview_b64"][:MAX_PREVIEW_B64]
                    body["truncated"] = True
            flows.append(flow)
        have_keys = keys.exists() and keys.stat().st_size > 0
        out["mitm"] = {
            "flow_count": total,
            "flows": flows,
            "ssl_keys": {"file": f"{sha}.sslkeys.log", "bytes": keys.stat().st_size}
            if have_keys
            else None,
        }
        if have_keys and keys.stat().st_size <= 16 * 1024 * 1024:
            target = RESULTS_DIR / f"{sha}.sslkeys.log"
            shutil.copyfile(keys, target)
            target.chmod(0o600)
            grant_backend(target, f"u:{BACKEND_UID}:r,mask::r")
            # The key log is only useful next to the capture it decrypts.
            pcap = CAPE_ANALYSES / str(task_id) / "dump.pcap"
            if pcap.is_file() and pcap.stat().st_size <= 64 * 1024 * 1024:
                host_pcap = RESULTS_DIR / f"{sha}.host.pcap"
                shutil.copyfile(pcap, host_pcap)
                host_pcap.chmod(0o600)
                grant_backend(host_pcap, f"u:{BACKEND_UID}:r,mask::r")
    return out


def ids_unit_name(job: str) -> str:
    return "apiary-ids-" + re.sub(r"[^A-Za-z0-9_-]", "-", job)[:80]


def ids_follow_start(task_id: int, job: str, timeout: int) -> str:
    """#4370: Suricata follows CAPE's capture while the task runs (the live Threats
    feed); stopped after the analysis, the same pass is the report's record (it
    falls back to one offline pass itself when the live one failed). Returns the
    eve.json path, or "" when it could not start (the offline pass runs instead)."""
    if not Path(IDS_PY).is_file():
        return ""
    out = NETGW_RUNS / job / "ids"
    pcap = CAPE_ANALYSES / str(task_id) / "dump.pcap"
    script = 'mkdir -p "$IDS_LOGDIR" && exec /usr/bin/python3 -I "$0" "$@" >"$IDS_LOGDIR/$IDS_JOB.ids.log" 2>&1'
    try:
        done = subprocess.run(
            [
                "systemd-run",
                "--quiet",
                "--collect",
                f"--unit={ids_unit_name(job)}",
                "--property=TimeoutStopSec=1800",
                f"--setenv=IDS_LOGDIR={NETGW_RUNS}",
                f"--setenv=IDS_JOB={job}",
                "/bin/sh",
                "-c",
                script,
                IDS_PY,
                "follow",
                "--pcap",
                str(pcap),
                "--out",
                str(out),
                "--home-net",
                CAPE_GUEST_IP,
                "--name",
                job,
                "--route",
                "cape",
                "--max-seconds",
                str(int(timeout) + ANALYSIS_TIMEOUT),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(f"  [!] Suricata live pass for task {task_id} did not start: {exc}")
        return ""
    if done.returncode != 0:
        log(
            f"  [!] Suricata live pass for task {task_id} did not start: {(done.stderr or done.stdout).strip()[:200]}"
        )
        return ""
    log(f"  [+] Suricata follows task {task_id}'s capture ({ids_unit_name(job)})")
    return str(out / "eve.json")


def ids_follow_finish(task_id: int, job: str) -> dict | None:
    """Stops the live pass (it reads the rest of the capture, finishes, writes its
    summary) and returns the task's Suricata record, or None."""
    try:
        subprocess.run(
            ["systemctl", "stop", ids_unit_name(job)],
            capture_output=True,
            text=True,
            timeout=1900,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(f"  [!] stopping the Suricata pass of task {task_id} failed: {exc}")
    try:
        record = json.loads(
            (NETGW_RUNS / job / "ids" / "summary.json").read_text()[: 16 * 1024 * 1024]
        )
    except (OSError, ValueError):
        log(
            f"  [!] the Suricata pass over task {task_id} wrote no summary (see {NETGW_RUNS / (job + '.ids.log')})"
        )
        return None
    if not isinstance(record, dict):
        return None
    log(
        f"  [+] Suricata over task {task_id}: {record.get('status')} ({record.get('mode')}), {record.get('alerts_total', 0)} alert(s), "
        f"ruleset {(record.get('ruleset') or {}).get('version', 'none')}"
    )
    return record


def read_actions(path: Path, limit: int = 500) -> list:
    """#4370: the task's action log (live_control.py): who drove, take/hand-back,
    idle fallback, refusals; only known fields kept."""
    out: list = []
    try:
        data = path.read_bytes()[: 4 * 1024 * 1024]
    except OSError:
        return out
    for line in data.decode("utf-8", "replace").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and isinstance(entry.get("action"), str):
            out.append(
                {k: entry[k] for k in ("seq", "t", "actor", "by", "action", "detail") if k in entry}
            )
        if len(out) >= limit:
            break
    return out


def ids_offline(task_id: int, job: str) -> dict | None:
    """#4369: the task's Suricata record (engine, ruleset release, every alert),
    from one pass over CAPE's capture once the analysis is done; None when the
    IDS or the capture is not there. Never fails the analysis."""
    pcap = CAPE_ANALYSES / str(task_id) / "dump.pcap"
    if not Path(IDS_PY).is_file() or not pcap.is_file():
        return None
    out = NETGW_RUNS / job / "ids"
    script = 'mkdir -p "$IDS_LOGDIR" && exec /usr/bin/python3 -I "$0" "$@" >"$IDS_LOGDIR/$IDS_JOB.ids.log" 2>&1'
    try:
        subprocess.run(
            [
                "systemd-run",
                "--quiet",
                "--wait",
                "--collect",
                "--property=TimeoutStartSec=1800",
                f"--setenv=IDS_LOGDIR={NETGW_RUNS}",
                f"--setenv=IDS_JOB={job}",
                "/bin/sh",
                "-c",
                script,
                IDS_PY,
                "offline",
                "--pcap",
                str(pcap),
                "--out",
                str(out),
                "--home-net",
                CAPE_GUEST_IP,
                "--name",
                job,
                "--route",
                "cape",
            ],
            capture_output=True,
            text=True,
            timeout=2000,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(f"  [!] Suricata pass over task {task_id} did not run: {exc}")
        return None
    try:
        record = json.loads((out / "summary.json").read_text()[: 16 * 1024 * 1024])
    except (OSError, ValueError):
        log(
            f"  [!] Suricata pass over task {task_id} wrote no summary (see {NETGW_RUNS / (job + '.ids.log')})"
        )
        return None
    if not isinstance(record, dict):
        return None
    log(
        f"  [+] Suricata over task {task_id}: {record.get('status')}, {record.get('alerts_total', 0)} alert(s), "
        f"ruleset {(record.get('ruleset') or {}).get('version', 'none')}"
    )
    return record


def analyse_one(
    client: CapeClient, sha: str, sample: Path, requested_at: str, plan: RunPlan | None = None
) -> dict:
    started_at = now()
    kvm_lock = acquire_kvm_lock()
    net_mode = plan.network_mode if plan is not None else "isolated"
    job = f"cape-{sha[:12]}-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}"
    run_dir = NETGW_RUNS / job
    gateway_up = False
    live_unit = ""
    recording = None
    replay = None
    ids_eve = ""
    task_id = None
    reported = False
    try:
        if net_mode == "isolated":
            fresh_inetsim()
        else:
            # #4102 phase 3: the mode's own gateway replaces the always-on INetSim.
            gateway_up = True
            netgw_up(plan, sha, job, run_dir)
        # Without a plan the call is the one it always was (no run options).
        task_id = client.submit(sample, plan) if plan is not None else client.submit(sample)
        log(f"  [+] {sha}: submitted as CAPE task {task_id} (route={ROUTE}, network={net_mode})")
        ids_eve = ids_follow_start(
            task_id, job, plan.timeout if plan is not None else CAPE_DEFAULT_TIMEOUT
        )
        if plan is not None and plan.live_video:
            live_unit = live_start(plan, sha, job, task_id, run_dir, ids_eve)
        state = client.wait(task_id)
        if live_unit:
            recording = live_stop(live_unit, sha)
            live_unit = ""
            replay = collect_replay(job)
        report = client.report(task_id)
        reported = True
    finally:
        if live_unit:
            recording = live_stop(live_unit, sha)
            replay = collect_replay(job)
        if ids_eve and task_id is not None and not reported:
            # The analysis failed: stop the live pass all the same.
            ids_follow_finish(task_id, job)
            ids_eve = ""
        if gateway_up:
            netgw_down(job, run_dir)
        if kvm_lock is not None:
            kvm_lock.close()  # releases the flock

    info = report.get("info") if isinstance(report, dict) else None
    signatures = report.get("signatures") if isinstance(report, dict) else None
    target = report.get("target") if isinstance(report, dict) else None
    result = {
        "version": RESULT_VERSION,
        "sha256": sha,
        "requested_at": requested_at,
        "started_at": started_at,
        "completed_at": now(),
        "exit_status": "ok",
        "task_id": task_id,
        "cape_status": state,
        "route": ROUTE,
        # CAPE keeps the score at the top of the report ("malscore"); the
        # info block carries none, so reading info.score left every run unscored.
        "score": report.get("malscore")
        if isinstance(report, dict) and report.get("malscore") is not None
        else ((info or {}).get("score") if isinstance(info, dict) else None),
        "category": (target or {}).get("category") if isinstance(target, dict) else None,
        "signatures": [
            {
                "name": s.get("name", ""),
                "description": s.get("description", ""),
                "severity": s.get("severity"),
            }
            for s in (signatures or [])
            if isinstance(s, dict)
        ]
        if isinstance(signatures, list)
        else [],
        # The rest of CAPE's report (behavior, network, dropped files, ...)
        # is large and CAPE-version-dependent; kept as-is under "report"
        # rather than re-shaped here, the way ghidra-worker.py's own result
        # normalises three different upstream envelope shapes into one only
        # where the dashboard actually reads specific fields out of it.
        # dashboard/cape.go picks out what it needs from this.
        "report": bound_report(report) if isinstance(report, dict) else {},
    }
    ids = ids_follow_finish(task_id, job) if ids_eve else ids_offline(task_id, job)
    if ids is not None:
        result["ids"] = ids
    if plan is not None:
        # #4370: who drove the guest and what the analyst did (the report's Actions).
        result["control_mode"] = plan.control_mode
        if plan.requested.get("automation_profile"):
            result["automation_profile"] = plan.requested.get("automation_profile")
        actions = read_actions(run_dir / "actions.jsonl")
        if actions:
            result["actions"] = actions
        # #4102: what was asked and what CAPE was actually sent, so the run
        # record shows the options took effect (or did not).
        result["run_options"] = plan.describe()
        # #4102 phase 3: the network mode, its egress verdict, the guard counters
        # and (when TLS was intercepted) the decoded HTTP flows.
        result["netgw"] = collect_netgw(sha, plan, run_dir, task_id)
        if recording:
            result["recording"] = recording
        if replay:
            result["replay"] = replay
    return result


BACKEND_UID = 65534  # the dashboard backend (image USER nobody)


def grant_backend(path: Path, spec: str) -> None:
    """Re-apply the dashboard backend's ACL grant after a chmod (#4049).

    chmod on an entry that carries an ACL recomputes the ACL mask from the
    group bits, so chmod 0700 silently turns the backend's entry into "no
    effect": it then cannot create requests or read results ("Permission
    denied" from the workbench, results never reconcile). Same trap and same
    fix as ghidra-worker.py (_reassert_dir_perms, _grant_backend_read), so the
    grant has to be re-applied straight after every chmod. Best effort: without
    setfacl the spool degrades to owner-only and the backend shows it stale.
    """
    try:
        subprocess.run(
            ["setfacl", "-m", spec, str(path)], check=False, capture_output=True, timeout=10
        )
    except (OSError, subprocess.SubprocessError):
        pass


def write_result(sha: str, result: dict) -> None:
    """Atomic write: a reader must never see a half-written result.

    Same convention as ghidra-worker.py's write_result() -- write beside the
    final name and rename, which is atomic within one filesystem.
    """
    final = RESULTS_DIR / f"{sha}_cape.json"
    tmp = final.with_suffix(f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(result, indent=2))
    tmp.chmod(0o600)
    tmp.rename(final)
    grant_backend(final, f"u:{BACKEND_UID}:r,mask::r")


def failure_result(sha: str, requested_at: str, error: str) -> dict:
    """The error-result envelope every failure path writes (#2246).

    One constructor so the legible-failure taxonomy cannot drift between the
    anticipated-CapeError path, the unexpected-exception catch-all, and the
    stranded-claim sweep: all three produce this exact shape, only "error"
    differs. Field set matches what drain()'s except block wrote before
    #2246; a dashboard reading exit_status/error keeps working unchanged.
    """
    return {
        "version": RESULT_VERSION,
        "sha256": sha,
        "requested_at": requested_at,
        "started_at": now(),
        "completed_at": now(),
        "exit_status": "error",
        "error": error,
        "task_id": None,
        "cape_status": None,
        "route": ROUTE,
        "score": None,
        "category": None,
        "signatures": [],
        "report": {},
    }


def sweep_stranded_claims(request_dir: Path) -> int:
    """Convert claims abandoned by dead drains into legible failures (#2246).

    Claim-before-work is deliberate (a crash must not replay the same sample
    forever) but it left no record behind: the crash-no-replay half of that
    discipline engaged while the recording half silently didn't. This runs at
    every drain start -- including an otherwise-empty queue and an unreachable
    CAPE, since recovering stale claims needs neither -- and moves each stale
    claim to .failed with a synthetic interrupted-error result, exactly as if
    the worker had caught the death itself. The spool never hands a swept
    sample back (no *.request reappears), so the crash-no-replay contract is
    intact; what changes is that the queue un-jams itself and status.json's
    "running" count returns to 0 without manual rm.

    Staleness threshold is STALE_RUNNING_SECS (see its own comment for why
    2x ANALYSIS_TIMEOUT rather than one).
    """
    recovered = 0
    for claimed in sorted(request_dir.glob("*.request.running")):
        base = claimed.name[: -len(".running")]
        sha = base[: -len(".request")] if base.endswith(".request") else ""
        if not SHA256_RE.match(sha):
            # Not recognizable as a claim of ours (hand-created probe file?);
            # leave it alone rather than hide someone else's state.
            log(f"sweep skipping unrecognized running claim: {claimed.name}")
            continue
        try:
            age = time.time() - claimed.stat().st_mtime
            if age < STALE_RUNNING_SECS:
                continue
            requested_at = datetime.fromtimestamp(claimed.stat().st_mtime, UTC).isoformat(
                timespec="seconds"
            )
        except OSError:
            continue
        log(
            f"  [!] {sha}: stranded claim recovered "
            f"(no owner for {int(age)}s > {STALE_RUNNING_SECS}s)"
        )
        write_result(
            sha,
            failure_result(
                sha,
                requested_at,
                f"stranded .request.running claim swept after {int(age)}s with no "
                f"living drain (threshold {STALE_RUNNING_SECS}s); the owning worker "
                f"died before writing any result (#2246)",
            ),
        )
        claimed.rename(claimed.with_suffix(".failed"))
        recovered += 1
    if recovered:
        log(f"swept {recovered} stranded claim(s)")
    return recovered


def _docker_volume_mountpoint(volume: str) -> Path | None:
    try:
        out = subprocess.run(
            ["docker", "volume", "inspect", volume, "--format", "{{.Mountpoint}}"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        ).stdout.strip()
    except (subprocess.SubprocessError, OSError):
        return None
    return Path(out) if out.startswith("/") else None


def _payload_roots() -> list[Path]:
    """Raw capture directories (Cowrie downloads, Dionaea binaries, generated
    script payloads), skipping any that are absent or unreadable."""
    # #4222: operator-uploaded samples (the backend's /uploads/samples).
    candidates = [
        COWRIE_DOWNLOADS_DIR,
        Path(os.environ.get("CAPE_UPLOAD_DIR", "/var/lib/apiary-uploads/samples")),
    ]
    dionaea = _docker_volume_mountpoint(DIONAEA_VOLUME)
    if dionaea is not None:
        candidates.append(dionaea / "binaries")
    state = _docker_volume_mountpoint(DASHBOARD_STATE_VOLUME)
    if state is not None:
        candidates.append(state / "script-payloads")
    roots = []
    for root in candidates:
        try:
            if root.is_dir():
                roots.append(root)
        except OSError:
            pass
    return roots


def _sha256_of(path: Path) -> str | None:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def resolve_sample(sha: str) -> Path | None:
    """The sample for `sha`: SAMPLES_DIR/<sha> if staged there, else a capture
    whose content hashes to `sha` (a file named after the hash first, then
    every file, for captures not named by SHA-256). Content is verified for
    every capture-root hit, so a misnamed file is never detonated as
    something it is not. Nothing is copied: CAPE uploads the bytes itself."""
    direct = SAMPLES_DIR / sha
    if direct.is_file():
        return direct
    roots = _payload_roots()
    for root in roots:
        candidate = root / sha
        if candidate.is_file() and _sha256_of(candidate) == sha:
            return candidate
    for root in roots:
        try:
            entries = list(root.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.is_file() and _sha256_of(entry) == sha:
                return entry
    return None


def drain_cape_one(
    client: CapeClient,
    sha: str,
    sample: Path,
    claimed: Path,
    requested_at: str,
    plan: RunPlan | None = None,
) -> bool:
    """Analyse one sample and dispose of its claim. True when it completed.

    Both failure layers live here (#2246): the anticipated CapeError path
    (same shape it always wrote), then a deliberately blanket except for
    everything else -- json.JSONDecodeError from a proxy error page shipped
    with a JSON content type, MemoryError on a huge report body, OSError mid
    write. Before #2246 any of those escaped the loop, killed the process,
    and stranded the claim as eternal .request.running with no failure
    record; now they get the identical error-result envelope and the rest of
    the queue still drains. Blanket-catch-with-comment is repo precedent:
    ghidra-worker.py's generate_report does the same fail-soft move.
    """
    try:
        # Without a plan the call keeps its original shape (no run options).
        if plan is not None:
            result = analyse_one(client, sha, sample, requested_at, plan)
        else:
            result = analyse_one(client, sha, sample, requested_at)
        write_result(sha, result)
        claimed.unlink()
        log(f"  [+] {sha} done")
        return True
    except CapeError as e:
        log(f"  [!] {sha} failed: {e}")
        write_result(sha, failure_result(sha, requested_at, str(e)))
        claimed.rename(claimed.with_suffix(".failed"))
    except Exception as e:  # noqa: BLE001 -- see docstring: deliberate
        log(f"  [!] {sha} unexpected {type(e).__name__}; recorded, continuing")
        traceback.print_exc()
        write_result(sha, failure_result(sha, requested_at, f"unexpected {type(e).__name__}: {e}"))
        claimed.rename(claimed.with_suffix(".failed"))
    return False


def write_status() -> None:
    """Queue counts, shaped for a future loadCapeStatus() to read (#319
    follow-up) -- identical field names and glob conventions to
    ghidra-worker.py's own write_status(), so the dashboard side can reuse
    loadGhidraStatus()'s staleness/live-recheck logic almost verbatim rather
    than inventing a second shape for one more worker.
    """

    def count(pattern: str) -> int:
        return len(list(REQUEST_DIR.glob(pattern)))

    status = {
        "version": RESULT_VERSION,
        "updated_at": now(),
        "queued": count("*.request"),
        "running": count("*.request.running"),
        "failed": count("*.request.failed"),
        "done": len(list(RESULTS_DIR.glob("*_cape.json"))),
    }
    tmp = RESULTS_DIR / ".status.json.tmp"
    tmp.write_text(json.dumps(status, indent=2, sort_keys=True))
    os.replace(tmp, RESULTS_DIR / "status.json")


def drain() -> int:
    REQUEST_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(REQUEST_DIR, 0o700)
    grant_backend(REQUEST_DIR, f"u:{BACKEND_UID}:rwx,mask::rwx,d:u:{BACKEND_UID}:rwx,d:mask::rwx")
    os.chmod(RESULTS_DIR, 0o700)
    grant_backend(RESULTS_DIR, f"u:{BACKEND_UID}:rx,mask::rx,d:u:{BACKEND_UID}:rx,d:mask::rx")

    # #2246: recover claims stranded by dead drains before anything else.
    # Runs unconditionally -- an otherwise-empty queue and an unreachable
    # CAPE both still want their leftovers legible (see sweep's docstring).
    sweep_stranded_claims(REQUEST_DIR)

    pending = sorted(REQUEST_DIR.glob("*.request"))
    if not pending:
        # Matches ghidra-worker.py's own reasoning: an empty queue doesn't
        # need CAPE reachable at all, and status.json still needs writing so
        # a quiet honeypot doesn't read as a dead worker (#319 follow-up).
        write_status()
        return 0

    client = CapeClient(API_BASE, API_AUTH)
    if not client.ready():
        # Leave the spool untouched -- the path unit fires again on the next
        # change, same contract ghidra-worker.py's drain() holds itself to.
        log(f"CAPE API at {API_BASE} is not ready; leaving queue intact")
        write_status()
        return 1

    problem = isolation_problem()
    if problem:
        # Same contract as an unready CAPE: leave the spool intact.
        log(f"virbr-cape isolation is not in place, not submitting anything: {problem}")
        write_status()
        return 1

    processed = 0
    for request in pending:
        sha = request.name[: -len(".request")]

        if not SHA256_RE.match(sha):
            log(f"skipping malformed request: {request.name}")
            request.rename(request.with_suffix(".request.invalid"))
            continue

        sample = resolve_sample(sha)
        if sample is None:
            log(f"sample {sha} is not in {SAMPLES_DIR} or any capture root - dropping request")
            request.rename(request.with_suffix(".request.missing-sample"))
            continue

        try:
            requested_at = datetime.fromtimestamp(request.stat().st_mtime, UTC).isoformat(
                timespec="seconds"
            )
        except OSError:
            requested_at = now()

        # Claim before working. If the host dies mid-analysis the file is
        # already out of the spool, so the path unit will not hand the same
        # sample back on the next boot.
        claimed = request.with_suffix(".request.running")
        try:
            plan = RunPlan.from_request(request, sample)
        except CapeError as error:
            # A run option this worker refuses (an unknown network mode, say) is a
            # failed run with the reason, never a run with the options dropped.
            request.rename(claimed)
            log(f"  [!] {sha} refused: {error}")
            write_result(sha, failure_result(sha, requested_at, str(error)))
            claimed.rename(claimed.with_suffix(".failed"))
            write_status()
            continue
        request.rename(claimed)
        write_status()

        if drain_cape_one(client, sha, sample, claimed, requested_at, plan):
            processed += 1
        write_status()

    write_status()
    log(f"drained {processed} request(s)")
    return 0


# #318: NOT /bin/true, unlike ghidra-worker.py's own --selftest probe.
# Confirmed live, in order: (1) CAPE's platform autodetection
# (File.get_platform() in lib/cuckoo/common/objects.py) classifies an ELF
# as "linux", and this host has Linux binaries analysis disabled (no Linux
# CAPE guest exists, only win11-cape) -- a real /bin/true submission was
# rejected outright with "Linux binaries analysis isn't enabled". (2) a
# plain .txt fixture was rejected too, by demux.py's filename-based
# JUNK_EXTENSIONS anti-noise filter (.txt/.md/.yml/.yaml/.yar/.yara), before
# submission ever reached platform detection. .dat with the same plain
# content clears both -- see the fixture file's own header for the full
# reasoning.
ROUND_TRIP_PROBE = Path(__file__).resolve().parent / "fixtures" / "selftest-probe.dat"


def selftest_round_trip(client: CapeClient) -> int:
    """#318: exercise submit -> wait -> report against a live CAPE machine.

    Not run by default even when reachability checks pass (see selftest()
    below) -- this is a real VM detonation on shared infrastructure
    (ANALYSIS_TIMEOUT-bounded, up to 20 minutes; contends with win11-sandbox
    for the #320 shared KVM lock), not a cheap contract probe like
    ghidra-worker.py's own /bin/true check against a stateless container.
    Confirmed live (2026-08-08) against this host's actual api.conf: the
    three endpoints this depends on -- [filecreate]/[taskstatus]/
    [taskreport] -- are enabled by default, unlike [cuckoostatus] (see
    CapeClient.ready()'s own docstring).
    """
    if not ROUND_TRIP_PROBE.is_file():
        print(f"\n{ROUND_TRIP_PROBE} not present - skipping the round trip")
        return 0
    print(f"\nround trip on {ROUND_TRIP_PROBE} (route={ROUTE}) ...")
    print(f"  budget: up to {ANALYSIS_TIMEOUT}s, polling every {POLL_INTERVAL}s")
    try:
        task_id = client.submit(ROUND_TRIP_PROBE)
        print(f"  task_id        : {task_id}")
        state = client.wait(task_id)
        print(f"  final state    : {state}")
        report = client.report(task_id)
    except CapeError as e:
        print(f"  FAILED: {e}")
        print(
            "  The endpoint contract has probably changed, or the "
            "win11-cape machine is not correctly registered. Compare "
            "against /opt/CAPEv2/web/apiv2/views.py, which is the "
            "authority on this host."
        )
        return 1
    info = report.get("info") if isinstance(report, dict) else None
    target = report.get("target") if isinstance(report, dict) else None
    signatures = report.get("signatures") if isinstance(report, dict) else None
    print(f"  score          : {(info or {}).get('score') if isinstance(info, dict) else None}")
    print(
        f"  category       : {(target or {}).get('category') if isinstance(target, dict) else None}"
    )
    print(f"  signatures     : {len(signatures) if isinstance(signatures, list) else 0}")
    if not isinstance(report, dict) or not report:
        print("  FAILED: report was empty - the contract is broken")
        return 1
    print("\nround trip OK")
    return 0


def selftest() -> int:
    """Check reachability, then offer the #318 round trip.

    The round trip itself is gated behind --round-trip (see
    selftest_round_trip()'s own docstring for why) -- plain --selftest stays
    a cheap, always-safe check, same contract every other worker's
    --selftest in this repo holds itself to.
    """
    client = CapeClient(API_BASE, API_AUTH)
    ok = client.ready()
    print(f"API_BASE      : {API_BASE}")
    print(f"/apiv2/cuckoo/status/ : {'OK' if ok else 'UNREACHABLE'}")
    print(f"REQUEST_DIR   : {REQUEST_DIR} (exists={REQUEST_DIR.is_dir()})")
    print(f"RESULTS_DIR   : {RESULTS_DIR} (exists={RESULTS_DIR.is_dir()})")
    print(f"SAMPLES_DIR   : {SAMPLES_DIR} (exists={SAMPLES_DIR.is_dir()})")
    print(f"ROUTE         : {ROUTE}")
    print(f"KVM_SHARED_LOCK: {KVM_SHARED_LOCK or '(disabled)'}")
    if not ok:
        print(
            "\nCAPE is not reachable. Bring up the host stack first -- see "
            "docs/sandbox/cape/IMPLEMENTATION_PLAN.md."
        )
        return 1
    if "--round-trip" not in sys.argv:
        print(
            "\nreachability OK. Pass --selftest --round-trip for a real "
            "submit/wait/report cycle against a live win11-cape "
            "detonation (takes real minutes, see selftest_round_trip()'s "
            "own docstring)."
        )
        return 0
    return selftest_round_trip(client)


# #4459: how long a trigger waits for a drain that is still running, and how
# long a drain that could not consume its queue (CAPE not ready) pauses before it
# ends. The pause keeps PathExistsGlob from restarting the unit in a hot loop.
LOCK_WAIT_SECS = float(os.environ.get("CAPE_LOCK_WAIT_SECS", "60"))
RETRY_PAUSE_SECS = float(os.environ.get("CAPE_RETRY_PAUSE_SECS", "60"))
MAX_RESCANS = 50


def acquire_lock(handle, wait_secs: float) -> bool:
    """flock with a bounded wait (flock(1) -w has no Python counterpart)."""
    deadline = time.monotonic() + wait_secs
    while True:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(min(1.0, max(0.05, deadline - time.monotonic())))


def drain_until_quiet() -> int:
    """#4459: drain, then list the spool again for requests written meanwhile.

    A drain lists the queue once, so a request that landed during a long run
    found the lock held, and its trigger ended without anyone picking it up. A
    pass that could not consume the queue pauses before ending, so the path
    unit retries about once per RETRY_PAUSE_SECS instead of in a hot loop.
    """
    code = drain()
    rescans = 0
    while code == 0 and rescans < MAX_RESCANS and any(REQUEST_DIR.glob("*.request")):
        rescans += 1
        code = drain()
    if code != 0 and any(REQUEST_DIR.glob("*.request")):
        time.sleep(RETRY_PAUSE_SECS)
    return code


# #4172: under CI (CI=true) a worker never runs on a live path: a test or a job
# that left a default in place would work against production.
LIVE_PATH = re.compile(
    r"^((/opt/stacks/apiary|/var/dockge|/mnt/usb-recovery|/etc/apiary|/var/lib/apiary|/var/lib/apiary-uploads)(/|$)|/var/lib/honeypot|/etc/honeypot|/run/honeypot|/run/lock/honeypot|/(ghidra|cape|windows-sandbox)-(requests|results))"
)


def refuse_live_paths(*paths: object) -> None:
    if os.environ.get("CI") != "true" or os.environ.get("APIARY_ALLOW_LIVE_PATHS") == "1":
        return
    live = [str(p) for p in paths if p and LIVE_PATH.match(os.path.normpath(str(p)))]
    if live:
        raise SystemExit(f"refusing live paths under CI=true (#4172): {', '.join(live)}")


def main() -> int:
    if "--selftest" in sys.argv:
        return selftest()

    refuse_live_paths(REQUEST_DIR, RESULTS_DIR, SAMPLES_DIR, LOCK_FILE)

    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    lock = open(LOCK_FILE, "w")
    if not acquire_lock(lock, LOCK_WAIT_SECS):
        # #4459: the queue stays; honeypot-cape-worker.path uses PathExistsGlob,
        # so systemd starts this worker again as soon as this run ends.
        log(f"worker lock busy for {LOCK_WAIT_SECS}s; leaving the queue for the next trigger")
        return 0
    return drain_until_quiet()


if __name__ == "__main__":
    sys.exit(main())
