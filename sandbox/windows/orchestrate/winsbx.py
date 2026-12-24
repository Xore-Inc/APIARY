#!/usr/bin/env python3
"""winsbx.py: the run-option, network-mode and evidence layer of the Windows
sandbox runner (#4227, #4048, #4051, #3980, #4182).

run_sample.py keeps the detonation sequence (#490: offline staging, boot,
self-shutdown, offline collection). This module adds what a run needs on top:

  * the request's run options, re-validated on the host (the backend already
    normalized them; the host never trusts the spool);
  * the guest image (win11 / win10 / server2025) -> libvirt domain + golden;
  * the network mode through netgw.py (profile `windows`): isolated is the
    long-running INetSim of honeypot-windows-gateway.service, every other mode
    is a per-run gateway with the same fail-closed gate and host egress guard
    as the Linux sandbox and CAPE;
  * the host-side capture of the sandbox subnet on every interface and its
    egress summary (an off-bridge packet is egress);
  * screenshots taken by the host (`virsh screenshot`), a contact sheet PNG and
    a zip of the frames;
  * the process tree, files and registry changes from the guest's Sysmon log
    (exported by the in-guest orchestrator as JSON lines);
  * a copy of the guest's Logs directory that never follows a symlink and
    never copies anything but regular files (#3980).

Stdlib only. Everything read from the guest is untrusted: sizes are capped,
only JSON is parsed, names are sanitised.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
import zlib
from datetime import UTC, datetime
from pathlib import Path

LIBEXEC = Path(os.environ.get("SANDBOX_LIBEXEC", "/usr/local/libexec/honeypot-sandbox"))
NETGW_PY = Path(os.environ.get("NETGW_PY", str(LIBEXEC / "netgw.py")))
NETGW_WAIT_BUSY_SECONDS = 600
EGRESS_SUMMARY = Path(os.environ.get("EGRESS_SUMMARY", str(LIBEXEC / "egress-summary.py")))
# #4369: Suricata over the guest tap's capture (sandbox/ids, install-run-targets.sh).
IDS_PY = Path(os.environ.get("SANDBOX_IDS_PY", str(LIBEXEC / "ids" / "sbx_ids.py")))
GUEST_IP = "10.10.10.2"
GOLDEN_DIR = Path(os.environ.get("WINDOWS_GOLDEN_DIR", "/var/dockge/sandbox/golden-images"))
VMS_DIR = Path(os.environ.get("WINDOWS_VMS_DIR", "/var/dockge/sandbox/vms"))
GATEWAY_SERVICE = "honeypot-windows-gateway.service"
BRIDGE = "virbr-sandbox"
SUBNET = "10.10.10.0/24"
NETGW_PROFILE = "windows"

# guest_image -> (libvirt domain, golden image file). One MAC, one guest at a time.
IMAGES = {
    "win11": ("win11-sandbox", "win11-sandbox.qcow2"),
    "win10": ("win10-sandbox", "win10-sandbox.qcow2"),
    "server2025": ("server2025-sandbox", "server2025-sandbox.qcow2"),
}
DEFAULT_IMAGE = "win11"

START_LOCATIONS = ("downloads", "desktop", "user_home", "appdata", "temp", "windows", "root")
NETWORK_MODES = ("isolated", "fakenet", "mitm", "tor", "guarded", "proxy")
REAL_NET_MODES = ("tor", "guarded", "proxy")
TOR_COUNTRIES = (
    "any",
    "at",
    "ca",
    "ch",
    "cz",
    "de",
    "es",
    "fi",
    "fr",
    "gb",
    "ie",
    "is",
    "it",
    "nl",
    "no",
    "pl",
    "ro",
    "se",
    "us",
)
MIN_SECONDS, HARD_MAX_SECONDS = 30, 900
MAX_COMMAND_LINE = 512

MAX_LOG_FILE = 64 * 1024 * 1024  # one guest log file
MAX_LOG_TOTAL = 512 * 1024 * 1024  # the whole Logs directory
MAX_LOG_FILES = 2000
MAX_SYSMON_LINE = 64 * 1024
MAX_SYSMON_EXPORT = (
    1024 * 1024 * 1024
)  # sysmon-events.jsonl / sysmon.evtx of a full-capture run (#4370)
SYSMON_LOG_FILES = ("sysmon.evtx", "sysmon-events.jsonl")
MAX_LIST = 500

# Extensions by detected type, for change_extension / hide_source.
EXT_BY_KIND = {
    "pe-exe": ".exe",
    "pe-dll": ".dll",
    "msi": ".msi",
    "powershell": ".ps1",
    "javascript": ".js",
    "vbscript": ".vbs",
    "batch": ".bat",
    "hta": ".hta",
    "lnk": ".lnk",
    "doc": ".doc",
    "docx": ".docx",
    "xls": ".xls",
    "xlsx": ".xlsx",
    "pdf": ".pdf",
    "rtf": ".rtf",
    "zip": ".zip",
}


class RunOptionError(ValueError):
    pass


# #4338: manual/hybrid control and automation profiles.
CONTROL_MODES = ("automatic", "manual", "hybrid")
BOOT_ALLOWANCE_SECONDS = 90  # boot, logon and the orchestrator's setup before the session clock
MAX_EXTEND_SECONDS = 600
URL_SETTLE_SECONDS = 25  # a URL run's launcher closes the browser after the stop key
AUTOMATION_BOOLS = (
    "click_dialogs",
    "move_mouse",
    "scroll",
    "type_text",
    "open_documents",
    "enable_macros",
    "reboot",
)
GUEST_ORCHESTRATOR = Path(__file__).resolve().parent / "guest-orchestrator.ps1"

# #4370: the live telemetry channel. The collector's source is staged with the
# job and compiled in the guest; its executable gets an unremarkable name. COM1
# is the domain's 16550 UART, whose output QEMU binds to TELEMETRY_SOCKET on
# this host (render-domain.py renders the same path).
GUEST_TELEMETRY = Path(__file__).resolve().parent / "guest-telemetry.cs"
TELEMETRY_EXE = "C:\\ProgramData\\Microsoft\\DeviceSync\\devsyncsvc.exe"
TELEMETRY_PORT = "COM1"
TELEMETRY_SOCKET = "/var/lib/libvirt/qemu/apiary-telemetry-{name}.sock"
REBOOT_ALLOWANCE_SECONDS = 120  # shutdown, boot and logon of the automation's reboot
# #4370 (full capture, 2026-12-05): the run's Sysmon configuration, staged with
# the job and applied in the guest before the sample (golden images untouched).
SYSMON_CONFIG = Path(__file__).resolve().parent / "sysmon-full.xml"
SYSMON_CONFIG_GUEST = "C:\\Analysis\\sysmon-full.xml"
# Large enough that no run wraps the log (measured: see docs/sandbox/live-view.md).
SYSMON_LOG_MAX_BYTES = 1024 * 1024 * 1024
SYSMON_EXPORT_MAX = 2_000_000  # events in the end-of-run JSON export
# #4400: the guest image's benign background processes, measured from benign runs.
BASELINE_DIR = Path(__file__).resolve().parent / "baseline"


def normalize_automation(raw) -> dict | None:
    """The automation profile the backend embedded (run option `automation`),
    reduced to what the guest orchestrator reads, every value bounded."""
    if not raw:
        return None
    if not isinstance(raw, dict):
        raise RunOptionError("automation must be an object")
    out = {
        "name": re.sub(r"[^A-Za-z0-9 ._()-]", "", str(raw.get("name") or "profile"))[:80]
        or "profile",
        "id": re.sub(r"[^A-Za-z0-9:_-]", "", str(raw.get("id") or ""))[:80],
    }
    actions = raw.get("actions") if isinstance(raw.get("actions"), dict) else {}
    timing = raw.get("timing") if isinstance(raw.get("timing"), dict) else {}
    for key in AUTOMATION_BOOLS:
        out[key] = bool(actions.get(key))
    labels = actions.get("extra_labels") or []
    if not isinstance(labels, list) or len(labels) > 20:
        raise RunOptionError("extra_labels must be a list of at most 20 labels")
    out["extra_labels"] = [
        re.sub(r"[^\w .,!?&()>\'-]", "", str(x))[:40] for x in labels if str(x).strip()
    ]
    urls = actions.get("browse_urls") or []
    if not isinstance(urls, list) or len(urls) > 5:
        raise RunOptionError("browse_urls must be a list of at most 5 URLs")
    out["browse_urls"] = [check_url(str(u)) for u in urls]

    def bounded(key, default, low, high):
        value = int(timing.get(key) if timing.get(key) is not None else default)
        if not low <= value <= high:
            raise RunOptionError(f"{key} must be between {low} and {high}")
        return value

    out["start_delay_seconds"] = bounded("start_delay_seconds", 0, 0, 120)
    out["interval_min_ms"] = bounded("interval_min_ms", 800, 100, 30000)
    out["interval_max_ms"] = bounded("interval_max_ms", 2500, 200, 60000)
    if out["interval_max_ms"] <= out["interval_min_ms"]:
        raise RunOptionError("interval_max_ms must be above interval_min_ms")
    # #4370: the reboot action (once per run, Windows guests only).
    out["reboot_after_seconds"] = bounded("reboot_after_seconds", 60, 10, 600)
    return out


def telemetry_socket(domain: str) -> Path:
    return Path(TELEMETRY_SOCKET.format(name=domain))


def domain_has_telemetry(domain_xml: str, domain: str) -> bool:
    """True when the defined domain binds COM1 to this host's telemetry socket
    (a domain defined before #4370 has no serial port: the run goes on without
    the live channel and says so)."""
    path = TELEMETRY_SOCKET.format(name=domain)
    return bool(
        re.search(
            r"<serial type=['\"]unix['\"]>\s*<source mode=['\"]bind['\"] path=['\"]"
            + re.escape(path)
            + r"['\"]",
            domain_xml,
        )
    )


def log(msg: str) -> None:
    print(f"{datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')} winsbx {msg}", flush=True)


# --- run options -----------------------------------------------------------------------------


def split_command_line(line: str) -> list[str]:
    """The backend's split (run_options.rs split_command_line): whitespace
    separates, single or double quotes group, backslashes refused."""
    if len(line) > MAX_COMMAND_LINE:
        raise RunOptionError(f"command line is longer than {MAX_COMMAND_LINE} characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in line):
        raise RunOptionError("command line may not contain control characters")
    if "\\" in line:
        raise RunOptionError("command line may not contain backslashes")
    args, cur, in_arg, quote = [], [], False, None
    for ch in line:
        if quote:
            if ch == quote:
                quote = None
            else:
                cur.append(ch)
        elif ch in ('"', "'"):
            quote, in_arg = ch, True
        elif ch.isspace():
            if in_arg:
                args.append("".join(cur))
                cur, in_arg = [], False
        else:
            cur.append(ch)
            in_arg = True
    if quote:
        raise RunOptionError("command line has an unclosed quote")
    if in_arg:
        args.append("".join(cur))
    return args


def parse_marker(text: str) -> dict:
    """The request marker body (backend marker_body): {} for an empty marker."""
    text = (text or "").strip()
    if not text:
        return {}
    try:
        body = json.loads(text)
    except ValueError as error:
        raise RunOptionError(f"request marker is not JSON: {error}") from error
    if not isinstance(body, dict):
        raise RunOptionError("request marker is not a JSON object")
    if body.get("version", 1) != 1:
        raise RunOptionError(f"request marker version {body.get('version')} is not supported")
    if body.get("route") not in (None, "windows-sandbox", "browser-check"):
        raise RunOptionError(
            f"request marker is for route {body.get('route')}, not windows-sandbox or browser-check"
        )
    options = body.get("options") or {}
    if not isinstance(options, dict):
        raise RunOptionError("request marker options are not an object")
    return options


def normalize_options(
    raw: dict, default_seconds: int = 120, max_seconds: int = 600, url_run: bool = False
) -> dict:
    """Host-side re-validation; returns the options the run applies. A URL run
    (#4221) takes a browser and none of the file-only options."""
    raw = dict(raw or {})
    max_seconds = max(MIN_SECONDS, min(int(max_seconds), HARD_MAX_SECONDS))
    duration = int(raw.get("duration_seconds") or default_seconds)
    if not MIN_SECONDS <= duration <= max_seconds:
        raise RunOptionError(f"duration_seconds must be between {MIN_SECONDS} and {max_seconds}")
    location = str(raw.get("start_location") or "downloads").strip()
    if location == "default":
        location = "downloads"
    if location not in START_LOCATIONS:
        raise RunOptionError(f"unknown start location {location}")
    elevate = bool(raw.get("elevate"))
    if location in ("windows", "root") and not elevate:
        raise RunOptionError(f"start location {location} needs elevate")
    image = str(raw.get("guest_image") or DEFAULT_IMAGE).strip()
    if image == "default":
        image = DEFAULT_IMAGE
    if image not in IMAGES:
        raise RunOptionError(f"unknown guest image {image}")
    mode = str(raw.get("network_mode") or "isolated").strip()
    if mode not in NETWORK_MODES:
        raise RunOptionError(f"unknown network mode {mode}")
    tls = bool(raw.get("tls_intercept"))
    if tls and mode != "guarded":
        raise RunOptionError("tls_intercept applies to the guarded mode only")
    country = str(raw.get("tor_exit_country") or "any").strip().lower()
    if country not in TOR_COUNTRIES:
        raise RunOptionError(f"unknown Tor exit country {country}")
    if mode != "tor" and country != "any":
        raise RunOptionError("tor_exit_country applies to the tor mode only")
    interactivity = str(raw.get("interactivity") or "automated").strip()
    if interactivity == "default":
        interactivity = "automated"
    if interactivity not in ("automated", "off", "live"):
        raise RunOptionError(f"unknown interactivity {interactivity}")
    # #4220: live video streams the guest screen to the run's owner or an admin
    # and records it; interactivity "live" hands mouse and keyboard to them.
    live_video = bool(raw.get("live_video"))
    if interactivity == "live" and not live_video:
        raise RunOptionError("interactivity live needs live_video")
    browser = str(raw.get("browser") or "none").strip()
    if url_run:
        if browser not in BROWSERS:
            raise RunOptionError(
                f"browser {browser} is not one this host starts ({', '.join(BROWSERS)})"
            )
        if (
            location != "downloads"
            or elevate
            or raw.get("command_line")
            or raw.get("change_extension")
            or raw.get("hide_source")
        ):
            raise RunOptionError(
                "a URL run takes no start location, elevation, command line or file name options"
            )
    elif browser != "none":
        raise RunOptionError("browser applies to URL runs only")
    for key in ("software_set", "locale"):
        if str(raw.get(key) or "default") != "default":
            raise RunOptionError(f"{key} is not supported on windows-sandbox")
    command_line = str(raw.get("command_line") or "").strip()
    argv = split_command_line(command_line) if command_line else []
    control_mode = str(raw.get("control_mode") or "automatic").strip()
    if control_mode not in CONTROL_MODES:
        raise RunOptionError(f"unknown control mode {control_mode}")
    if control_mode != "automatic" and interactivity != "live":
        raise RunOptionError(f"control mode {control_mode} needs live video with analyst control")
    extend_max = int(raw.get("extend_max_seconds") or 0) if control_mode != "automatic" else 0
    if not 0 <= extend_max <= min(MAX_EXTEND_SECONDS, HARD_MAX_SECONDS - duration):
        raise RunOptionError(
            f"extend_max_seconds must be between 0 and {min(MAX_EXTEND_SECONDS, HARD_MAX_SECONDS - duration)}"
        )
    idle = int(raw.get("idle_fallback_seconds") or 120)
    if not 30 <= idle <= 900:
        raise RunOptionError("idle_fallback_seconds must be between 30 and 900")
    automation = normalize_automation(raw.get("automation"))
    return {
        "control_mode": control_mode,
        "extend_max_seconds": extend_max,
        "idle_fallback_seconds": idle,
        "automation": automation,
        "duration_seconds": duration,
        "start_location": location,
        "change_extension": bool(raw.get("change_extension")),
        "hide_source": bool(raw.get("hide_source")),
        "command_line": command_line,
        "command_line_argv": argv,
        "browser": browser if url_run else "none",
        "auto_confirm_uac": bool(raw.get("auto_confirm_uac")),
        "elevate": elevate,
        "software_set": "default",
        "locale": "default",
        "interactivity": interactivity,
        "network_mode": mode,
        "tls_intercept": tls,
        "tor_exit_country": country,
        "guest_image": image,
        "live_video": live_video,
    }


RUN_ID_RE = re.compile(r"^run_[0-9a-f]{8,64}$")


def parse_marker_meta(text: str) -> dict:
    """#4220: the run-level fields of the request marker, beside its options:
    the Workbench run id (the live view's token names it) and the date the run's
    recording expires (the run's auto-delete, else 30 days)."""
    try:
        body = json.loads((text or "").strip() or "{}")
    except ValueError:
        return {"run_id": "", "recording_expires_at": ""}
    if not isinstance(body, dict):
        return {"run_id": "", "recording_expires_at": ""}
    run_id = str(body.get("run_id") or "")
    expires = str(body.get("recording_expires_at") or "")
    return {
        "run_id": run_id if RUN_ID_RE.match(run_id) else "",
        "recording_expires_at": expires
        if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)", expires)
        else "",
    }


# --- recorded replay and web-page analysis (#4338 addendum 2) -----------------------------------

NETGW_IMAGE = os.environ.get("SBX_NETGW_IMAGE") or "honeypot-sandbox-netgw:local"
WEBTECH_DIR = Path(
    os.environ.get("SANDBOX_WEBTECH_DIR", "/var/lib/honeypot-windows-sandbox/webtech/current")
)
WEBPAGE_TIMEOUT = 300


def start_stats_log(domain: str, path: Path):
    """CPU and memory of the guest every 2 s into `path` while the run goes
    (the replay's time series). Returns a stop() callable; never raises."""
    modules = live_modules()
    if not modules:
        return lambda: None
    try:
        import live_feed
    except ImportError:
        return lambda: None
    stop = threading.Event()
    thread = threading.Thread(
        target=live_feed.stats_logger, args=(domain, path, stop), daemon=True, name="stats-log"
    )
    thread.start()

    def finish():
        stop.set()
        thread.join(timeout=10)

    return finish


def sysmon_events(process_tree: list, files_written: list) -> list:
    """The Windows guest's processes and file writes (from Sysmon, read after
    the run) as feed events at the time they happened, for the replay."""

    def epoch(text) -> float:
        # Sysmon writes 7 fractional digits; fromisoformat on Python 3.10 takes at most 6.
        stamp = re.sub(r"(\.\d{6})\d+", r"\1", str(text)[:40]).replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(stamp).timestamp()
        except ValueError:
            return 0.0

    events = []
    for p in (process_tree or [])[:3000]:
        if not isinstance(p, dict) or not isinstance(p.get("pid"), int):
            continue
        image = str(p.get("image", ""))
        events.append(
            {
                "k": "proc",
                "source": "sysmon",
                "t": epoch(p.get("started_at")),
                "pid": p["pid"],
                "ppid": p.get("ppid") if isinstance(p.get("ppid"), int) else 0,
                "name": image.replace("/", "\\").rsplit("\\", 1)[-1][:256],
                "cmd": str(p.get("command_line", ""))[:4096],
                "exe": image[:4096],
                "user": str(p.get("user", ""))[:64],
                "integrity": str(p.get("integrity", ""))[:32],
            }
        )
    for f in (files_written or [])[:5000]:
        if not isinstance(f, dict) or not f.get("path"):
            continue
        events.append(
            {
                "k": "file",
                "source": "sysmon",
                "t": epoch(f.get("at")),
                "op": str(f.get("op", "write"))[:32],
                "path": str(f["path"])[:4096],
                "process": str(f.get("process", ""))[:4096],
            }
        )
    return [e for e in events if e["t"] > 0]


def record_replay(state: dict, artifact_dir: Path, job: str, extra: list | None = None) -> dict:
    """The run's feed and streams beside its recording (<job>.feed.jsonl,
    <job>.stream-<conn>.json), so the workspace replays it. Never raises."""
    modules = live_modules()
    if (
        not modules
        or not RUN_ID_RE.match(state.get("run_id") or "")
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", job or "")
    ):
        return {"recorded": False, "reason": "no live view installed or no run id"}
    try:
        import live_feed

        facts = live_feed.record_feed(state, artifact_dir / f"{job}.feed.jsonl", extra=extra)
        pcap = (state.get("feeds") or {}).get("pcap")
        if pcap and Path(pcap).is_file():
            facts["streams"] = live_feed.dump_streams(
                Path(pcap), artifact_dir, job, (state.get("feeds") or {}).get("guest_net", "")
            )
        facts["recorded"] = True
        return facts
    except Exception as exc:  # noqa: BLE001 - the run's evidence stands without its replay
        log(f"recording the replay failed: {exc}")
        return {"recorded": False, "reason": str(exc)[:300]}


MAX_DOM_SHOT = 8 * 1024 * 1024


def export_dom_shots(dom: Path, artifact_dir: Path, job: str) -> int:
    """dash#612 item 26: the page screenshots the launcher took with its DOM
    snapshots, beside the result as `<job>.dom-<NNN>-<target>.jpg`. Only plain
    files with the launcher's own names and a JPEG header are kept."""
    if not dom.is_dir() or dom.is_symlink():
        return 0
    kept = 0
    for path in sorted(dom.glob("*.jpg"))[:64]:
        if (
            path.is_symlink()
            or not path.is_file()
            or not re.fullmatch(r"\d{3}-[A-Za-z0-9]{1,8}\.jpg", path.name)
        ):
            continue
        if path.stat().st_size > MAX_DOM_SHOT or path.read_bytes()[:3] != b"\xff\xd8\xff":
            continue
        dest = artifact_dir / f"{job}.dom-{path.name}"
        shutil.copyfile(path, dest)
        dest.chmod(0o640)
        kept += 1
    return kept


def web_page_analysis(
    out: Path, artifact_dir: Path, job: str, target: dict, browser: dict | None, frames: dict
) -> dict:
    """<job>.webpages.jsonl (and <job>.bodies.bin): the URL run's pages, read
    from the gateway's flow dump inside the gateway image (no network), the
    browser's DOM snapshots, the recorded feed and the screen frames. Never raises."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", job or ""):
        return {"built": False, "reason": "bad job name"}
    work = out / "webpage"
    try:
        work.mkdir(mode=0o700, exist_ok=True)
        dump = out / "netgw" / "mitm" / "flows.mitm"
        extract = None
        if dump.is_file() and not dump.is_symlink() and dump.stat().st_size > 0:
            proc = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "--read-only",
                    "--user",
                    "0:0",
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges",
                    "--memory",
                    "2g",
                    "--pids-limit",
                    "64",
                    "-v",
                    f"{dump.parent}:/in:ro",
                    "-v",
                    f"{Path(__file__).resolve().parent / 'webpage_mitm.py'}:/x.py:ro",
                    "-v",
                    f"{work}:/out",
                    "--entrypoint",
                    "/opt/mitm/bin/python3",
                    NETGW_IMAGE,
                    "-W",
                    "ignore",
                    "/x.py",
                ],
                capture_output=True,
                text=True,
                timeout=WEBPAGE_TIMEOUT,
            )
            if proc.returncode == 0 and (work / "mitm-extract.json").is_file():
                extract = work
                blob = work / "bodies.bin"
                if blob.is_file() and blob.stat().st_size > 0:
                    dest = artifact_dir / f"{job}.bodies.bin"
                    shutil.copyfile(blob, dest)
                    dest.chmod(0o640)
            else:
                log(
                    f"web page analysis: flow dump not read ({proc.returncode}): {proc.stderr.strip()[-300:]}"
                )
        export_dom_shots(out / "browser" / "dom", artifact_dir, job)
        (work / "browser.json").write_text(json.dumps(browser or {}))
        (work / "frames.json").write_text(json.dumps(frames or {}))
        argv = [
            sys.executable,
            str(Path(__file__).resolve().parent / "webpage.py"),
            "--out",
            str(artifact_dir / f"{job}.webpages.jsonl"),
            "--job",
            job,
            "--target",
            str(target.get("url", "")),
            "--browser-dir",
            str(out / "browser"),
            "--browser-json",
            str(work / "browser.json"),
            "--frames",
            str(work / "frames.json"),
        ]
        feed = artifact_dir / f"{job}.feed.jsonl"
        if feed.is_file():
            argv += ["--feed", str(feed)]
        if extract:
            argv += ["--extract", str(extract)]
        if (WEBTECH_DIR / "technologies").is_dir():
            argv += ["--webtech", str(WEBTECH_DIR)]
        sys.path.insert(0, str(LIBEXEC / "live"))
        try:
            import geo_mmdb

            geo = next((p for p in geo_mmdb.DEFAULT_PATHS if Path(p).is_file()), "")
        except ImportError:
            geo = ""
        if geo:
            argv += ["--geo", geo]
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=WEBPAGE_TIMEOUT)
        if proc.returncode != 0:
            return {"built": False, "reason": proc.stderr.strip()[-300:]}
        facts = json.loads(proc.stdout.strip().splitlines()[-1])
        return {"built": True, "file": f"{job}.webpages.jsonl", **facts}
    except Exception as exc:  # noqa: BLE001
        log(f"web page analysis failed: {exc}")
        return {"built": False, "reason": str(exc)[:300]}


MAX_MITM_FLOWS = 300  # as sandbox/export-result.py
MAX_PREVIEW_B64 = 2732  # 2 KiB of body, base64


def mitm_summary(mitm_dir: Path, artifact_dir: Path, job: str, probe: bool = False) -> dict:
    """#4227: the decoded flows of an intercepting run (mitm, or guarded with
    TLS interception) in the shape the Linux export and CAPE carry, and the
    run's TLS key log as a download beside the result (<job>.sslkeys.log)."""
    flows: list = []
    total = 0
    flows_file = mitm_dir / "flows.jsonl"
    if flows_file.is_file() and not flows_file.is_symlink():
        for line in flows_file.read_bytes()[:8_000_000].decode("utf-8", "replace").splitlines():
            try:
                flow = json.loads(line)
            except ValueError:
                continue
            if not isinstance(flow, dict):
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
    # dash#612 item 19: the key log beside the result is written by
    # export_ssl_keys (the gateway's keys and the guest's together).
    keys = key_lines(mitm_dir / "sslkeys.log")
    ssl = {"file": f"{job}.sslkeys.log", "lines": len(keys)} if keys else None
    return {"flow_count": total, "flows": flows, "ssl_keys": ssl}


MAX_KEY_LOG = 16 * 1024 * 1024
# NSS key log labels (TLS 1.2 and 1.3); a line is LABEL <client random hex> <secret hex>.
KEY_LINE = re.compile(
    rb"(CLIENT_RANDOM|CLIENT_EARLY_TRAFFIC_SECRET|CLIENT_HANDSHAKE_TRAFFIC_SECRET"
    rb"|SERVER_HANDSHAKE_TRAFFIC_SECRET|CLIENT_TRAFFIC_SECRET_0|SERVER_TRAFFIC_SECRET_0"
    rb"|EARLY_EXPORTER_SECRET|EXPORTER_SECRET) [0-9a-fA-F]{64} [0-9a-fA-F]{32,256}"
)
KEY_LOG_LIMITS = (
    "Windows' own TLS (schannel: WinINet, WinHTTP, .NET, PowerShell) does not honour "
    "SSLKEYLOGFILE, so those connections have no keys unless the run intercepts TLS."
)


def key_lines(path: Path) -> list[bytes]:
    """The well-formed NSS key log lines of `path` (a plain file of at most
    MAX_KEY_LOG bytes); anything else in it is dropped. The guest's file is
    the sample's to write, so nothing in it is trusted beyond that shape."""
    if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_KEY_LOG:
        return []
    return [
        line.strip() for line in path.read_bytes().splitlines() if KEY_LINE.fullmatch(line.strip())
    ][:200_000]


def export_ssl_keys(
    out: Path, artifact_dir: Path, job: str, mode: str, url_run: bool, probe: bool = False
) -> dict | None:
    """dash#612 item 19: one TLS key log per run, every mode
    (<job>.sslkeys.log beside the result), from the gateway's interception
    (`mitm`) and the guest's SSLKEYLOGFILE (`browser` for a URL run, `guest`
    for a sample run). None when neither wrote a key."""
    parts = [
        ("mitm", key_lines(out / "netgw" / "mitm" / "sslkeys.log")),
        ("browser" if url_run else "guest", key_lines(out / "sslkeys-guest.log")),
    ]
    lines = list(dict.fromkeys(line for _, found in parts for line in found))
    if not lines or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", job or ""):
        return None
    data = b"\n".join(lines) + b"\n"
    ssl = {
        "file": f"{job}.sslkeys.log",
        "bytes": len(data),
        "mode": mode,
        "sources": [name for name, found in parts if found],
        "lines": {name: len(found) for name, found in parts if found},
        "limits": KEY_LOG_LIMITS,
    }
    if not probe:
        dest = artifact_dir / ssl["file"]
        dest.write_bytes(data)
        dest.chmod(0o640)
    return ssl


def live_modules():
    """(live_common, recorder) from the installed live view (sandbox/live), or
    None when it is not installed: a run then goes on without live video."""
    import importlib

    for candidate in (LIBEXEC / "live", Path(__file__).resolve().parents[2] / "live"):
        if (candidate / "live_common.py").exists():
            if str(candidate) not in sys.path:
                sys.path.insert(0, str(candidate))
            try:
                return importlib.import_module("live_common"), importlib.import_module("recorder")
            except ImportError:
                return None
    return None


def detect_kind(sample: Path) -> str:
    """A coarse type from the first bytes (the extension the guest needs to run it)."""
    try:
        with sample.open("rb") as handle:
            head = handle.read(4096)
    except OSError:
        return ""
    if head[:2] == b"MZ":
        try:
            pe = struct.unpack_from("<I", head, 0x3C)[0]
            if head[pe : pe + 4] == b"PE\0\0":
                characteristics = struct.unpack_from("<H", head, pe + 22)[0]
                return "pe-dll" if characteristics & 0x2000 else "pe-exe"
        except struct.error:
            pass
        return "pe-exe"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "msi" if b"M\x00S\x00I" in head or b"Installer" in head else "doc"
    if head[:4] == b"%PDF":
        return "pdf"
    if head[:5] == b"{\\rtf":
        return "rtf"
    if head[:4] == b"L\0\0\0":
        return "lnk"
    if head[:2] == b"PK":
        return "docx" if b"word/" in head else "xlsx" if b"xl/" in head else "zip"
    text = head.decode("latin-1").lower()
    if "<hta:application" in text or ("<script" in text and "<html" in text):
        return "hta"
    if re.search(r"(invoke-|new-object|\$env:|iex\b|-encodedcommand|write-host)", text):
        return "powershell"
    if re.search(r"(wscript\.|createobject\(|\bdim\b)", text):
        return "vbscript"
    if re.search(r"(activexobject|var\s+\w+\s*=|function\s*\()", text):
        return "javascript"
    if re.search(r"(^@echo off|\bset\s+\w+=|\bgoto\b)", text, re.M):
        return "batch"
    return ""


def run_name_for(options: dict, sha: str, kind: str, capture_name: str = "") -> str:
    """The name the sample runs under in the guest (guest-runner.sh's rules)."""
    ext = EXT_BY_KIND.get(kind, ".exe" if kind.startswith("pe") or not kind else "")
    capture = re.sub(r"[^A-Za-z0-9._-]", "", capture_name or "")[:96]
    stem = capture.rsplit(".", 1)[0] if "." in capture.strip(".") else capture
    if options.get("hide_source"):
        name = f"Setup{ext}"
    elif options.get("change_extension") or not capture or "." not in capture.strip("."):
        name = f"{stem or sha[:16]}{ext}"
    else:
        name = capture
    name = name.lstrip(".") or f"{sha[:16]}{ext}"
    return name[:128]


# --- network mode ------------------------------------------------------------------------------


def _run(argv: list[str], timeout: int = 120, check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=check)


def ensure_isolated_gateway() -> None:
    """Isolated mode: the long-running INetSim + DHCP must be up (fail closed)."""
    probe = _run(
        ["docker", "inspect", "-f", "{{.State.Running}}", "sbx-windows-inetsim", "sbx-windows-dhcp"]
    )
    if probe.returncode != 0 or probe.stdout.split() != ["true", "true"]:
        _run(["systemctl", "restart", GATEWAY_SERVICE], timeout=120)
        probe = _run(
            [
                "docker",
                "inspect",
                "-f",
                "{{.State.Running}}",
                "sbx-windows-inetsim",
                "sbx-windows-dhcp",
            ]
        )
        if probe.returncode != 0 or probe.stdout.split() != ["true", "true"]:
            raise RuntimeError(
                f"{GATEWAY_SERVICE} is not running (INetSim/DHCP on {BRIDGE}); refusing to boot a guest"
            )


def ensure_dhcp() -> None:
    probe = _run(["docker", "inspect", "-f", "{{.State.Running}}", "sbx-windows-dhcp"])
    if probe.returncode != 0 or probe.stdout.strip() != "true":
        raise RuntimeError("sbx-windows-dhcp is not running; refusing to boot a guest")


def netgw_up(
    options: dict, job: str, result_dir: Path, cap_seconds: int, allow_unproven: bool = False
) -> None:
    mode = options["network_mode"]
    argv = [
        "python3",
        "-I",
        str(NETGW_PY),
        "up",
        NETGW_PROFILE,
        "--mode",
        mode,
        "--job",
        job,
        "--result-dir",
        str(result_dir),
        "--cap-seconds",
        str(cap_seconds),
        # #4641: run_pending.sh holds a real-network request back while the Linux route
        # holds the egress gateway; this covers the two starting at the same moment.
        "--wait-busy",
        str(NETGW_WAIT_BUSY_SECONDS),
    ]
    if options.get("tls_intercept"):
        argv.append("--tls-intercept")
    if mode == "tor":
        argv += ["--tor-country", options.get("tor_exit_country", "any")]
    if allow_unproven:
        argv.append("--allow-unproven")
    done = _run(argv, timeout=400 + NETGW_WAIT_BUSY_SECONDS)
    (result_dir / "netgw-up.log").write_text(done.stdout + done.stderr)
    if done.returncode != 0:
        last = (done.stderr or done.stdout).strip().splitlines()[-1:] or ["netgw up failed"]
        raise RuntimeError(
            f"the {mode} gateway did not come up ({last[0][:300]}); refusing to boot a guest"
        )
    ensure_dhcp()


def netgw_down(result_dir: Path) -> None:
    done = _run(
        ["python3", "-I", str(NETGW_PY), "down", NETGW_PROFILE, "--result-dir", str(result_dir)],
        timeout=300,
    )
    (result_dir / "netgw-down.log").write_text(done.stdout + done.stderr)


def netgw_killed() -> bool:
    flag = Path(os.environ.get("NETGW_STATE_DIR", "/var/lib/honeypot-sandbox/netgw")) / "killed"
    return flag.exists()


# --- capture -------------------------------------------------------------------------------------


class Capture:
    """tcpdump -i any of the sandbox subnet (and the egress subnet in real modes)."""

    def __init__(self, work: Path, real_net: bool):
        self.work = work
        self.pcap = work / "host.pcap"
        self.links: list[Path] = []
        flt = f"net {SUBNET}" + (" or net 198.19.0.0/24" if real_net else "")
        self.proc = subprocess.Popen(
            [
                "tcpdump",
                "-i",
                "any",
                "-U",
                "-n",
                "-s",
                "256",
                "-c",
                "500000",
                "-w",
                str(self.pcap),
                flt,
            ],
            stdout=subprocess.DEVNULL,
            stderr=open(work / "tcpdump.log", "w"),
        )
        time.sleep(1)
        self.snapshot("start")

    def snapshot(self, tag: str) -> None:
        path = self.work / f"interfaces-{tag}.txt"
        path.write_text(_run(["ip", "-o", "link", "show"]).stdout)
        self.links.append(path)

    def stop(self) -> None:
        self.snapshot("end")
        self.proc.terminate()
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()

    def summary(self, tap: str, real_net: bool) -> dict:
        allowed = [BRIDGE, tap, "lo"]
        if real_net:
            allowed.append("br-sbxegr")
            for path in self.links:
                allowed += re.findall(
                    r"^\d+: (veth\w+)@[^:]*:.*master br-sbxegr", path.read_text(), re.M
                )
        argv = [
            "python3",
            "-I",
            str(EGRESS_SUMMARY),
            str(self.pcap),
            "--allowed",
            ",".join(a for a in allowed if a),
            "--cap",
            "500000",
            "--filter",
            f"net {SUBNET}",
        ]
        for path in self.links:
            argv += ["--links", str(path)]
        done = _run(argv, timeout=300)
        try:
            return json.loads(done.stdout or "{}")
        except ValueError:
            return {
                "error": (done.stderr or "egress-summary failed")[:300],
                "off_bridge_packets": -1,
            }


class GuestCapture:
    """#4338: full frames of the guest's own tap (tcpdump -U), for the live
    feed (connections, DNS, HTTP, streams) and the run's PCAP download.
    Bounded by packet count and size; the host capture above stays the egress evidence."""

    MAX_PACKETS = 300000
    # #5273: full frames can be 64 KiB with segmentation offload, so the packet count
    # alone does not bound the file. Generous on purpose, far above a real detonation.
    MAX_BYTES = int(os.environ.get("SANDBOX_PCAP_MAX_BYTES", str(8 * 1024**3)))

    def __init__(self, work: Path, tap: str):
        self.work = work
        self.pcap = work / "guest.pcap"
        self.proc = None
        self.done = threading.Event()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", tap or ""):
            return
        self.proc = subprocess.Popen(
            [
                "tcpdump",
                "-i",
                tap,
                "-U",
                "-n",
                "-s",
                "0",
                "-c",
                str(self.MAX_PACKETS),
                "-w",
                str(self.pcap),
            ],
            stdout=subprocess.DEVNULL,
            stderr=open(work / "tcpdump-guest.log", "w"),
        )
        threading.Thread(target=self._watch_size, daemon=True).start()

    def _watch_size(self) -> None:
        while not self.done.wait(1):
            try:
                size = self.pcap.stat().st_size
            except OSError:
                continue
            if size >= self.MAX_BYTES:
                self._mark_cut("byte limit")
                self.proc.terminate()
                return

    def _mark_cut(self, why: str) -> None:
        """The run's report says so (export_result.py reads evidence-cut.json)."""
        (self.work / "evidence-cut.json").write_text(json.dumps([f"guest.pcap: {why}"]))

    def stop(self) -> None:
        if not self.proc:
            return
        self.done.set()
        self.proc.terminate()
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        try:
            log = (self.work / "tcpdump-guest.log").read_text(errors="replace")
        except OSError:
            return
        if f"\n{self.MAX_PACKETS} packets captured" in "\n" + log:
            self._mark_cut("packet limit")


class Ids:
    """#4369: Suricata over this run's guest capture (sbx_ids.py follow). It is
    started before the guest boots so its rules are loaded by the time the guest
    sends anything; it streams guest.pcap into a container with no network and no
    capabilities and writes ids/eve.json, the live `eve` feed. stop() comes after
    the capture has stopped: the rest of the file goes in, Suricata finishes, and
    ids/summary.json is the run's complete alert record (an offline pass when the
    live one failed). Starting it is one process spawn; it never fails the run."""

    def __init__(self, work: Path, pcap: Path, name: str, route: str = "windows-sandbox"):
        self.out = work / "ids"
        self.proc = None
        self.spawn_ms = 0.0
        self.reason = ""
        if os.environ.get("SANDBOX_IDS", "1") == "0":
            self.reason = "switched off (SANDBOX_IDS=0)"
            return
        if not IDS_PY.is_file():
            self.reason = f"{IDS_PY} is not installed"
            return
        name = re.sub(r"[^A-Za-z0-9_.-]", "-", name)[:96] or "run"
        started = time.monotonic()
        try:
            with (
                open(work / "ids-follow.json", "w") as stdout,
                open(work / "ids-follow.log", "w") as stderr,
            ):
                self.proc = subprocess.Popen(
                    [
                        "python3",
                        "-I",
                        str(IDS_PY),
                        "follow",
                        "--pcap",
                        str(pcap),
                        "--out",
                        str(self.out),
                        "--home-net",
                        GUEST_IP,
                        "--name",
                        name,
                        "--route",
                        route,
                    ],
                    stdout=stdout,
                    stderr=stderr,
                )
        except OSError as exc:
            self.reason = f"could not start: {exc}"[:300]
        self.spawn_ms = round((time.monotonic() - started) * 1000, 1)

    @property
    def eve(self) -> str:
        return str(self.out / "eve.json") if self.proc else ""

    def stop(self, timeout: int = 900) -> dict:
        """The run's ids record (summary.json), with how long the start took."""
        if not self.proc:
            return {"status": "off", "error": self.reason, "alerts_total": 0, "alerts": []}
        if self.proc.poll() is None:
            self.proc.terminate()
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=30)
        try:
            record = json.loads((self.out / "summary.json").read_text())
        except (OSError, ValueError):
            record = {
                "status": "failed",
                "error": "sbx_ids.py wrote no summary (ids-follow.log)",
                "alerts_total": 0,
                "alerts": [],
            }
        record["start_overhead_ms"] = self.spawn_ms
        try:
            # The folder belongs to the detector's container: a new file moved into
            # place, never a write through a name that was already there.
            fd, tmp = tempfile.mkstemp(dir=self.out, prefix=".summary.json.")
            with os.fdopen(fd, "w") as handle:
                handle.write(json.dumps(record))
            os.replace(tmp, self.out / "summary.json")
        except OSError:
            pass
        return record


def interaction_actions(path: Path, limit: int = 500) -> list[dict]:
    """The guest automation's steps (Logs/interaction.log) as report actions."""
    out = []
    for line in csv_lines(path, limit * 2):
        stamp, _, what = line.strip().lstrip("\ufeff").partition(" ")
        if not what or what.startswith("interaction error"):
            continue
        out.append(
            {"t": stamp[:40], "by": "automation", "actor": "automation", "action": what[:300]}
        )
        if len(out) >= limit:
            break
    return out


def guest_tap(domain: str) -> str:
    for line in _run(["virsh", "domiflist", domain]).stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] == "sandbox":
            return parts[0]
    return ""


# Minimal pcap reading for the report's connection and DNS lists (headers only).
def pcap_flows(path: Path, guest_ip: str = "10.10.10.2", limit: int = 500000) -> dict:
    out = {
        "packets": 0,
        "bytes": 0,
        "protocols": {},
        "connections": {},
        "dns_queries": [],
        "remote_ips": set(),
    }
    try:
        handle = path.open("rb")
    except OSError:
        return {
            "packets": 0,
            "bytes": 0,
            "protocols": {},
            "connections": [],
            "dns_queries": [],
            "remote_ips": [],
        }
    seen_dns = set()
    gip = bytes(int(x) for x in guest_ip.split("."))
    with handle:
        header = handle.read(24)
        if len(header) < 24:
            return {
                "packets": 0,
                "bytes": 0,
                "protocols": {},
                "connections": [],
                "dns_queries": [],
                "remote_ips": [],
            }
        endian = "<" if header[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        linktype = struct.unpack(endian + "I", header[20:24])[0]
        count = 0
        while count < limit:
            rec = handle.read(16)
            if len(rec) < 16:
                break
            _, _, incl, orig = struct.unpack(endian + "IIII", rec)
            data = handle.read(incl)
            count += 1
            if linktype == 276 and len(data) >= 20:  # SLL2
                proto, offset = struct.unpack(">H", data[0:2])[0], 20
            elif linktype == 113 and len(data) >= 16:  # SLL
                proto, offset = struct.unpack(">H", data[14:16])[0], 16
            elif linktype == 1 and len(data) >= 14:  # Ethernet
                proto, offset = struct.unpack(">H", data[12:14])[0], 14
            else:
                continue
            if proto != 0x0800 or len(data) < offset + 20:
                continue
            ip = data[offset:]
            ihl = (ip[0] & 0x0F) * 4
            l4, src, dst = ip[9], ip[12:16], ip[16:20]
            if src != gip:
                continue  # count what the guest sent, once per packet (the tap and the bridge see it twice; fine for flows)
            out["packets"] += 1
            out["bytes"] += orig
            name = {6: "tcp", 17: "udp", 1: "icmp"}.get(l4, str(l4))
            out["protocols"][name] = out["protocols"].get(name, 0) + 1
            dst_s = ".".join(str(b) for b in dst)
            out["remote_ips"].add(dst_s)
            if l4 in (6, 17) and len(ip) >= ihl + 4:
                dport = struct.unpack(">H", ip[ihl + 2 : ihl + 4])[0]
                key = f"{name} {dst_s}:{dport}"
                out["connections"][key] = out["connections"].get(key, 0) + 1
                if l4 == 17 and dport == 53 and len(ip) >= ihl + 8 + 12:
                    qname = _dns_qname(ip[ihl + 8 + 12 :])
                    if qname and qname not in seen_dns and len(seen_dns) < MAX_LIST:
                        seen_dns.add(qname)
                        out["dns_queries"].append(qname)
    conns = sorted(out["connections"].items(), key=lambda kv: -kv[1])[:MAX_LIST]
    return {
        "packets": out["packets"],
        "bytes": out["bytes"],
        "protocols": out["protocols"],
        "connections": [
            {"proto": k.split(" ")[0], "dst": k.split(" ")[1], "packets": v} for k, v in conns
        ],
        "dns_queries": out["dns_queries"],
        "remote_ips": sorted(out["remote_ips"])[:MAX_LIST],
    }


def _dns_qname(buf: bytes) -> str:
    labels, i = [], 0
    while i < len(buf) and len(labels) < 64:
        n = buf[i]
        if n == 0 or n & 0xC0:
            break
        part = buf[i + 1 : i + 1 + n]
        if len(part) < n:
            return ""
        labels.append(re.sub(r"[^A-Za-z0-9_-]", "?", part.decode("latin-1")))
        i += 1 + n
    return ".".join(labels)[:253]


# --- screenshots ------------------------------------------------------------------------------------


def _read_ppm(data: bytes):
    if not data.startswith(b"P6"):
        return None
    fields, pos = [], 2
    while len(fields) < 3:
        while pos < len(data) and data[pos : pos + 1].isspace():
            pos += 1
        if data[pos : pos + 1] == b"#":
            pos = data.index(b"\n", pos) + 1
            continue
        start = pos
        while pos < len(data) and not data[pos : pos + 1].isspace():
            pos += 1
        fields.append(int(data[start:pos]))
    width, height, maxval = fields
    pos += 1
    if maxval != 255 or width * height * 3 > len(data) - pos or width * height > 64_000_000:
        return None
    return width, height, data[pos : pos + width * height * 3]


def _read_png(data: bytes):
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    pos, idat, width = 8, [], 0
    while pos + 8 <= len(data):
        length, kind = struct.unpack(">I4s", data[pos : pos + 8])
        body = data[pos + 8 : pos + 8 + length]
        if kind == b"IHDR":
            width, height, depth, ctype, _, _, interlace = struct.unpack(">IIBBBBB", body)
            if depth != 8 or ctype not in (2, 6) or interlace or width * height > 64_000_000:
                return None
            bpp = 3 if ctype == 2 else 4
        elif kind == b"IDAT":
            idat.append(body)
        elif kind == b"IEND":
            break
        pos += 12 + length
    if not width:
        return None
    raw = zlib.decompressobj().decompress(b"".join(idat), width * height * bpp + height + 1)
    stride = width * bpp
    rows, prev = [], bytearray(stride)
    for y in range(height):
        f = raw[y * (stride + 1)]
        line = bytearray(raw[y * (stride + 1) + 1 : (y + 1) * (stride + 1)])
        for x in range(stride):
            a = line[x - bpp] if x >= bpp else 0
            b = prev[x]
            c = prev[x - bpp] if x >= bpp else 0
            if f == 1:
                line[x] = (line[x] + a) & 255
            elif f == 2:
                line[x] = (line[x] + b) & 255
            elif f == 3:
                line[x] = (line[x] + ((a + b) >> 1)) & 255
            elif f == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[x] = (line[x] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        rows.append(bytes(line))
        prev = line
    pixels = b"".join(rows)
    if bpp == 4:
        pixels = b"".join(pixels[i : i + 3] for i in range(0, len(pixels), 4))
    return width, height, pixels


def read_image(path: Path):
    data = path.read_bytes()[: 256 * 1024 * 1024]
    return _read_ppm(data) or _read_png(data)


def _scale(img, width: int):
    w, h, px = img
    height = max(1, h * width // w)
    out = bytearray(width * height * 3)
    for y in range(height):
        sy = y * h // height
        row = px[sy * w * 3 : (sy + 1) * w * 3]
        for x in range(width):
            sx = x * w // width * 3
            out[(y * width + x) * 3 : (y * width + x) * 3 + 3] = row[sx : sx + 3]
    return width, height, bytes(out)


def write_png(path: Path, width: int, height: int, rgb: bytes) -> None:
    raw = b"".join(b"\x00" + rgb[y * width * 3 : (y + 1) * width * 3] for y in range(height))

    def chunk(kind: bytes, body: bytes) -> bytes:
        return (
            struct.pack(">I", len(body))
            + kind
            + body
            + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)
        )

    path.write_bytes(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 6))
        + chunk(b"IEND", b"")
    )


def contact_sheet(frames: list[Path], out: Path, columns: int = 4, tile: int = 480) -> int:
    tiles = []
    for frame in frames:
        try:
            img = read_image(frame)
        except (OSError, ValueError, zlib.error, struct.error):
            img = None
        if img:
            tiles.append(_scale(img, tile))
    if not tiles:
        return 0
    rows = (len(tiles) + columns - 1) // columns
    th = max(t[1] for t in tiles)
    gap = 4
    width = columns * tile + (columns + 1) * gap
    height = rows * th + (rows + 1) * gap
    canvas = bytearray(b"\x20" * (width * height * 3))
    for i, (w, h, px) in enumerate(tiles):
        ox = gap + (i % columns) * (tile + gap)
        oy = gap + (i // columns) * (th + gap)
        for y in range(h):
            start = ((oy + y) * width + ox) * 3
            canvas[start : start + w * 3] = px[y * w * 3 : (y + 1) * w * 3]
    write_png(out, width, height, bytes(canvas))
    return len(tiles)


class Screenshots:
    """`virsh screenshot` every `interval` seconds while the domain runs."""

    def __init__(self, domain: str, work: Path, interval: int = 10, max_frames: int = 48):
        self.domain, self.dir, self.interval, self.max = (
            domain,
            work / "screenshots",
            interval,
            max_frames,
        )
        self.dir.mkdir(exist_ok=True)
        self.frames: list[tuple[Path, str]] = []
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self.thread.start()

    def _loop(self):
        while not self.stop_event.is_set() and len(self.frames) < self.max:
            self.take()
            self.stop_event.wait(self.interval)

    def take(self):
        at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        path = self.dir / f"frame-{len(self.frames):03d}"
        done = _run(["virsh", "screenshot", self.domain, "--file", str(path)], timeout=30)
        if done.returncode == 0 and path.exists() and path.stat().st_size > 0:
            self.frames.append((path, at))

    def stop(self):
        self.stop_event.set()
        # #4787: a guest that never started never started this thread either;
        # joining it then raised and replaced the run's real failure.
        if self.thread.ident is not None:
            self.thread.join(timeout=40)

    def keep_frames(self, limit: int = 16) -> list[tuple[Path, str]]:
        """At most `limit` frames, evenly spread, always the first and the last."""
        if len(self.frames) <= limit:
            return list(self.frames)
        step = (len(self.frames) - 1) / (limit - 1)
        return [self.frames[round(i * step)] for i in range(limit)]


def export_screenshots(shots: Screenshots, results_dir: Path, job: str) -> dict:
    kept = shots.keep_frames()
    if not kept:
        return {"count": 0, "file": "", "frames": []}
    sheet = results_dir / f"{job}.screenshots.png"
    count = contact_sheet([p for p, _ in kept], sheet)
    with zipfile.ZipFile(
        results_dir / f"{job}.screenshots.zip", "w", zipfile.ZIP_DEFLATED
    ) as bundle:
        for i, (path, _) in enumerate(kept):
            img = None
            try:
                img = read_image(path)
            except (OSError, ValueError, zlib.error, struct.error):
                pass
            if img:
                tmp = path.with_suffix(".png")
                write_png(tmp, *img)
                bundle.write(tmp, f"frame-{i:02d}.png")
                # #4338 add. 2: each frame on its own too, for the web-page
                # analysis's screenshot timeline (served by name, no unzip).
                shot = results_dir / f"{job}.shot-{i:02d}.png"
                shutil.copyfile(tmp, shot)
                shot.chmod(0o640)
    for path in (sheet, results_dir / f"{job}.screenshots.zip"):
        if path.exists():
            path.chmod(0o640)
    return {
        "count": count,
        "file": sheet.name if count else "",
        "frames": [{"index": i, "at": at} for i, (_, at) in enumerate(kept)],
    }


# --- guest logs -------------------------------------------------------------------------------------


def safe_copy_tree(src: Path, dest: Path) -> dict:
    """Copy the guest's Logs directory without following anything (#3980).

    The tree came out of an untrusted guest: a symlink (or an NTFS reparse
    point libguestfs presents as one), a device node or a FIFO is skipped and
    counted, never opened. Regular files are opened with O_NOFOLLOW and
    re-checked with fstat, sizes are capped per file and in total, and names
    are sanitised so nothing lands outside `dest`."""
    stats = {"copied": 0, "skipped_links": 0, "skipped_special": 0, "skipped_size": 0}
    total = 0
    dest.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src, followlinks=False):
        root_path = Path(root)
        rel = root_path.relative_to(src)
        for d in list(dirs):
            if os.path.islink(root_path / d):
                stats["skipped_links"] += 1
                dirs.remove(d)
        for name in files:
            path = root_path / name
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                stats["skipped_links"] += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                stats["skipped_special"] += 1
                continue
            # #4370: a full-capture run's Sysmon log and its export may be larger
            # than any other log; they are the run's record, so they get their own cap.
            big = not rel.parts and name in SYSMON_LOG_FILES
            limit, budget = (
                (MAX_SYSMON_EXPORT, MAX_LOG_TOTAL + 2 * MAX_SYSMON_EXPORT)
                if big
                else (MAX_LOG_FILE, MAX_LOG_TOTAL)
            )
            if (
                st.st_size > limit
                or total + st.st_size > budget
                or stats["copied"] >= MAX_LOG_FILES
            ):
                stats["skipped_size"] += 1
                continue
            safe_rel = Path(
                *[re.sub(r"[^A-Za-z0-9._ -]", "_", p).lstrip(".") or "_" for p in rel.parts]
            )
            target_dir = dest / safe_rel
            target_dir.mkdir(parents=True, exist_ok=True)
            target = target_dir / (re.sub(r"[^A-Za-z0-9._ -]", "_", name).lstrip(".") or "_")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    stats["skipped_special"] += 1
                    continue
                with os.fdopen(fd, "rb") as reader, open(target, "wb") as writer:
                    fd = -1
                    shutil.copyfileobj(reader, writer, 1 << 20)
                total += target.stat().st_size
                stats["copied"] += 1
            finally:
                if fd >= 0:
                    os.close(fd)
    return stats


# --- sysmon -> process tree, files, registry -----------------------------------------------------


def baseline_path(image: str) -> Path | None:
    """#4400: baseline/<image>.json, or None for an image without one."""
    if image not in IMAGES:
        return None
    path = BASELINE_DIR / f"{image}.json"
    return path if path.is_file() else None


def sysmon_job() -> dict | None:
    """#4370: job.json's `sysmon` block (the full-capture configuration), or None
    when the configuration is not installed or switched off."""
    if os.environ.get("WINDOWS_SANDBOX_SYSMON_FULL", "1") == "0" or not SYSMON_CONFIG.is_file():
        return None
    digest = hashlib.sha256(SYSMON_CONFIG.read_bytes()).hexdigest()
    return {
        "config": SYSMON_CONFIG_GUEST,
        "sha256": digest,
        "log_max_bytes": SYSMON_LOG_MAX_BYTES,
        "export_max": SYSMON_EXPORT_MAX,
    }


def read_sysmon(path: Path, limit: int = SYSMON_EXPORT_MAX) -> list[dict]:
    events = []
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_SYSMON_EXPORT)
    except OSError:
        return events
    text = (
        raw.decode("utf-8-sig", "replace")
        if raw[:2] not in (b"\xff\xfe", b"\xfe\xff")
        else raw.decode("utf-16", "replace")
    )
    for line in text.splitlines():
        if len(events) >= limit:
            break
        line = line.strip()
        if not line or len(line) > MAX_SYSMON_LINE:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict) and isinstance(event.get("data"), dict):
            events.append(event)
    return events


ORCHESTRATION_IMAGES = (
    "\\analysis\\",
    "autorunsc",
    "wevtutil.exe",
    "sysmon64.exe",
    "\\devicesync\\devsyncsvc.exe",
)

# #4400: techniques the sample's own tree shows (Sysmon process creation, file and
# registry events), the same rules the dashboard's live workspace applies.
SAMPLE_TECHNIQUES_CMD = (
    (
        "T1053.005",
        "Scheduled Task",
        re.compile(r"\bschtasks(\.exe)?\b.*/create", re.I),
        "persistence",
    ),
    (
        "T1547.001",
        "Registry Run Keys / Startup Folder",
        re.compile(r"\breg(\.exe)?\s+add\b.*\\(Run|RunOnce)\b", re.I),
        "persistence",
    ),
    ("T1543.003", "Windows Service", re.compile(r"\bsc(\.exe)?\s+create\b", re.I), "persistence"),
    (
        "T1105",
        "Ingress Tool Transfer",
        re.compile(
            r"certutil(\.exe)?.*-urlcache|bitsadmin(\.exe)?.*/transfer|DownloadFile|DownloadString|Invoke-WebRequest|Start-BitsTransfer|\b(curl|wget)(\.exe)?\s+\S*https?://",
            re.I,
        ),
        "network tools",
    ),
    (
        "T1490",
        "Inhibit System Recovery",
        re.compile(
            r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|bcdedit(\.exe)?.*(recoveryenabled\s+no|ignoreallfailures)",
            re.I,
        ),
        "",
    ),
    (
        "T1070.001",
        "Clear Windows Event Logs",
        re.compile(r"wevtutil(\.exe)?\s+cl\b|Clear-EventLog", re.I),
        "",
    ),
)
SAMPLE_TECHNIQUES_REG = (
    (
        "T1547.001",
        "Registry Run Keys / Startup Folder",
        re.compile(r"\\CurrentVersion\\(Run|RunOnce|RunServices|Policies\\Explorer\\Run)\\", re.I),
        "persistence",
    ),
    (
        "T1543.003",
        "Windows Service",
        re.compile(r"\\CurrentControlSet\\Services\\[^\\]+\\(ImagePath|ServiceDll)$", re.I),
        "persistence",
    ),
    (
        "T1547.004",
        "Winlogon Helper DLL",
        re.compile(r"\\Winlogon\\(Shell|Userinit|Notify)", re.I),
        "persistence",
    ),
    (
        "T1546.012",
        "Image File Execution Options Injection",
        re.compile(r"\\Image File Execution Options\\[^\\]+\\(Debugger|GlobalFlag)$", re.I),
        "persistence",
    ),
)
SAMPLE_TECHNIQUES_FILE = (
    (
        "T1547.001",
        "Registry Run Keys / Startup Folder",
        re.compile(r"\\Start Menu\\Programs\\Startup\\", re.I),
        "persistence",
    ),
    (
        "T1053.005",
        "Scheduled Task",
        re.compile(r"\\Windows\\System32\\Tasks\\", re.I),
        "persistence",
    ),
)


def sample_behaviour(events: list[dict], origins: list) -> dict:
    """#4400: techniques and tags from the sample's own tree only (origin
    "sample"); the OS baseline and the sandbox's tooling never count."""
    techniques, tags = [], []

    def add(tid, name, evidence, tag):
        if not any(t["id"] == tid for t in techniques):
            techniques.append({"id": tid, "name": name, "evidence": evidence[:256]})
        if tag and tag not in tags:
            tags.append(tag)

    for event, origin in zip(events, origins, strict=False):
        if origin != "sample":
            continue
        eid, data = event.get("id"), event["data"]
        image = str(data.get("Image", ""))
        who = image.rsplit("\\", 1)[-1] or "a process"
        if eid == 1:
            cmd = str(data.get("CommandLine", ""))
            for tid, name, rule, tag in SAMPLE_TECHNIQUES_CMD:
                if rule.search(cmd):
                    add(tid, name, f"{who}: {cmd[:200]}", tag)
        elif eid in (12, 13, 14) and str(data.get("EventType", "")) not in (
            "DeleteKey",
            "DeleteValue",
        ):
            key = str(data.get("TargetObject", ""))
            for tid, name, rule, tag in SAMPLE_TECHNIQUES_REG:
                if rule.search(key):
                    add(
                        tid,
                        name,
                        f"{who} sets {key[:200]} = {str(data.get('Details', ''))[:80]}",
                        tag,
                    )
        elif eid in (11, 15):
            path = str(data.get("TargetFilename", ""))
            for tid, name, rule, tag in SAMPLE_TECHNIQUES_FILE:
                if rule.search(path):
                    add(tid, name, f"{who} writes {path[:200]}", tag)
    return {"techniques": techniques, "tags": tags}


def behaviour_from_sysmon(events: list[dict], run_name: str, origins: list | None = None) -> dict:
    """The run's process tree, files, registry, DNS and connections from the
    end-of-run Sysmon export. #4400: with `origins` (guest_telemetry.Scope over
    the same events, aligned), the sample's tree comes first everywhere and every
    entry says where it came from; the lists are capped (MAX_LIST), so a
    full-capture run's background noise never pushes the sample's own events out."""
    scoped = origins is not None and len(origins) == len(events)
    if not scoped:
        origins = [""] * len(events)
    procs, order_seen = {}, []
    files, registry, dns, net = [], [], [], []
    for event, origin in zip(events, origins, strict=False):
        eid, data, at = event.get("id"), event["data"], str(event.get("time", ""))
        if eid == 1:
            pid = _int(data.get("ProcessId"))
            procs[pid] = {
                "pid": pid,
                "ppid": _int(data.get("ParentProcessId")),
                "image": str(data.get("Image", ""))[:512],
                "command_line": str(data.get("CommandLine", ""))[:2048],
                "user": str(data.get("User", ""))[:128],
                "integrity": str(data.get("IntegrityLevel", ""))[:32],
                "started_at": at,
                "parent_image": str(data.get("ParentImage", ""))[:512],
            }
            if scoped:
                procs[pid]["origin"] = origin
                order_seen.append(procs[pid])
        elif eid in (11, 23, 26):
            files.append(
                (
                    {
                        "path": str(data.get("TargetFilename", ""))[:1024],
                        "process": str(data.get("Image", ""))[:512],
                        "at": at,
                        "op": "create" if eid == 11 else "delete",
                    },
                    origin,
                )
            )
        elif eid in (12, 13, 14):
            detail = f" = {str(data.get('Details', ''))[:256]}" if eid == 13 else ""
            registry.append(
                (
                    f"{data.get('EventType', '')} {str(data.get('TargetObject', ''))[:512]}{detail} ({str(data.get('Image', '')).rsplit(chr(92), 1)[-1]})",
                    origin,
                )
            )
        elif eid == 22:
            dns.append((str(data.get("QueryName", ""))[:253], origin))
        elif eid == 3:
            net.append(
                (
                    f"{str(data.get('Image', '')).rsplit(chr(92), 1)[-1]} {data.get('Protocol', '')} {data.get('DestinationIp', '')}:{data.get('DestinationPort', '')}",
                    origin,
                )
            )

    def ranked(items, with_origin):
        """The sample's entries first, then the rest, the image's baseline and the
        tooling last, each group in order; capped, so the sample's are never cut."""
        rank = {"sample": 0, "": 1, "system": 1, "baseline": 2, "tooling": 3}
        picked = sorted(enumerate(items), key=lambda pair: (rank.get(pair[1][1], 1), pair[0]))[
            :MAX_LIST
        ]
        out = []
        for _, (item, origin) in picked:
            if with_origin and isinstance(item, dict):
                item = dict(item, origin=origin) if scoped else item
            out.append(item)
        return out

    if scoped:
        # The sample's tree in tree order, then everything else that started, the tooling left out.
        sample = [p for p in order_seen if p.get("origin") == "sample"]
        keep, order = set(), []
        by_parent = {}
        for p in sample:
            by_parent.setdefault(p["ppid"], []).append(p)

        def walk(p):
            if id(p) in keep:
                return
            keep.add(id(p))
            order.append(p)
            for child in by_parent.get(p["pid"], []):
                walk(child)

        pids = {p["pid"] for p in sample}
        for p in sample:
            if p["ppid"] not in pids:
                walk(p)
        for p in sample:
            walk(p)
        rest = [p for p in order_seen if p.get("origin") not in ("sample", "tooling")]
        tree = order + rest
        found = bool(sample)
        sample_files = sum(1 for _, o in files if o == "sample")
        sample_reg = sum(1 for _, o in registry if o == "sample")
        extra = sample_behaviour(events, origins)
        extra.update(
            {
                "scoped": True,
                "sample_processes": len(sample),
                "sample_files": sample_files,
                "sample_registry": sample_reg,
                "origins": {
                    o: sum(1 for x in origins if x == o)
                    for o in ("sample", "tooling", "baseline", "system")
                },
            }
        )
    else:
        # The tree that matters: the sample and everything below it, then the rest
        # of what started during the window, without the orchestration itself.
        lname = run_name.lower()
        roots = [
            p
            for p in procs.values()
            if p["image"].lower().endswith("\\" + lname) or lname in p["command_line"].lower()
        ]
        keep, order = set(), []

        def walk_pid(pid):
            if pid in keep:
                return
            keep.add(pid)
            order.append(procs[pid])
            for child in sorted(
                (c for c in procs.values() if c["ppid"] == pid), key=lambda c: c["started_at"]
            ):
                walk_pid(child["pid"])

        for root in sorted(roots, key=lambda p: p["started_at"]):
            walk_pid(root["pid"])
        rest = [
            p
            for p in sorted(procs.values(), key=lambda p: p["started_at"])
            if p["pid"] not in keep
            and not any(
                m in (p["image"] + " " + p["command_line"]).lower() for m in ORCHESTRATION_IMAGES
            )
        ]
        tree = order + rest
        found = bool(roots)
        extra = {"scoped": False, "techniques": [], "tags": []}
    return {
        "process_tree": tree[:MAX_LIST],
        "files_written": ranked(files, True),
        "registry_changes": ranked(registry, False),
        "sysmon_dns": list(dict.fromkeys(ranked(dns, False))),
        "sysmon_connections": ranked(net, False),
        "sample_process_found": found,
        "behaviour": extra,
    }


def _int(value) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0


def csv_lines(path: Path, limit: int = 400) -> list[str]:
    try:
        raw = path.read_bytes()[: 4 * 1024 * 1024]
    except OSError:
        return []
    text = (
        raw.decode("utf-16", "replace")
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff")
        else raw.decode("utf-8-sig", "replace")
    )
    return [ln.rstrip() for ln in text.splitlines() if ln.strip()][:limit]


def now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def shell_join(argv: list[str]) -> str:
    return " ".join(shlex.quote(a) for a in argv)


# --- URL runs, the Browser-only check and the tools collection (#4221, #4223) ---------------

BROWSERS = ("edge", "chrome", "firefox")
# The launcher looks for each browser at its installed paths (inventory, #4224).
BROWSER_PATHS = {
    "edge": (
        r"${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
        r"$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
    ),
    "chrome": (
        r"$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        r"${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    ),
    "firefox": (
        r"$env:ProgramFiles\Mozilla Firefox\firefox.exe",
        r"${env:ProgramFiles(x86)}\Mozilla Firefox\firefox.exe",
    ),
}
URL_CHARS = re.compile(r"^[A-Za-z0-9\-._~:/?#\[\]@!$&()*+,;=%]{1,2048}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-_.()+ ]{0,119}$")
LAUNCHER_NAME = "open-link.ps1"
TOOLS_DIR = Path(os.environ.get("RUN_TOOLS_DIR", "/var/lib/apiary-uploads/tools"))
RUN_DOWNLOADS_DIR = Path(
    os.environ.get("RUN_DOWNLOADS_DIR", "/var/lib/apiary-uploads/run-downloads")
)
MAX_DOWNLOAD_FILE = 64 * 1024 * 1024
MAX_DOWNLOAD_TOTAL = 256 * 1024 * 1024
MAX_DOWNLOADS = 50
MAX_TOOLS = 10
MAX_HOPS = 30
MAX_REQUESTS = 300


def check_url(url: str) -> str:
    """The backend's URL rules again (run_target.rs): the host never trusts the
    spool. http/https, the normalized character set only, no user info, a
    public host. Returns the URL unchanged."""
    import ipaddress
    from urllib.parse import urlsplit

    if not isinstance(url, str) or not URL_CHARS.match(url):
        raise RunOptionError("URL has characters outside the normalized set")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise RunOptionError("only http and https URLs with a host")
    if "@" in parts.netloc:
        raise RunOptionError("URL may not carry user info")
    host = parts.hostname.rstrip(".").lower()
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global or ip.is_multicast:
            raise RunOptionError(f"{host} is not a public address")
    elif (
        "." not in host
        or host == "localhost"
        or host.endswith(
            (
                ".local",
                ".localhost",
                ".internal",
                ".lan",
                ".home",
                ".corp",
                ".intranet",
                ".home.arpa",
                ".localdomain",
            )
        )
        or all(label.isdigit() for label in host.split("."))
    ):
        raise RunOptionError(f"{host} is not a public host name")
    try:
        port = parts.port
    except ValueError as error:
        raise RunOptionError(f"bad port: {error}") from error
    if port is not None and port not in (80, 443) and port < 1024:
        raise RunOptionError(f"port {port} is not allowed")
    return url


def parse_marker_target(text: str) -> dict:
    """#4221/#4223: the marker's target and tools. A file run (or an old
    marker without a target) is {'kind': 'file'}; a URL run carries the URL
    (re-checked), its mode and the URL's hash, which keys the run."""
    try:
        body = json.loads((text or "").strip() or "{}")
    except ValueError:
        body = {}
    body = body if isinstance(body, dict) else {}
    route = body.get("route") or "windows-sandbox"
    target = body.get("target") if isinstance(body.get("target"), dict) else {}
    out = {"kind": "file", "route": route, "tools": parse_tools(body.get("tools"))}
    if route == "browser-check" and target.get("kind") != "url":
        raise RunOptionError("the Browser-only check opens a URL; the marker has none")
    if target.get("kind") == "url":
        sha = str(body.get("sha256") or "")
        url = check_url(str(target.get("url") or ""))
        import hashlib

        if not SHA256_RE.match(sha) or hashlib.sha256(url.encode()).hexdigest() != sha:
            raise RunOptionError("the marker hash is not the hash of its URL")
        mode = str(target.get("mode") or "open")
        if mode not in ("open", "download"):
            raise RunOptionError(f"unknown URL mode {mode}")
        out.update({"kind": "url", "url": url, "mode": mode, "sha256": sha})
    return out


def parse_tools(raw) -> list[dict]:
    """The run's tools collection: each a stored file (by SHA-256) and the name
    it gets in the guest. Re-checked here; at most MAX_TOOLS."""
    if not raw:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_TOOLS:
        raise RunOptionError("tools collection is not a list of at most 10 files")
    tools, names = [], set()
    for item in raw:
        if not isinstance(item, dict):
            raise RunOptionError("tool entry is not an object")
        sha, name = str(item.get("sha256") or ""), str(item.get("name") or "")
        if not SHA256_RE.match(sha) or not TOOL_NAME_RE.match(name) or name.rstrip(". ") != name:
            raise RunOptionError(f"tool entry {name!r} is not valid")
        if name.lower() in names:
            raise RunOptionError(f"two tools are named {name}")
        names.add(name.lower())
        tools.append({"sha256": sha, "name": name})
    return tools


def stage_tools(tools: list[dict], dest_dir: Path) -> list[dict]:
    """Copies each stored tool to dest_dir under its guest name, after checking
    its hash. Returns what was staged (name, sha256, size)."""
    import hashlib

    staged = []
    for tool in tools:
        src = TOOLS_DIR / tool["sha256"]
        if src.is_symlink() or not src.is_file():
            raise RunOptionError(f"tool {tool['name']} is not stored on this host")
        data = src.read_bytes()
        if hashlib.sha256(data).hexdigest() != tool["sha256"]:
            raise RunOptionError(f"tool {tool['name']} does not match its hash")
        (dest_dir / tool["name"]).write_bytes(data)
        staged.append({"name": tool["name"], "sha256": tool["sha256"], "size": len(data)})
    return staged


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


# #4338 addendum 2: what the URL launcher reads from the rendered page over the
# browser's DevTools port (127.0.0.1 in the guest, a random port per run). It
# runs in an isolated world (fresh JavaScript built-ins, the page's DOM), so a
# page that replaced its own functions neither sees nor steers it.
DOM_SNAPSHOT_JS = (
    "(() => { const d = document; const q = (s) => Array.prototype.slice.call(d.querySelectorAll(s));"
    " return JSON.stringify({url: location.href, title: d.title,"
    " html: d.documentElement ? d.documentElement.outerHTML.slice(0, 4000000) : '',"
    " counts: {scripts: d.scripts.length, images: d.images.length, links: d.links.length, forms: d.forms.length, iframes: q('iframe').length},"
    " forms: q('form').slice(0, 20).map((f) => ({action: f.action, method: f.method, password: !!f.querySelector('input[type=password]'), inputs: f.querySelectorAll('input').length})),"
    " scripts: q('script[src]').slice(0, 300).map((x) => x.src), links: q('a[href]').slice(0, 500).map((a) => a.href),"
    " cookies: String(d.cookie || '').slice(0, 8192)}); })()"
)
DOM_SNAPSHOT_FIRST = 8  # seconds after the browser starts
DOM_SNAPSHOT_EVERY = 20
DOM_SNAPSHOT_ROUNDS = 8  # plus one just before the browser is closed
DOM_NAV_SNAPSHOTS = 8  # dash#612 item 26: at most this many taken on a navigation


def _dom_snapshot_ps(port: int) -> list:
    """PowerShell (5.1) that takes one DOM snapshot of every open web page
    (at most 3) over the DevTools protocol and writes it under Logs\\browser\\dom."""
    expr = _ps_quote(json.dumps(DOM_SNAPSHOT_JS))
    return [
        f"$cdpPort = {int(port)}",
        f"$domExpr = {expr}",
        'New-Item -ItemType Directory -Force -Path "$logs\\dom" | Out-Null',
        "$utf8 = New-Object System.Text.UTF8Encoding $false",
        "function CdpSend($ws, $json, $ct) { $b = [Text.Encoding]::UTF8.GetBytes($json); $seg = New-Object System.ArraySegment[byte] -ArgumentList (,$b); [void]$ws.SendAsync($seg, [System.Net.WebSockets.WebSocketMessageType]::Text, $true, $ct).GetAwaiter().GetResult() }",
        "function CdpRecv($ws, $id, $ct) {",
        "    $buf = New-Object byte[] 262144",
        "    for ($n = 0; $n -lt 200; $n++) {",
        "        $ms = New-Object System.IO.MemoryStream",
        "        do { $seg = New-Object System.ArraySegment[byte] -ArgumentList (,$buf); $r = $ws.ReceiveAsync($seg, $ct).GetAwaiter().GetResult(); $ms.Write($buf, 0, $r.Count); if ($ms.Length -gt 16MB) { throw 'answer too large' } } while (-not $r.EndOfMessage)",
        "        $text = [Text.Encoding]::UTF8.GetString($ms.ToArray())",
        "        if ($text.StartsWith('{\"id\":' + $id + ',')) { return $text }",
        "    }",
        "    throw 'no answer'",
        "}",
        "function DomSnapshot($seq, $trigger) {",
        '    try { $targets = Invoke-RestMethod -Uri "http://127.0.0.1:$cdpPort/json/list" -TimeoutSec 5 -UseBasicParsing } catch { Note "dom snapshot ${seq}: no DevTools answer"; return }',
        "    foreach ($t in @($targets | Where-Object { $_.type -eq 'page' -and $_.url -match '^https?://' } | Select-Object -First 3)) {",
        "        $ws = New-Object System.Net.WebSockets.ClientWebSocket",
        "        $cts = New-Object System.Threading.CancellationTokenSource 20000",
        "        try {",
        "            $ws.ConnectAsync([uri]$t.webSocketDebuggerUrl, $cts.Token).GetAwaiter().GetResult()",
        '            CdpSend $ws \'{"id":1,"method":"Page.getFrameTree"}\' $cts.Token',
        "            $tree = CdpRecv $ws 1 $cts.Token",
        '            $frame = ([regex]\'"frame":\\{"id":"([^"]+)"\').Match($tree).Groups[1].Value',
        '            CdpSend $ws (\'{"id":2,"method":"Page.createIsolatedWorld","params":{"frameId":"\' + $frame + \'","worldName":"w"}}\') $cts.Token',
        "            $world = CdpRecv $ws 2 $cts.Token",
        "            $ctx = ([regex]'\"executionContextId\":(\\d+)').Match($world).Groups[1].Value",
        "            if (-not $ctx) { throw 'no isolated world' }",
        '            CdpSend $ws (\'{"id":3,"method":"Runtime.evaluate","params":{"expression":\' + $domExpr + \',"contextId":\' + $ctx + \',"returnByValue":true,"timeout":10000}}\') $cts.Token',
        "            $answer = CdpRecv $ws 3 $cts.Token",
        # dash#612 item 26: the page as rendered at the same instant (JPEG, bounded by CdpRecv's 16 MB).
        '            CdpSend $ws \'{"id":4,"method":"Page.captureScreenshot","params":{"format":"jpeg","quality":70}}\' $cts.Token',
        '            $shot = $null; try { $shot = ([regex]\'"data":"([A-Za-z0-9+/=]+)"\').Match((CdpRecv $ws 4 $cts.Token)).Groups[1].Value } catch { Note "dom snapshot ${seq}: no screenshot: $($_.Exception.Message)" }',
        "            $tid = $t.id -replace '[^A-Za-z0-9]', ''; if ($tid.Length -gt 8) { $tid = $tid.Substring(0, 8) }",
        '            $meta = \'{"seq":\' + $seq + \',"t":\' + ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000).ToString([Globalization.CultureInfo]::InvariantCulture) + \',"target":"\' + $tid + \'","trigger":"\' + $trigger + \'"}\'',
        '            if ($shot) { [IO.File]::WriteAllBytes(("$logs\\dom\\{0:D3}-{1}.jpg" -f $seq, $tid), [Convert]::FromBase64String($shot)) }',
        "            [IO.File]::WriteAllText((\"$logs\\dom\\{0:D3}-{1}.json\" -f $seq, $tid), ('{\"apiary\":' + $meta + ',' + $answer.Substring(1)), $utf8)",
        '        } catch { Note "dom snapshot ${seq}: $($_.Exception.Message)" } finally { $ws.Dispose(); $cts.Dispose() }',
        "    }",
        "}",
    ]


# #4793: when the start navigation has not committed this long after the
# browser started (the PASS runs fired 5-7 s in), it is re-issued once.
NAV_CHECK_AFTER = 12


def _nav_check_ps() -> list:
    """PowerShell (5.1): confirm over DevTools that a page shows an http(s)
    URL; if none does, open the URL once more in a new tab. Edge sometimes
    cancels its start navigation and never retries it (#4793)."""
    return [
        # dash#612 item 26: a DOM snapshot on each navigation, not only on the timer.
        "$navSeen = @{}; $navSnaps = 0",
        "function NavWatch {",
        f"    if ($navSnaps -ge {DOM_NAV_SNAPSHOTS}) {{ return }}",
        '    try { $targets = Invoke-RestMethod -Uri "http://127.0.0.1:$cdpPort/json/list" -TimeoutSec 2 -UseBasicParsing } catch { return }',
        "    $moved = $false",
        "    foreach ($t in @($targets | Where-Object { $_.type -eq 'page' -and $_.url -match '^https?://' })) { if ($navSeen[$t.id] -ne $t.url) { $navSeen[$t.id] = $t.url; $moved = $true } }",
        "    if ($moved) { $script:navSnaps++; $script:snapSeq++; DomSnapshot $script:snapSeq 'navigation' }",
        "}",
        "function NavCheck {",
        '    try { $targets = Invoke-RestMethod -Uri "http://127.0.0.1:$cdpPort/json/list" -TimeoutSec 5 -UseBasicParsing } catch { Note "navigation check: no DevTools answer"; return }',
        "    $pages = @($targets | Where-Object { $_.type -eq 'page' -and $_.url -match '^https?://' })",
        '    if ($pages.Count -gt 0) { Note "start navigation confirmed: $($pages[0].url)"; return }',
        "    Note 'start navigation not committed; opening the URL again'",
        '    try { [void](Invoke-RestMethod -Method Put -Uri ("http://127.0.0.1:$cdpPort/json/new?" + [uri]::EscapeDataString($url)) -TimeoutSec 5 -UseBasicParsing) } catch { Note "re-open failed: $($_.Exception.Message)" }',
        "}",
    ]


def url_launcher(url: str, browser: str, mode: str, duration: int) -> str:
    """The PowerShell script the guest runs (as the signed-in user, Medium IL,
    through the orchestrator's ordinary .ps1 path) for a URL run: start the
    browser with a network log, in "download" mode start the file it saved,
    and close the browser cleanly before the run ends so its log is complete."""
    check_url(url)
    if browser not in BROWSERS or mode not in ("open", "download"):
        raise RunOptionError("bad browser or mode")
    # Leave the guest time to close the browser and write its lists before the
    # orchestrator's observation window (duration) ends and it shuts down.
    close_after = max(15, int(duration) - 35)
    # #4338: in manual and hybrid runs `duration` is the session cap and the
    # host's stop key ends it earlier; the orchestrator then drops stop.flag.
    paths = ", ".join(f'"{p}"' for p in BROWSER_PATHS[browser])
    chromium = browser in ("edge", "chrome")
    process = {"edge": "msedge", "chrome": "chrome", "firefox": "firefox"}[browser]
    lines = [
        "$ErrorActionPreference = 'Continue'",
        # The orchestrator starts this script in a visible console; hide it so
        # the browser window is what the screenshots and the live view show.
        'try { Add-Type -Namespace Apiary -Name Win -MemberDefinition \'[DllImport("kernel32.dll")] public static extern System.IntPtr GetConsoleWindow(); [DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr h, int c);\'; [void][Apiary.Win]::ShowWindow([Apiary.Win]::GetConsoleWindow(), 0) } catch { }',
        f"$url = {_ps_quote(url)}",
        "$logs = 'C:\\Analysis\\Logs\\browser'",
        "New-Item -ItemType Directory -Force -Path $logs | Out-Null",
        'function Note($m) { Add-Content -LiteralPath "$logs\\launcher.log" "$(Get-Date -Format o) $m" }',
        # #4793: no proxy auto-detection for this script's own requests (the
        # DevTools calls on loopback). WPAD discovery in the guest takes longer
        # than their 5 s timeout, so every DOM snapshot logged "no DevTools answer".
        "[System.Net.WebRequest]::DefaultWebProxy = New-Object System.Net.WebProxy",
        f"$exe = @({paths}) | Where-Object {{ Test-Path -LiteralPath $_ }} | Select-Object -First 1",
        f"if (-not $exe) {{ Note 'browser {browser} is not installed'; exit 2 }}",
        "$downloads = Join-Path $env:USERPROFILE 'Downloads'",
        "$before = @{}",
        "Get-ChildItem -LiteralPath $downloads -File -Force -ErrorAction SilentlyContinue | ForEach-Object { $before[$_.Name] = $true }",
        # A disposable profile: a new browser process (never handed to an
        # instance already running for the persona), no background mode, and
        # nothing of it survives the run.
        "$bdir = Join-Path $env:TEMP ('bp-' + [guid]::NewGuid().ToString('N').Substring(0, 12))",
        "New-Item -ItemType Directory -Force -Path $bdir | Out-Null",
        f'Note "start {browser} $exe mode={mode}"',
    ]
    if chromium:
        lines += _dom_snapshot_ps(random.SystemRandom().randint(20000, 60000))
        lines += _nav_check_ps()
    if chromium:
        # #4862: --log-net-log makes Edge show "You're using an unsupported
        # command-line flag", a tell on the page and in every screenshot. Its
        # policy (CommandLineFlagSecurityWarningsEnabled) only takes effect on
        # managed Windows; --test-type is what Chromium checks before that
        # infobar, and the guests showed none with it (2026-12-19).
        lines.append(
            "$argv = @(\"--user-data-dir=$bdir\", '--no-first-run', '--no-default-browser-check', '--disable-background-mode', '--disable-features=msEdgeStartupBoost,msEdgeFREOnboarding', '--no-proxy-server', '--test-type', \"--log-net-log=$logs\\netlog.json\", '--net-log-capture-mode=Everything', \"--remote-debugging-port=$cdpPort\", '--new-window', $url)"
        )
    else:
        lines += [
            "$env:MOZ_LOG = 'timestamp,nsHttp:3'",
            '$env:MOZ_LOG_FILE = "$logs\\moz"',
            "$argv = @('-no-remote', '-profile', $bdir, '-new-window', $url)",
        ]
    lines += [
        "$p = Start-Process -FilePath $exe -ArgumentList $argv -PassThru",
        'Note "browser pid $($p.Id)"',
        f"$deadline = (Get-Date).AddSeconds({close_after})",
        f"$fallbackAt = (Get-Date).AddSeconds({min(45, max(10, close_after // 2))})",
        "$started = $null",
        f"$snapAt = (Get-Date).AddSeconds({DOM_SNAPSHOT_FIRST}); $snapSeq = 0; $timerSnaps = 0",
        f"$navAt = (Get-Date).AddSeconds({NAV_CHECK_AFTER}); $navChecked = $false",
        "while ((Get-Date) -lt $deadline) {",
        "    Start-Sleep -Seconds 2",
        "    if (Test-Path -LiteralPath 'C:\\Analysis\\stop.flag') { Note 'stop flag: closing early'; break }",
    ]
    if chromium:
        lines.append(
            "    if (-not $navChecked -and (Get-Date) -gt $navAt) { $navChecked = $true; NavCheck }"
        )
        lines.append("    NavWatch")
        lines.append(
            f"    if ((Get-Date) -gt $snapAt -and $timerSnaps -lt {DOM_SNAPSHOT_ROUNDS}) {{ $timerSnaps++; $snapSeq++; DomSnapshot $snapSeq 'timer'; $snapAt = (Get-Date).AddSeconds({DOM_SNAPSHOT_EVERY}) }}"
        )
    if mode == "download":
        lines += [
            "    if (-not $started) {",
            "        $new = Get-ChildItem -LiteralPath $downloads -File -Force -ErrorAction SilentlyContinue | Where-Object { -not $before.ContainsKey($_.Name) -and $_.Extension -notin '.crdownload', '.part', '.tmp', '.partial' -and $_.Name -ne 'open-link.ps1' } | Select-Object -First 1",
            "        if ($new) {",
            "            $size = $new.Length; Start-Sleep -Seconds 3; $new.Refresh()",
            '            if ($new.Length -eq $size) { Note "downloaded $($new.Name) $size bytes; starting it"; try { Start-Process -FilePath $new.FullName -WorkingDirectory $downloads; $started = $new.Name } catch { Note "start failed: $($_.Exception.Message)"; $started = \'failed\' } }',
            "        }",
            "    }",
            # The browser saved nothing (a first-run page or a download prompt
            # held it): the guest fetches the file itself, still inside the
            # guest and its network mode, and starts it. The log says which.
            "    if (-not $started -and (Get-Date) -gt $fallbackAt) {",
            "        $name = ([uri]$url).Segments[-1] -replace '[^A-Za-z0-9._-]', '_'",
            "        if (-not $name -or $name -eq '_') { $name = 'download.bin' }",
            "        $dest = Join-Path $downloads $name",
            '        try { Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing -TimeoutSec 30; Note "browser saved nothing; fetched $name in the guest ($((Get-Item $dest).Length) bytes); starting it"; Start-Process -FilePath $dest -WorkingDirectory $downloads; $started = $name } catch { Note "guest fetch failed: $($_.Exception.Message)"; $started = \'failed\' }',
            "    }",
        ]
    lines += [
        "}",
        "Get-ChildItem -LiteralPath $downloads -File -Force -ErrorAction SilentlyContinue | Where-Object { -not $before.ContainsKey($_.Name) -and $_.Name -ne 'open-link.ps1' } | ForEach-Object { $_.Name } | Set-Content -LiteralPath \"$logs\\downloads.txt\" -Encoding UTF8",
        *(["$snapSeq++; DomSnapshot $snapSeq 'close'"] if chromium else []),
        "Note 'closing the browser'",
        # Close the windows (the browser then exits cleanly and finishes its
        # network log), then wait for it before anything is forced.
        f"Get-Process -Name {process} -ErrorAction SilentlyContinue | Where-Object {{ $_.MainWindowHandle -ne 0 }} | ForEach-Object {{ [void]$_.CloseMainWindow() }}",
        "for ($i = 0; $i -lt 12; $i++) { if (-not (Get-Process -Id $p.Id -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Seconds 1 }",
        f"& taskkill.exe /im {process}.exe /t | Out-Null",
        "Start-Sleep -Seconds 3",
        'Note "browser exited: $(-not (Get-Process -Id $p.Id -ErrorAction SilentlyContinue))"',
        f"Get-Process -Name {process} -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue",
        # The host keeps only files that appeared during this run.
        "Get-ChildItem -LiteralPath $downloads -File -Force -ErrorAction SilentlyContinue | Where-Object { -not $before.ContainsKey($_.Name) -and $_.Name -ne 'open-link.ps1' } | ForEach-Object { $_.Name } | Set-Content -LiteralPath \"$logs\\downloads.txt\" -Encoding UTF8",
        "Note 'done'",
    ]
    return "\r\n".join(lines) + "\r\n"


def _netlog_events(path: Path, limit: int = 400000):
    """(constants, events) of a Chromium NetLog file. A file cut short (the
    browser killed before it wrote the end) is read event by event; a browser
    killed before it stitched the file leaves its events in
    `<file>.inprogress/` (constants.json + event_file_*.json), read the same way."""
    try:
        raw = path.read_bytes()[: 256 * 1024 * 1024].decode("utf-8", "replace")
    except OSError:
        raw = ""
    inprogress = path.with_name(path.name + ".inprogress")
    if not raw.strip() and inprogress.is_dir():
        parts = []
        constants = inprogress / "constants.json"
        if constants.is_file():
            parts.append(
                constants.read_bytes()[: 16 * 1024 * 1024]
                .decode("utf-8", "replace")
                .rstrip()
                .rstrip(",")
            )
        body = "".join(
            p.read_bytes()[: 128 * 1024 * 1024].decode("utf-8", "replace")
            for p in sorted(inprogress.glob("event_file_*.json"))[:200]
        )
        raw = (parts[0] if parts else '{"constants": {}') + ',\n"events": [\n' + body
    if not raw.strip():
        return {}, []
    try:
        doc = json.loads(raw)
        return doc.get("constants") or {}, (doc.get("events") or [])[:limit]
    except ValueError:
        pass
    constants, events = {}, []
    head, _, rest = raw.partition('"events": [')
    try:
        constants = json.loads(head.rstrip().rstrip(",") + "}").get("constants") or {}
    except ValueError:
        constants = {}
    for line in rest.splitlines():
        line = line.strip().rstrip(",")
        if line.startswith("{"):
            try:
                events.append(json.loads(line))
            except ValueError:
                continue
        if len(events) >= limit:
            break
    return constants, events


def _status_of(headers: list) -> int:
    for line in headers or []:
        m = (
            re.match(r"^(?:HTTP/\S+\s+)?(\d{3})\b", str(line))
            if str(line).startswith("HTTP/")
            else re.match(r"^:status:\s*(\d{3})", str(line))
        )
        if m:
            return int(m.group(1))
    return 0


def parse_netlog(path: Path, target: str) -> dict:
    """Navigation chain, headers per hop and the request list from a Chromium
    NetLog (--net-log-capture-mode=Everything)."""
    constants, events = _netlog_events(path)
    names = {v: k for k, v in (constants.get("logEventTypes") or {}).items()}
    requests: dict = {}
    order: list = []
    for ev in events:
        name = names.get(ev.get("type"), "")
        src = (ev.get("source") or {}).get("id")
        params = ev.get("params") or {}
        if name == "URL_REQUEST_START_JOB" and params.get("url"):
            req = requests.get(src)
            if req is None:
                req = requests[src] = {"hops": [], "time": ev.get("time")}
                order.append(src)
            req["hops"].append(
                {
                    "url": str(params["url"])[:2048],
                    "method": params.get("method", ""),
                    "request_headers": [],
                    "response_headers": [],
                    "status": 0,
                    "redirect_to": "",
                }
            )
        elif src in requests and requests[src]["hops"]:
            hop = requests[src]["hops"][-1]
            if name in (
                "HTTP_TRANSACTION_SEND_REQUEST_HEADERS",
                "HTTP_TRANSACTION_HTTP2_SEND_REQUEST_HEADERS",
                "HTTP_TRANSACTION_QUIC_SEND_REQUEST_HEADERS",
            ):
                headers = params.get("headers") or []
                if isinstance(headers, dict):
                    headers = [f"{k}: {v}" for k, v in headers.items()]
                if params.get("line"):
                    headers = [str(params["line"]).strip()] + list(headers)
                hop["request_headers"] = [str(h)[:4096] for h in headers][:200]
            elif name == "HTTP_TRANSACTION_READ_RESPONSE_HEADERS":
                hop["response_headers"] = [str(h)[:4096] for h in (params.get("headers") or [])][
                    :200
                ]
                hop["status"] = _status_of(hop["response_headers"])
            elif name == "URL_REQUEST_REDIRECTED":
                hop["redirect_to"] = str(params.get("location") or "")[:2048]
    chain_src = next(
        (src for src in order if requests[src]["hops"][0]["url"].rstrip("/") == target.rstrip("/")),
        None,
    )
    if chain_src is None:
        chain_src = next(
            (
                src
                for src in order
                if requests[src]["hops"][0]["url"].startswith(target.split("#")[0])
            ),
            None,
        )
    chain = requests[chain_src]["hops"][:MAX_HOPS] if chain_src is not None else []
    listing = []
    for src in order[:MAX_REQUESTS]:
        req = requests[src]
        last = req["hops"][-1]
        listing.append(
            {
                "url": req["hops"][0]["url"],
                "final_url": last["url"],
                "method": last["method"],
                "status": last["status"],
                "redirects": len(req["hops"]) - 1,
                "content_type": next(
                    (
                        h.split(":", 1)[1].strip()
                        for h in last["response_headers"]
                        if h.lower().startswith("content-type:")
                    ),
                    "",
                ),
            }
        )
    return {
        "source": "chromium-netlog",
        "chain": chain,
        "final_url": chain[-1]["url"] if chain else "",
        "requests": listing,
        "request_count": len(order),
        "events": len(events),
    }


def parse_moz_log(directory: Path, target: str) -> dict:
    """Request and response header blocks from Firefox's nsHttp log
    (MOZ_LOG=nsHttp:3). Firefox logs both per transaction in order; a request
    is paired with the next response on the same thread."""
    blocks: list = []
    for path in sorted(directory.glob("moz*"))[:20]:
        try:
            lines = path.read_bytes()[: 128 * 1024 * 1024].decode("utf-8", "replace").splitlines()
        except OSError:
            continue
        current = None
        for line in lines:
            m = re.search(r"\[(?:Parent|Socket)[^\]]*\]: [A-Z]/nsHttp\s(.*)$", line)
            if not m:
                continue
            body = m.group(1)
            if body.strip() in ("http request [", "http response ["):
                current = {"kind": body.split()[1], "lines": []}
            elif body.strip() == "]" and current is not None:
                blocks.append(current)
                current = None
            elif current is not None:
                current["lines"].append(body.strip()[:4096])
    hops, pending = [], []
    for block in blocks:
        if block["kind"] == "request" and block["lines"]:
            first = block["lines"][0].split()
            host = next(
                (
                    ln.split(":", 1)[1].strip()
                    for ln in block["lines"]
                    if ln.lower().startswith("host:")
                ),
                "",
            )
            path = first[1] if len(first) > 1 else ""
            url = path if path.startswith("http") else (f"https://{host}{path}" if host else path)
            pending.append(
                {
                    "url": url[:2048],
                    "method": first[0] if first else "",
                    "request_headers": block["lines"][:200],
                    "response_headers": [],
                    "status": 0,
                    "redirect_to": "",
                }
            )
        elif block["kind"] == "response" and pending:
            hop = pending.pop(0)
            hop["response_headers"] = block["lines"][:200]
            hop["status"] = _status_of(block["lines"])
            hop["redirect_to"] = next(
                (
                    ln.split(":", 1)[1].strip()
                    for ln in block["lines"]
                    if ln.lower().startswith("location:")
                ),
                "",
            )
            hops.append(hop)
    hops += pending
    chain = []
    want = target
    for hop in hops:
        if hop["url"].rstrip("/") == want.rstrip("/") and len(chain) < MAX_HOPS:
            chain.append(hop)
            if not hop["redirect_to"]:
                break
            want = hop["redirect_to"] if hop["redirect_to"].startswith("http") else want
    listing = [
        {
            "url": h["url"],
            "final_url": h["url"],
            "method": h["method"],
            "status": h["status"],
            "redirects": 0,
            "content_type": next(
                (
                    ln.split(":", 1)[1].strip()
                    for ln in h["response_headers"]
                    if ln.lower().startswith("content-type:")
                ),
                "",
            ),
        }
        for h in hops[:MAX_REQUESTS]
    ]
    return {
        "source": "firefox-nshttp-log",
        "chain": chain,
        "final_url": chain[-1]["url"] if chain else "",
        "requests": listing,
        "request_count": len(hops),
        "pairing": "request and response blocks paired in log order",
    }


def browser_data(out_dir: Path, target: dict, browser: str) -> dict:
    """What the guest's browser saw (#4221), from the collected Logs\\browser."""
    logs = out_dir / "browser"
    data = {
        "url": target.get("url", ""),
        "mode": target.get("mode", ""),
        "browser": browser,
        "chain": [],
        "requests": [],
    }
    if (logs / "netlog.json").is_file():
        data.update(parse_netlog(logs / "netlog.json", target.get("url", "")))
    elif logs.is_dir() and any(logs.glob("moz*")):
        data.update(parse_moz_log(logs, target.get("url", "")))
    else:
        data["source"] = "none"
        data["note"] = "the browser wrote no network log"
    data["launcher_log"] = csv_lines(logs / "launcher.log", 100)
    return data


def collect_downloads(
    disk: Path, job: str, wanted: set, exclude: tuple = (LAUNCHER_NAME,)
) -> list[dict]:
    """Files the guest's browser saved to a user's Downloads folder, read off
    the stopped guest's disk (never executed on the host), stored by SHA-256 in
    RUN_DOWNLOADS_DIR, where the payload inventory lists them as
    "sandbox-download" payloads. Bounded in count and size."""
    import hashlib
    import tempfile

    found: list[dict] = []
    if not RUN_DOWNLOADS_DIR.is_dir() or not wanted:
        return found
    env = dict(os.environ, LIBGUESTFS_BACKEND=os.environ.get("LIBGUESTFS_BACKEND", "direct"))
    # Names come from the guest: plain file names only.
    names = [
        n
        for n in wanted
        if n
        and len(n) <= 200
        and "/" not in n
        and "\\" not in n
        and n not in (".", "..")
        and not any(ord(c) < 32 for c in n)
    ]
    with tempfile.TemporaryDirectory() as tmp:
        users = subprocess.run(
            ["virt-ls", "-a", str(disk), "/Users"],
            capture_output=True,
            text=True,
            timeout=600,
            env=env,
        )
        if users.returncode != 0:
            log(f"downloads: listing /Users failed: {users.stderr.strip()[:300]}")
            return found
        for user in users.stdout.splitlines():
            user = user.strip()
            if (
                not user
                or user in ("Public", "Default", "Default User", "All Users", "desktop.ini")
                or "/" in user
            ):
                continue
            dest = Path(tmp) / f"u{len(list(Path(tmp).iterdir()))}"
            dest.mkdir()
            for name in names:
                subprocess.run(
                    [
                        "virt-copy-out",
                        "-a",
                        str(disk),
                        f"/Users/{user}/Downloads/{name}",
                        str(dest),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=600,
                    env=env,
                )
        total = 0
        for path in sorted(Path(tmp).rglob("*")):
            if len(found) >= MAX_DOWNLOADS:
                break
            if (
                path.is_symlink()
                or not path.is_file()
                or path.name in exclude
                or path.name not in wanted
            ):
                continue
            size = path.stat().st_size
            if size == 0 or size > MAX_DOWNLOAD_FILE or total + size > MAX_DOWNLOAD_TOTAL:
                found.append(
                    {
                        "name": path.name[:200],
                        "size": size,
                        "kept": False,
                        "reason": "over the size limit",
                    }
                )
                continue
            data = path.read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            dest = RUN_DOWNLOADS_DIR / sha
            if not dest.exists():
                part = RUN_DOWNLOADS_DIR / f".{sha}.{os.getpid()}.part"
                part.write_bytes(data)
                part.chmod(0o444)
                os.replace(part, dest)
            total += size
            found.append({"name": path.name[:200], "size": size, "sha256": sha, "kept": True})
    return found


def main(argv=None) -> int:
    """`winsbx.py url-launcher --marker REQUEST --out FILE`: writes the guest
    launcher of a URL run's request marker (process-windows-web-requests.sh
    calls this in place of resolving a sample)."""
    import argparse

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("url-launcher")
    p.add_argument("--marker", required=True)
    p.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    text = Path(args.marker).read_text()[:65536]
    try:
        target = parse_marker_target(text)
        if target["kind"] != "url":
            raise RunOptionError("not a URL run")
        options = normalize_options(
            parse_marker(text),
            int(os.environ.get("RUN_DURATION_WINDOWS_DEFAULT_SECONDS", "120")),
            int(os.environ.get("RUN_DURATION_WINDOWS_MAX_SECONDS", "600")),
            url_run=True,
        )
        seconds = options["duration_seconds"]
        if options["control_mode"] != "automatic":
            seconds += options["extend_max_seconds"] + BOOT_ALLOWANCE_SECONDS
        script = url_launcher(target["url"], options["browser"], target["mode"], seconds)
    except RunOptionError as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    out = Path(args.out)
    tmp = out.with_name(f".{out.name}.new")
    tmp.write_text(script)
    tmp.chmod(0o400)
    os.replace(tmp, out)
    print(f"launcher for {target['sha256'][:16]} ({options['browser']}, {target['mode']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
