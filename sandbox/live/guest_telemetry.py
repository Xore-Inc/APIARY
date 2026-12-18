#!/usr/bin/env python3
"""The Windows guest's live telemetry channel, host side (#4370).

The Windows sandbox guest has one way to talk to the host while a run goes: a
one-way serial line. The guest's collector (sandbox/windows/orchestrate/
guest-telemetry.cs, started by the in-guest orchestrator at every logon) tails
the Sysmon log and writes each event to COM1; QEMU hands COM1's output to a
unix socket on this host (render-domain.py, `<serial type='unix'>`). Nothing
goes the other way: the guest's receive line is never written, there is no
network path and no credential in the guest.

Why a 16550 COM port and not virtio-serial: the Windows domain is built
without any virtio device on purpose (decoy realism, render-domain.py): a Red
Hat 1AF4 PCI device and its driver are a VM tell any sample can enumerate, and
the images carry no virtio driver. A COM port is ordinary PC hardware (PNP0501,
inbox serial.sys) and is what the Linux guest monitor already uses.

Everything that arrives is untrusted guest data (a sample with SYSTEM can open
the port too, if it kills the collector first, and write anything):

  frame   "APIARYZ <crc32 hex> <base64 of raw-deflated JSON>", one per line; the
          checksum is over the inflated JSON; one message, or (#4370 full
          capture) an "evs" batch of up to MAX_BATCH events, each checked alone;
  bounds  line length (MAX_FRAME), inflated size (MAX_JSON), lines and bytes per
          second (token buckets), total output per run (MAX_OUTPUT); whatever is
          over a bound is dropped and counted by reason, never queued;
  fields  only known message kinds and known Sysmon fields, every string
          length-capped, every number checked; the JSON this module writes is
          its own, never the guest's bytes.

`pump` (run by run_sample.py for the length of a run) reads the socket and
appends the normalized events to <out>/telemetry.jsonl, which live_feed.py
follows like any other source (feed key `telemetry`). It reconnects when the
socket goes away and comes back (the guest's reboot keeps the QEMU process, so
normally the stream simply continues with the next boot's `hello`).

`Scope` (#4400) gives every event its `origin`: "sample" (the detonated sample's
process tree: the processes it started, what they started, and what runs the
files it wrote, such as a Run key's command at the next boot; for a URL run the
browser the launcher started and everything below it), "tooling" (the sandbox's
own orchestrator, collector, launcher and exports), "baseline" (a process the
guest image starts on its own, from the per-image baseline of benign runs) or
"system" (anything else). Processes are followed by Sysmon's ProcessGuid, so a
reused pid never inherits another process's origin. Behaviour tags and key
findings count only "sample"; nothing is dropped.

`crosscheck` compares, after the run, what arrived live with the guest's
end-of-run Sysmon export (the authoritative record): every record id missing
live, any id seen live but not in the export, arrival latency, per boot.

Stdlib only.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import signal
import socket
import sys
import time
import zlib
from datetime import UTC, datetime
from pathlib import Path

MAX_FRAME = 160 * 1024  # one encoded line, bytes
MAX_JSON = 96 * 1024  # one inflated message, bytes
MAX_OUTPUT = 512 * 1024 * 1024  # telemetry.jsonl per run (#4370 full capture: ~0.7 KiB an event)
LINES_PER_SEC, LINES_BURST = 1500, 4000
BYTES_PER_SEC, BYTES_BURST = 4 * 1024 * 1024, 8 * 1024 * 1024
STATS_EVERY = 2.0
MAX_DATA_KEYS = 48
MAX_VALUE = 8192
FRAME = re.compile(rb"APIARYZ ([0-9a-f]{8}) ([A-Za-z0-9+/=]{4,%d})" % MAX_FRAME)
KEY = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
MESSAGE_KINDS = ("hello", "ev", "evs", "tick", "note")
MAX_BATCH = 500  # events in one "evs" frame
DROP_REASONS = ("noise", "too_long", "bad_frame", "bad_crc", "bad_json", "unknown", "rate", "cap")

# The guest's own instrumentation: the orchestrator and everything it starts in
# C:\Analysis, the collector, the tools the orchestrator runs before and after
# the sample. Shown, marked `tooling`, never counted as the sample's behaviour
# (the same list winsbx.behaviour_from_sysmon uses for the end-of-run tree).
TOOLING = re.compile(
    r"\\analysis\\|autorunsc|\\wevtutil\.exe|\\sysmon64\.exe|\\microsoft\\devicesync\\devsyncsvc\.exe|"
    r"\\csc\.exe.*devsyncsvc|\\cvtres\.exe",
    re.I,
)
# The orchestrator's one-shot task that starts the sample at medium integrity
# (its file and its TaskCache keys are written by svchost, not by the orchestrator).
ORCH_TASK = re.compile(r"\\onedrive standalone update task-s-1-5-21", re.I)

TOOLING_CHILDREN = {
    "csc.exe",
    "cvtres.exe",
    "conhost.exe",
    "netstat.exe",
    "autorunsc64.exe",
    "wevtutil.exe",
}
# #4400: what a URL run's launcher (open-link.ps1) starts for itself: Add-Type's
# compiler, its console host and the taskkill that closes the browser. Anything
# else it starts (the browser, or in download mode the file it saved) is the sample.
LAUNCHER_HELPERS = {"csc.exe", "cvtres.exe", "conhost.exe", "taskkill.exe"}
# The launcher's own browser log (--log-net-log): written by the browser, asked for by the sandbox.
LAUNCHER_LOGS = re.compile(r"^[a-z]:\\analysis\\logs\\browser\\", re.I)
ORIGINS = ("sample", "tooling", "baseline", "system")
MAX_SCOPE = 200_000  # processes and written paths remembered per run

SYSMON_NAMES = {
    1: "process created",
    2: "file creation time changed",
    3: "network connection",
    4: "Sysmon state changed",
    5: "process ended",
    6: "driver loaded",
    7: "image loaded",
    8: "remote thread created",
    9: "raw disk read",
    10: "process accessed",
    11: "file created",
    12: "registry key created or deleted",
    13: "registry value set",
    14: "registry key or value renamed",
    15: "file stream created",
    16: "Sysmon configuration changed",
    17: "named pipe created",
    18: "named pipe connected",
    19: "WMI event filter",
    20: "WMI event consumer",
    21: "WMI consumer bound to filter",
    22: "DNS query",
    23: "file deleted (archived)",
    24: "clipboard changed",
    25: "process tampering",
    26: "file deleted",
    27: "executable file blocked",
    28: "file shredding blocked",
    29: "executable file detected",
    255: "Sysmon error",
}


def clean(value, limit: int) -> str:
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    text = "".join(ch for ch in text[:limit] if ch >= " " or ch in "\t")
    return text


def num(value, default=None):
    """An int from a Sysmon field (numbers arrive as text); default otherwise."""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value if -(2**63) <= value < 2**63 else default
    if isinstance(value, str) and re.fullmatch(r"-?\d{1,19}", value.strip()):
        return int(value.strip())
    return default


def base(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1]


def sysmon_time(text) -> float:
    """Sysmon's UtcTime ("2026-12-05 06:01:02.345") or an ISO time -> epoch, 0.0 if neither."""
    if isinstance(text, (int, float)) and not isinstance(text, bool):
        return float(text) if 0 < text < 4e9 else 0.0
    s = clean(text, 40).strip().replace(" ", "T", 1)
    s = re.sub(r"(\.\d{6})\d+", r"\1", s).replace("Z", "+00:00")
    try:
        stamp = datetime.fromisoformat(s)
    except ValueError:
        return 0.0
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=UTC)
    return stamp.timestamp()


def bounded_data(raw) -> dict:
    """Sysmon's EventData as {Name: text}: known-shaped names only, values capped."""
    out = {}
    if not isinstance(raw, dict):
        return out
    for key, value in raw.items():
        if len(out) >= MAX_DATA_KEYS:
            break
        if (
            isinstance(key, str)
            and KEY.fullmatch(key)
            and isinstance(value, (str, int, float))
            and not isinstance(value, bool)
        ):
            out[key] = clean(value, MAX_VALUE)
    return out


def is_tooling(*texts: str) -> bool:
    return bool(TOOLING.search(" ".join(t for t in texts if t)))


def sysmon_to_feed(
    eid: int, data: dict, t: float, rid: int | None = None, source: str = "guest"
) -> dict:
    """One Sysmon event as the workspace's feed event. The same mapping serves
    the live channel and the end-of-run export, so the two can be compared and
    the replay fills gaps with events of the same shape."""
    d = bounded_data(data)
    image = d.get("Image", "")
    ev = {"source": source, "eid": eid, "t": round(t, 3) if t else None}
    if rid is not None:
        ev["rid"] = rid
    pid = num(d.get("ProcessId"))
    if eid == 1:
        ev.update(
            k="proc",
            pid=pid if pid is not None else -1,
            ppid=num(d.get("ParentProcessId"), 0),
            name=clean(base(image), 256),
            exe=clean(image, 4096),
            cmd=clean(d.get("CommandLine", ""), 4096),
            cwd=clean(d.get("CurrentDirectory", ""), 1024),
            user=clean(d.get("User", ""), 128),
            integrity=clean(d.get("IntegrityLevel", ""), 32),
            parent_exe=clean(d.get("ParentImage", ""), 4096),
            parent_cmd=clean(d.get("ParentCommandLine", ""), 4096),
            hashes=clean(d.get("Hashes", ""), 512),
            guid=clean(d.get("ProcessGuid", ""), 64),
            company=clean(d.get("Company", ""), 256),
            description=clean(d.get("Description", ""), 256),
            original_name=clean(d.get("OriginalFileName", ""), 256),
        )
        ev["tooling"] = is_tooling(image, ev["cmd"]) or is_tooling(
            ev["parent_exe"], ev["parent_cmd"]
        )
    elif eid == 5:
        ev.update(
            k="proc_exit",
            pid=pid if pid is not None else -1,
            exe=clean(image, 4096),
            name=clean(base(image), 256),
        )
    elif eid in (11, 23, 26, 15, 2, 29):
        op = {
            11: "create",
            23: "delete",
            26: "delete",
            15: "stream",
            2: "time_change",
            29: "executable",
        }[eid]
        ev.update(
            k="file",
            op=op,
            path=clean(d.get("TargetFilename", ""), 4096),
            process=clean(image, 4096),
            pid=pid,
            hashes=clean(d.get("Hashes", d.get("Hash", "")), 512),
        )
        # The path counts too: the export's events (the replay's gap fill) have no
        # pid context, and the collector's executable or C:\Analysis are the sandbox's own.
        ev["tooling"] = (
            is_tooling(image) or is_tooling(ev["path"]) or bool(ORCH_TASK.search(ev["path"]))
        )
    elif eid in (12, 13, 14):
        etype = clean(d.get("EventType", ""), 32)
        op = {
            "CreateKey": "create",
            "DeleteKey": "delete",
            "DeleteValue": "delete_value",
            "SetValue": "set",
            "RenameKey": "rename",
        }.get(etype, etype.lower() or "change")
        ev.update(
            k="reg",
            op=op,
            key=clean(d.get("TargetObject", ""), 4096),
            details=clean(d.get("Details", ""), 4096),
            new_name=clean(d.get("NewName", ""), 4096),
            process=clean(image, 4096),
            pid=pid,
        )
        ev["tooling"] = is_tooling(image) or bool(ORCH_TASK.search(ev["key"]))
    elif eid == 3:
        ev.update(
            k="gnet",
            proto=clean(d.get("Protocol", ""), 8),
            initiated=d.get("Initiated", "").lower() == "true",
            src=clean(d.get("SourceIp", ""), 64),
            sport=num(d.get("SourcePort")),
            dst=clean(d.get("DestinationIp", ""), 64),
            dport=num(d.get("DestinationPort")),
            dst_host=clean(d.get("DestinationHostname", ""), 256),
            process=clean(image, 4096),
            pid=pid,
            user=clean(d.get("User", ""), 128),
        )
        ev["tooling"] = is_tooling(image)
    elif eid == 22:
        ev.update(
            k="gdns",
            qname=clean(d.get("QueryName", ""), 253),
            status=num(d.get("QueryStatus"), -1),
            results=clean(d.get("QueryResults", ""), 2048),
            process=clean(image, 4096),
            pid=pid,
        )
        ev["tooling"] = is_tooling(image)
    else:
        source_image = d.get("SourceImage", "")
        target = (
            d.get("TargetImage")
            or d.get("ImageLoaded")
            or d.get("PipeName")
            or d.get("Device")
            or d.get("Destination")
            or d.get("Query")
            or ""
        )
        ev.update(
            k="gsys",
            what=SYSMON_NAMES.get(eid, f"Sysmon event {eid}"),
            process=clean(image or source_image, 4096),
            pid=pid if pid is not None else num(d.get("SourceProcessId")),
            target=clean(target, 4096),
            target_pid=num(d.get("TargetProcessId")),
            access=clean(d.get("GrantedAccess", ""), 32),
            signed=clean(d.get("Signed", ""), 8),
            signature=clean(d.get("Signature", ""), 256),
        )
        ev["tooling"] = is_tooling(image or source_image)
    ev["data"] = d
    return ev


# --- origin: the sample's tree, the sandbox's tooling, the image's baseline (#4400) -----------

_USER_DIR = re.compile(r"([a-z]:\\users\\)[^\\\"]+", re.I)
_GUID = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", re.I)
_HEXRUN = re.compile(r"[0-9a-f]*\d[0-9a-f]*", re.I)
_DIGITS = re.compile(r"\d+")


def norm_baseline(text: str) -> str:
    """A command line or image path with what changes from run to run taken out:
    case, the user's profile name, GUIDs, hex ids and numbers, repeated spaces."""
    t = clean(text, 2048).lower()
    t = _USER_DIR.sub(r"\1*", t)
    t = _GUID.sub("{guid}", t)
    t = " ".join(
        _DIGITS.sub("0", _HEXRUN.sub(lambda m: "#" if len(m.group(0)) >= 4 else m.group(0), w))
        for w in t.split()
    )
    return t[:1024]


class Baseline:
    """The guest image's benign background processes (sandbox/windows/orchestrate/
    baseline/<image>.json, measured from benign runs): normalized image and
    command line, or the image with "*" for any command line."""

    def __init__(self, data: dict | None = None):
        self.exact: set = set()
        self.images: set = set()
        self.any_cmd: set = set()
        for entry in ((data or {}).get("processes") or [])[:20000]:
            if not isinstance(entry, dict) or not isinstance(entry.get("image"), str):
                continue
            image = norm_baseline(entry["image"])
            cmd = entry.get("cmd")
            self.images.add(image)
            if cmd == "*":
                self.any_cmd.add(image)
            elif isinstance(cmd, str):
                self.exact.add((image, norm_baseline(cmd)))

    def __bool__(self) -> bool:
        return bool(self.images)

    def process(self, image: str, cmd: str) -> bool:
        image = norm_baseline(image)
        return image in self.any_cmd or (image, norm_baseline(cmd)) in self.exact

    def image(self, image: str) -> bool:
        return norm_baseline(image) in self.images


def load_baseline(path) -> Baseline:
    try:
        raw = Path(path).read_text(encoding="utf-8")[:16_000_000]
        return Baseline(json.loads(raw))
    except (OSError, ValueError, TypeError):
        return Baseline()


class Scope:
    """Follows the run's processes as their events arrive (in Sysmon record order)
    and gives each event its origin (see the module docstring). The same class
    serves the live pump and the end-of-run export, so both say the same."""

    def __init__(
        self, sample_name: str = "", launcher: bool = False, baseline: Baseline | None = None
    ):
        self.name = clean(sample_name, 260).lower()
        self.launcher = bool(launcher) and bool(self.name)
        self.baseline = baseline or Baseline()
        self.procs: dict = {}  # process key -> origin
        self.helpers: set = set()  # tooling processes whose helper children are tooling too
        self.launchers: set = set()  # the URL run's launcher process(es)
        self.written: set = set()  # paths the sample's tree wrote, lower case
        self.found = False

    @staticmethod
    def _key(guid, boot: int, pid) -> str:
        guid = str(guid or "").strip("{} ").lower()
        if guid and guid != "00000000-0000-0000-0000-000000000000":
            return guid
        return f"{boot}:{pid}" if isinstance(pid, int) and not isinstance(pid, bool) else ""

    def _remember(self, key: str, origin: str) -> None:
        if key and (key in self.procs or len(self.procs) < MAX_SCOPE):
            self.procs[key] = origin

    def tooling_pids(self, boot: int, pids) -> None:
        """The hello's tooling list: the orchestrator, whose own start the cleared log no longer holds."""
        for pid in pids:
            if isinstance(pid, int) and pid > 0:
                key = self._key("", boot, pid)
                self._remember(key, "tooling")
                self.helpers.add(key)

    def _lookup(self, guid, boot: int, pid):
        """(key, origin) of a process by its guid, else by this boot's pid."""
        key = self._key(guid, boot, pid)
        if key in self.procs:
            return key, self.procs[key]
        fallback = self._key("", boot, pid)
        if fallback and fallback in self.procs:
            return fallback, self.procs[fallback]
        return key, None

    def _is_root(self, exe: str, cmd: str) -> bool:
        return bool(self.name) and (exe.endswith("\\" + self.name) or self.name in cmd)

    def _runs_written(self, exe: str, cmd: str) -> bool:
        return exe in self.written or any(path in cmd for path in self.written if len(path) > 8)

    def classify(self, ev: dict, boot: int = 1) -> str:
        """Sets ev["origin"] (and ev["tooling"] to match) and returns it; "" for non-process kinds."""
        k = ev.get("k")
        if k not in ("proc", "proc_exit", "file", "reg", "gnet", "gdns", "gsys"):
            return ""
        data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
        pid = ev.get("pid") if isinstance(ev.get("pid"), int) else None
        if k == "proc":
            origin = self._process(ev, data, boot, pid)
        else:
            key, origin = self._lookup(
                data.get("ProcessGuid") or data.get("SourceProcessGuid"), boot, pid
            )
            if origin is None:
                image = str(ev.get("process") or ev.get("exe") or "")
                origin = (
                    "baseline"
                    if (self.baseline and image and self.baseline.image(image))
                    else "system"
                )
            if origin != "sample" and ev.get("tooling"):
                origin = "tooling"
            if k == "file" and origin == "sample":
                path = str(ev.get("path", ""))
                if LAUNCHER_LOGS.search(path):
                    origin = "tooling"
                elif (
                    ev.get("op") in ("create", "stream", "executable")
                    and path
                    and len(self.written) < MAX_SCOPE
                ):
                    self.written.add(path.lower())
            if k == "proc_exit" and key in self.procs:
                del self.procs[key]
                self.helpers.discard(key)
                self.launchers.discard(key)
        ev["origin"] = origin
        if "tooling" in ev or origin == "tooling":
            ev["tooling"] = origin == "tooling"
        return origin

    def _process(self, ev: dict, data: dict, boot: int, pid) -> str:
        key = self._key(ev.get("guid") or data.get("ProcessGuid"), boot, pid)
        parent, parent_origin = self._lookup(data.get("ParentProcessGuid"), boot, ev.get("ppid"))
        name = str(ev.get("name", "")).lower()
        exe = str(ev.get("exe", "")).lower()
        cmd = str(ev.get("cmd", "")).lower()
        if self.launcher and name in ("powershell.exe", "pwsh.exe") and self._is_root(exe, cmd):
            origin = "tooling"  # the URL run's launcher itself
            self.launchers.add(key)
        elif parent in self.launchers:
            origin = (
                "tooling" if name in LAUNCHER_HELPERS else "sample"
            )  # the browser, or the file it saved
        elif parent_origin == "sample":
            origin = "sample"
        elif not self.launcher and self._is_root(exe, cmd):
            origin = "sample"
        elif self.written and self._runs_written(exe, cmd):
            origin = "sample"  # runs what the sample wrote (a Run key's command, a task)
        elif ev.get("tooling") or (parent in self.helpers and name in TOOLING_CHILDREN):
            origin = "tooling"
        elif self.baseline and self.baseline.process(exe, cmd):
            origin = "baseline"
        else:
            origin = "system"
        if origin == "sample":
            self.found = True
        elif origin == "tooling" and key not in self.launchers:
            self.helpers.add(key)
        self._remember(key, origin)
        return origin


def parse_frame(line: bytes):
    """(message dict, None) for a good frame, (None, drop reason) otherwise."""
    at = line.find(b"APIARYZ ")
    if at < 0:
        return None, "noise"
    m = FRAME.fullmatch(line[at:].strip())
    if not m:
        return None, "bad_frame"
    try:
        packed = base64.b64decode(m.group(2), validate=True)
        inflater = zlib.decompressobj(-15)
        raw = inflater.decompress(packed, MAX_JSON)
        if inflater.unconsumed_tail:
            return None, "too_long"
    except (binascii.Error, ValueError, zlib.error):
        return None, "bad_frame"
    if f"{zlib.crc32(raw) & 0xFFFFFFFF:08x}" != m.group(1).decode():
        return None, "bad_crc"
    try:
        msg = json.loads(raw)
    except ValueError:
        return None, "bad_json"
    if not isinstance(msg, dict) or msg.get("k") not in MESSAGE_KINDS:
        return None, "unknown"
    return msg, None


def normalize(msg: dict, arrived: float, boot: int):
    """A checked guest message -> the event this host writes, or None."""
    k = msg.get("k")
    if k == "ev":
        eid, rid = num(msg.get("id")), num(msg.get("rid"))
        if eid is None or not 0 < eid < 256 or rid is None or rid < 0:
            return None
        ev = sysmon_to_feed(eid, msg.get("d"), sysmon_time(msg.get("t")), rid)
        ev["boot"] = boot
        ev["ht"] = round(arrived, 3)
        return ev
    if k == "hello":
        return {
            "k": "boot",
            "source": "guest",
            "t": round(arrived, 3),
            "boot": max(0, min(num(msg.get("boot"), 0), 99)),
            "since": max(0, num(msg.get("since"), 0)),
            "collector_pid": num(msg.get("pid"), 0),
            "port": clean(msg.get("port", ""), 16),
            "version": clean(msg.get("v", ""), 16),
            "ht": round(arrived, 3),
        }
    if k == "tick":
        return {
            "k": "telemetry",
            "source": "guest",
            "t": round(arrived, 3),
            "boot": boot,
            "sent_rid": max(0, num(msg.get("rid"), 0)),
            "head_rid": max(0, num(msg.get("head"), 0)),
            "own_skipped": max(0, num(msg.get("own"), 0)),
            "guest_errors": max(0, num(msg.get("err"), 0)),
        }
    if k == "note":
        return {
            "k": "note",
            "source": "guest",
            "t": round(arrived, 3),
            "msg": "guest collector: " + clean(msg.get("msg", ""), 512),
        }
    return None


FEED_KINDS = {
    "proc",
    "proc_exit",
    "file",
    "reg",
    "gnet",
    "gdns",
    "gsys",
    "boot",
    "telemetry",
    "note",
    "telemetry_host",
}
_FEED_FIELDS = {
    "str": {
        "source": 16,
        "name": 256,
        "exe": 4096,
        "cmd": 4096,
        "cwd": 1024,
        "user": 128,
        "integrity": 32,
        "parent_exe": 4096,
        "parent_cmd": 4096,
        "hashes": 512,
        "guid": 64,
        "company": 256,
        "description": 256,
        "original_name": 256,
        "op": 32,
        "path": 4096,
        "process": 4096,
        "key": 4096,
        "details": 4096,
        "new_name": 4096,
        "proto": 8,
        "src": 64,
        "dst": 64,
        "dst_host": 256,
        "qname": 253,
        "results": 2048,
        "what": 128,
        "target": 4096,
        "access": 32,
        "signed": 8,
        "signature": 256,
        "port": 16,
        "version": 16,
        "msg": 1024,
        "origin": 16,
    },
    "int": (
        "pid",
        "ppid",
        "rid",
        "eid",
        "boot",
        "sport",
        "dport",
        "status",
        "target_pid",
        "since",
        "collector_pid",
        "sent_rid",
        "head_rid",
        "own_skipped",
        "guest_errors",
    ),
    "bool": ("tooling", "initiated"),
}


def from_feed_line(line: bytes):
    """One line of telemetry.jsonl (written by `pump`) re-checked for the feed:
    the file is this host's, but it is checked again rather than trusted."""
    try:
        ev = json.loads(line)
    except ValueError:
        return None
    if not isinstance(ev, dict) or ev.get("k") not in FEED_KINDS:
        return None
    out = {"k": ev["k"]}
    for key in ("t", "ht"):
        if isinstance(ev.get(key), (int, float)) and not isinstance(ev.get(key), bool):
            out[key] = ev[key]
    for key, limit in _FEED_FIELDS["str"].items():
        if isinstance(ev.get(key), str):
            out[key] = clean(ev[key], limit)
    for key in _FEED_FIELDS["int"]:
        if isinstance(ev.get(key), int) and not isinstance(ev.get(key), bool):
            out[key] = ev[key]
    for key in _FEED_FIELDS["bool"]:
        if isinstance(ev.get(key), bool):
            out[key] = ev[key]
    if isinstance(ev.get("data"), dict):
        out["data"] = bounded_data(ev["data"])
    if isinstance(ev.get("dropped"), dict):
        out["dropped"] = {
            r: ev["dropped"][r] for r in DROP_REASONS if isinstance(ev["dropped"].get(r), int)
        }
    for key in ("received", "written", "bytes", "connects"):
        if isinstance(ev.get(key), int) and not isinstance(ev.get(key), bool):
            out[key] = ev[key]
    if "source" not in out:
        out["source"] = "guest"
    if "origin" in out and out["origin"] not in ORIGINS:
        del out["origin"]
    return out


# --- the pump ---------------------------------------------------------------------------------


class Bucket:
    def __init__(self, rate: float, burst: float):
        self.rate, self.burst, self.level, self.at = rate, burst, burst, time.monotonic()

    def take(self, amount: float) -> bool:
        now = time.monotonic()
        self.level = min(self.burst, self.level + (now - self.at) * self.rate)
        self.at = now
        if self.level >= amount:
            self.level -= amount
            return True
        return False


class Pump:
    """Bytes from the guest's serial line in, checked events out. Feed it with
    `data()`; it never holds more than one partial line (MAX_FRAME)."""

    def __init__(
        self, out: Path, max_output: int = MAX_OUTPUT, clock=time.time, scope: Scope | None = None
    ):
        self.out = out
        self.scope = scope or Scope()
        self.max_output = max_output
        self.clock = clock
        self.rest = b""
        self.skipping = False
        self.lines = Bucket(LINES_PER_SEC, LINES_BURST)
        self.bytes = Bucket(BYTES_PER_SEC, BYTES_BURST)
        self.dropped = dict.fromkeys(DROP_REASONS, 0)
        self.received = self.written = self.output = self.connects = 0
        self.origins = dict.fromkeys(ORIGINS, 0)
        self.boot = 0
        self.boots: list[dict] = []
        self.last_tick: dict = {}
        if out.is_symlink():
            raise OSError(f"{out} is a symlink")
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        self.handle = os.fdopen(fd, "a", encoding="utf-8")

    def data(self, chunk: bytes) -> None:
        if not self.bytes.take(len(chunk)):
            # Over the byte rate: this chunk is dropped whole, and the line it
            # cuts is resynchronised at the next newline.
            self.dropped["rate"] += 1
            self.rest, self.skipping = b"", True
            return
        buf = self.rest + chunk
        parts = buf.split(b"\n")
        self.rest = parts.pop()
        for line in parts:
            if self.skipping:
                self.skipping = False
                continue
            self.line(line)
        if len(self.rest) > MAX_FRAME:
            self.dropped["too_long"] += 1
            self.rest, self.skipping = b"", True

    def line(self, line: bytes) -> None:
        line = line.strip(b"\r\x00 ")
        if not line:
            return
        if len(line) > MAX_FRAME:
            self.dropped["too_long"] += 1
            return
        if not self.lines.take(1):
            self.dropped["rate"] += 1
            return
        msg, why = parse_frame(line)
        if msg is None:
            self.dropped[why] += 1
            return
        self.received += 1
        now = self.clock()
        if msg["k"] == "evs":
            batch = msg.get("e") if isinstance(msg.get("e"), list) else []
            if len(batch) > MAX_BATCH:
                self.dropped["too_long"] += 1
                return
            for one in batch:
                if isinstance(one, dict) and one.get("k") == "ev":
                    self.message(one, now)
                else:
                    self.dropped["unknown"] += 1
            return
        self.message(msg, now)

    def message(self, msg: dict, now: float) -> None:
        if msg["k"] == "hello":
            self.boot = max(0, min(num(msg.get("boot"), 0) or 0, 99))
            pids = msg.get("tooling") if isinstance(msg.get("tooling"), list) else []
            self.scope.tooling_pids(self.boot, [num(x) for x in pids[:8]] + [num(msg.get("pid"))])
        ev = normalize(msg, now, self.boot)
        if ev is None:
            self.dropped["unknown"] += 1
            return
        self.mark_tooling(ev)
        if ev.get("origin") in self.origins:
            self.origins[ev["origin"]] += 1
        if ev["k"] == "boot":
            self.boots.append({"boot": ev["boot"], "at": ev["t"], "since": ev["since"]})
        elif ev["k"] == "telemetry":
            self.last_tick = ev
        self.write(ev)

    def mark_tooling(self, ev: dict) -> None:
        """The event's origin (Scope): the helpers the instrumentation starts itself
        (Add-Type's compiler, its console host, the before/after snapshots) are
        instrumentation too; a sample the orchestrator starts elevated is its child
        but never one of these, and its tree is the sample's."""
        self.scope.classify(ev, self.boot)

    def write(self, ev: dict) -> bool:
        text = json.dumps(ev, ensure_ascii=False, separators=(",", ":")) + "\n"
        if self.output + len(text) > self.max_output:
            self.dropped["cap"] += 1
            return False
        self.handle.write(text)
        self.output += len(text)
        self.written += 1
        return True

    def stats(self) -> dict:
        return {
            "k": "telemetry_host",
            "source": "host",
            "t": round(self.clock(), 3),
            "received": self.received,
            "written": self.written,
            "bytes": self.output,
            "connects": self.connects,
            "dropped": dict(self.dropped),
        }

    def flush(self) -> None:
        self.handle.flush()

    def close(self) -> None:
        try:
            self.handle.close()
        except OSError:
            pass


def write_json(path: Path, data: dict) -> None:
    if path.is_symlink():
        return
    part = path.with_name(f".{path.name}.{os.getpid()}.part")
    part.write_text(json.dumps(data, indent=1) + "\n")
    part.chmod(0o600)
    os.replace(part, path)


def pump(
    sock_path: Path,
    out: Path,
    stats_path: Path,
    deadline: float,
    stop=None,
    scope: Scope | None = None,
) -> dict:
    """Reads the guest's serial socket until `deadline` (epoch) or SIGTERM,
    reconnecting while the socket comes and goes. Returns the final stats."""
    p = Pump(out, scope=scope)
    running = [True]

    def term(*_):
        running[0] = False

    if stop is None:
        signal.signal(signal.SIGTERM, term)
        signal.signal(signal.SIGINT, term)
    last_stats = 0.0
    conn = None
    try:
        while running[0] and time.time() < deadline and not (stop and stop.is_set()):
            if conn is None:
                try:
                    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    conn.settimeout(0.5)
                    conn.connect(str(sock_path))
                    p.connects += 1
                    # One-way: nothing is ever sent to the guest. (The write side
                    # stays open: QEMU drops a client whose side reads EOF.)
                except OSError:
                    if conn:
                        conn.close()
                    conn = None
                    time.sleep(0.25)
            if conn is not None:
                try:
                    chunk = conn.recv(65536)
                    if not chunk:
                        conn.close()
                        conn = None
                        time.sleep(0.5)  # the socket went away (domain stopped): no busy reconnect
                    else:
                        p.data(chunk)
                except TimeoutError:
                    pass
                except OSError:
                    conn.close()
                    conn = None
                    time.sleep(0.5)
            now = time.time()
            if now - last_stats >= STATS_EVERY:
                last_stats = now
                p.write(p.stats())
                p.flush()
                write_json(stats_path, summary(p))
    finally:
        if conn is not None:
            conn.close()
        p.write(p.stats())
        p.flush()
        final = summary(p)
        write_json(stats_path, final)
        p.close()
    return final


def summary(p: Pump) -> dict:
    return {
        "received": p.received,
        "written": p.written,
        "bytes": p.output,
        "connects": p.connects,
        "dropped": dict(p.dropped),
        "boots": p.boots[:20],
        "last_tick": p.last_tick,
        "sample_found": p.scope.found,
        "origins": dict(p.origins),
    }


# --- after the run ------------------------------------------------------------------------------


def read_live(path: Path, limit: int = 400_000) -> list[dict]:
    """telemetry.jsonl back, checked line by line, bounded."""
    out: list[dict] = []
    try:
        handle = path.open("rb")
    except OSError:
        return out
    with handle:
        for line in handle:
            if len(out) >= limit:
                break
            if len(line) > MAX_JSON * 2:
                continue
            ev = from_feed_line(line)
            if ev:
                out.append(ev)
    return out


def _pct(values: list[float], q: float):
    if not values:
        return None
    values = sorted(values)
    return round(values[min(len(values) - 1, int(q * (len(values) - 1) + 0.5))], 3)


def crosscheck(live: list[dict], sysmon: list[dict], pump_stats: dict | None = None) -> dict:
    """Live telemetry against the end-of-run Sysmon export (`sysmon` as
    winsbx.read_sysmon returns it: {id, rid, time, data}). The export is the
    authoritative record; this says what the live channel missed and when."""
    live_ev = [e for e in live if isinstance(e.get("rid"), int) and isinstance(e.get("eid"), int)]
    live_rids = {e["rid"]: e for e in live_ev}
    # The collector does not send its own process's events (counted in its ticks).
    collectors = {
        e.get("collector_pid")
        for e in live
        if e.get("k") == "boot"
        and isinstance(e.get("collector_pid"), int)
        and e.get("collector_pid")
    }
    export, own = {}, 0
    for e in sysmon:
        rid = num(e.get("rid"))
        if rid is None:
            continue
        data = e.get("data") if isinstance(e.get("data"), dict) else {}
        if rid not in live_rids and (
            num(data.get("ProcessId")) in collectors
            or num(data.get("SourceProcessId")) in collectors
        ):
            own += 1
            continue
        export[rid] = e
    missing = sorted(set(export) - set(live_rids))
    # Events Sysmon logged after the export was taken (the collection's own tail,
    # the shutdown) reach the host live but cannot be in the export: counted
    # apart, so "not in the export" keeps meaning a frame the guest never logged.
    last_export = max((num(e.get("rid")) or 0 for e in sysmon), default=0)
    after = sorted(r for r in set(live_rids) - set(export) if r > last_export)
    extra = sorted(r for r in set(live_rids) - set(export) if r <= last_export)

    def latency(e):
        if (
            isinstance(e.get("ht"), (int, float))
            and isinstance(e.get("t"), (int, float))
            and e["t"]
        ):
            return e["ht"] - e["t"]
        return None

    lat = [x for x in (latency(e) for e in live_ev) if x is not None]
    starts = {
        e.get("boot"): e.get("t")
        for e in live
        if e.get("k") == "boot" and isinstance(e.get("t"), (int, float))
    }
    by_boot: dict = {}
    boot_lat: dict = {}
    for e in live_ev:
        key = str(e.get("boot", 0))
        b = by_boot.setdefault(
            key, {"events": 0, "first_at": None, "last_at": None, "backfilled_at_start": 0}
        )
        b["events"] += 1
        at = e.get("ht")
        if isinstance(at, (int, float)):
            b["first_at"] = at if b["first_at"] is None else min(b["first_at"], at)
            b["last_at"] = at if b["last_at"] is None else max(b["last_at"], at)
        # Events Sysmon logged before this boot's collector started (between boot
        # and logon) arrive in a burst at logon: counted apart, not as lag.
        start = starts.get(e.get("boot"))
        if start and isinstance(e.get("t"), (int, float)) and e["t"] and e["t"] < start:
            b["backfilled_at_start"] += 1
        elif latency(e) is not None:
            boot_lat.setdefault(key, []).append(latency(e))
    for key, values in boot_lat.items():
        by_boot[key]["latency_seconds"] = {
            "p50": _pct(values, 0.5),
            "p95": _pct(values, 0.95),
            "max": round(max(values), 3),
        }
    live_only = [x for values in boot_lat.values() for x in values]
    missing_kinds: dict = {}
    for rid in missing:
        eid = num(export[rid].get("id"), 0)
        missing_kinds[SYSMON_NAMES.get(eid, str(eid))] = (
            missing_kinds.get(SYSMON_NAMES.get(eid, str(eid)), 0) + 1
        )
    last_live = max(live_rids) if live_rids else 0
    return {
        "export_events": len(export),
        "export_has_record_ids": bool(export) or not sysmon,
        "collector_own_not_sent": own,
        "live_events": len(live_ev),
        "matched": len(set(export) & set(live_rids)),
        "missing_live": len(missing),
        "missing_by_kind": missing_kinds,
        "missing_after_last_live": sum(1 for r in missing if r > last_live),
        "missing_sample": [
            {
                "rid": r,
                "id": num(export[r].get("id"), 0),
                "time": clean(export[r].get("time", ""), 40),
            }
            for r in missing[:25]
        ],
        "live_not_in_export": len(extra),
        "live_not_in_export_sample": extra[:25],
        "live_after_export": len(after),
        "latency_seconds": {
            "p50": _pct(lat, 0.5),
            "p95": _pct(lat, 0.95),
            "max": round(max(lat), 3) if lat else None,
        },
        # The same without the logon backfill: how far behind the guest the live view ran.
        "live_latency_seconds": {
            "p50": _pct(live_only, 0.5),
            "p95": _pct(live_only, 0.95),
            "max": round(max(live_only), 3) if live_only else None,
        },
        "boots": by_boot,
        "pump": pump_stats or {},
    }


def export_feed(
    sysmon: list[dict], scope: Scope | None = None, limit: int = 2_000_000
) -> list[dict]:
    """The end-of-run Sysmon export as feed events (source "sysmon"), each with its
    origin. The export has no boot marker of its own: Sysmon's own "service state
    changed: Started" (event 4), logged when the service starts at the next boot,
    begins the next boot (the first boot's start was cleared with the log)."""
    scope = scope or Scope()
    boot, out = 1, []
    for e in sysmon[:limit]:
        eid = num(e.get("id"))
        if eid is None:
            continue
        data = e.get("data") or {}
        if eid == 4 and str(data.get("State", "")).lower() == "started":
            boot += 1
        ev = sysmon_to_feed(
            eid,
            data,
            sysmon_time(e.get("time") or data.get("UtcTime")),
            num(e.get("rid")),
            source="sysmon",
        )
        ev["boot"] = boot
        scope.classify(ev, boot)
        out.append(ev)
    return out


def gap_events(
    sysmon: list[dict],
    live: list[dict],
    limit: int = 20000,
    scope: Scope | None = None,
    feed: list[dict] | None = None,
) -> list[dict]:
    """End-of-run Sysmon events the live channel did not deliver, as feed
    events (source "sysmon"), for the recorded replay. The whole export goes
    through the scope (a gap's origin depends on the processes before it)."""
    seen = {e["rid"] for e in live if isinstance(e.get("rid"), int)}
    out = []
    for ev in feed if feed is not None else export_feed(sysmon, scope):
        if len(out) >= limit:
            break
        rid = ev.get("rid")
        if isinstance(rid, int) and rid in seen:
            continue
        if ev.get("t"):
            out.append(ev)
    return out


def main(argv=None) -> int:
    """`guest_telemetry.py pump --socket S --out F --stats F --seconds N`"""
    import argparse

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pump")
    p.add_argument("--socket", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--stats", required=True)
    p.add_argument("--seconds", type=int, required=True)
    p.add_argument("--sample-name", default="")
    p.add_argument(
        "--launcher", action="store_true", help="the sample name is the URL run's launcher"
    )
    p.add_argument("--baseline", default="")
    args = parser.parse_args(argv)
    if not 1 <= args.seconds <= 6 * 3600:
        parser.error("--seconds out of range")
    for path in (args.socket, args.out, args.stats) + ((args.baseline,) if args.baseline else ()):
        if not path.startswith("/") or ".." in path.split("/"):
            parser.error(f"bad path {path}")
    scope = Scope(
        args.sample_name, args.launcher, load_baseline(args.baseline) if args.baseline else None
    )
    print(
        json.dumps(
            pump(
                Path(args.socket),
                Path(args.out),
                Path(args.stats),
                time.time() + args.seconds,
                scope=scope,
            )
        ),
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
