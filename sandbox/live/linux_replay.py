#!/usr/bin/env python3
"""The recorded replay of a finished Linux-route run (#4568): the Ubuntu
desktop, the console image, the Debian ARM server and the Android 14 guest.

The Windows runner records its replay itself when the run ends
(winsbx.record_replay). The Linux worker calls this once the run's export is
written, so the replay holds what the export knows as well as the run's own
files:

  <job>.feed.jsonl           live_feed.record_feed over the run's sources
                             (the bridge PCAP, Suricata's EVE log, the
                             interception gateway's flows, the guest monitor's
                             console lines when the run had one, the action
                             log, the CPU/RAM samples), plus the events read
                             after the run: the sample's process tree (strace
                             on Linux, the process lists on Android) with exit
                             times, the files it wrote, logcat (Android), the
                             payload start and the analyst's live input;
  <job>.stream-<conn>.jsonl  live_feed.dump_streams over the same PCAP.

The screen recording (<job>.screen.webm) is the runner's; the replay page
plays it with the feed above.

    linux_replay.py record --result DIR --export EXPORT.json --out-dir DIR --job JOB

Prints the facts as JSON (they go into the export's `replay`). Never follows a
symlink it writes to. Stdlib only.
"""

from __future__ import annotations

import json
import re
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live_feed  # noqa: E402

ROUTE = "linux-sandbox"
GUEST_NET = "198.18.0.2"
MAX_EXTRA = 50_000
MAX_LOGCAT = 5_000
WINDOW_SLACK = 120.0  # seconds around the run's host start and end
JOB_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
RUN_RE = re.compile(r"^run_[0-9a-f]{8,64}$")
# logcat -v threadtime -v year -v UTC: "2026-12-13 01:02:03.456 +0000  1234  1250 I Tag: message"
LOGCAT_RE = re.compile(
    r"^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d\.\d+)(?: ([+-]\d\d)(\d\d))?\s+(\d+)\s+(\d+)\s+([VDIWEFA])\s+(.*?)\s*: (.*)$"
)
START_PROC_RE = re.compile(r"Start proc (\d+):([A-Za-z0-9_.]+)(?::[A-Za-z0-9_.]+)?/")


def epoch(text) -> float:
    """An ISO-8601 UTC stamp (up to 9 fractional digits) as epoch seconds; 0 when not one."""
    if not isinstance(text, str) or not text:
        return 0.0
    stamp = re.sub(r"(\.\d{6})\d+", r"\1", text.strip()[:40]).replace("Z", "+00:00")
    try:
        when = datetime.fromisoformat(stamp)
    except ValueError:
        return 0.0
    if when.tzinfo is None:
        return 0.0
    return when.timestamp()


def read_json(path: Path, limit: int = 64 * 1024 * 1024) -> dict:
    try:
        if path.is_symlink():
            return {}
        data = json.loads(path.read_bytes()[:limit])
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def read_text(path: Path, limit: int = 256) -> str:
    lines = read_lines(path, limit)
    return lines[0].strip() if lines else ""


def read_lines(path: Path, limit: int = 8 * 1024 * 1024) -> list[str]:
    try:
        if path.is_symlink():
            return []
        with path.open("rb") as handle:
            return handle.read(limit).decode("utf-8", "replace").splitlines()
    except OSError:
        return []


def process_events(tree: list, source: str) -> list[dict]:
    """The export's process tree as proc / proc_exit events at their times."""
    out = []
    for p in (tree or [])[:5000]:
        if not isinstance(p, dict) or not isinstance(p.get("pid"), int):
            continue
        start = epoch(p.get("started_at"))
        if start <= 0:
            continue
        image = str(p.get("image", ""))
        meta = {"source": source}
        if p.get("origin") in ("sample", "tooling", "baseline", "system"):
            meta["origin"] = p["origin"]
        out.append(
            {
                "k": "proc",
                "t": round(start, 6),
                "pid": p["pid"],
                "ppid": p.get("ppid") if isinstance(p.get("ppid"), int) else 0,
                "name": image.rsplit("/", 1)[-1][:256],
                "cmd": str(p.get("command_line", ""))[:4096],
                "exe": image[:4096],
                "user": str(p.get("user", ""))[:64],
                "parent_exe": str(p.get("parent_image", ""))[:4096],
                **meta,
            }
        )
        end = epoch(p.get("ended_at"))
        if end >= start:
            out.append({"k": "proc_exit", "t": round(end, 6), "pid": p["pid"], **meta})
    return out


def file_events(written: list, android: bool) -> list[dict]:
    out = []
    for f in (written or [])[:5000]:
        if not isinstance(f, dict) or not f.get("path"):
            continue
        t = epoch(f.get("at"))
        if t <= 0:
            continue
        ev = {
            "k": "file",
            "t": round(t, 3),
            "op": str(f.get("op", "written"))[:32],
            "path": str(f["path"])[:4096],
            "process": str(f.get("process", ""))[:4096],
            "source": "disk",
        }
        # The Android list holds the app's own directories only; the Linux one
        # is every file the run changed, the system's included.
        if android:
            ev["origin"] = "sample"
        out.append(ev)
    return out


def logcat_events(path: Path, package: str, sample_pids: set) -> list[dict]:
    """#4568: the app's logcat lines (its processes', and the system's lines that
    name it) as system events at their times."""
    out = []
    pids = set(sample_pids)
    for line in read_lines(path):
        m = LOGCAT_RE.match(line)
        if not m:
            continue
        day, clock, zh, zm, pid_text, _tid, level, tag, message = m.groups()
        t = epoch(f"{day}T{clock}{f'{zh}:{zm}' if zh else 'Z'}")
        if t <= 0:
            continue
        pid = int(pid_text)
        started = START_PROC_RE.search(message)
        if started and package and started.group(2) == package:
            pids.add(int(started.group(1)))
        own = pid in pids
        names_app = bool(package) and package in message
        if not (own or names_app or "APIARY-TEST" in message):
            continue
        out.append(
            {
                "k": "gsys",
                "t": round(t, 3),
                "eid": 0,
                "what": f"logcat {level} {tag}"[:256],
                "process": package if own else tag[:256],
                "pid": pid,
                "target": message[:2048],
                "source": "logcat",
                "origin": "sample" if own else "system",
            }
        )
        if len(out) >= MAX_LOGCAT:
            break
    return out


def input_events(path: Path) -> list[dict]:
    """The analyst's live input (live_bridge, apiary-dashboard#612 item 23) as actions."""
    out = []
    for n, line in enumerate(read_lines(path, 4 * 1024 * 1024)):
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict) or not isinstance(entry.get("t"), (int, float)):
            continue
        kind = str(entry.get("kind", ""))[:16]
        if kind not in ("click", "keys", "scroll"):
            continue
        detail = {
            k: entry[k]
            for k in ("button", "x", "y", "count", "until")
            if isinstance(entry.get(k), (int, float, str))
        }
        out.append(
            {
                "k": "action",
                "seq": 100_000 + n,
                "t": round(float(entry["t"]), 3),
                "actor": str(entry.get("actor", ""))[:128],
                "by": "analyst",
                "action": f"input {kind}",
                "detail": detail,
            }
        )
    return out


def extra_events(result: Path, export: dict) -> tuple[list[dict], str]:
    android = export.get("guest_image") == "android14"
    package = str(export.get("android_package") or "")
    if android and not package:
        package = "".join(read_lines(result / "android" / "package.txt", 256)).strip()
    tree = export.get("process_tree") if isinstance(export.get("process_tree"), list) else []
    events = process_events(tree, "android-ps" if android else "strace")
    events += file_events(export.get("files_written"), android)
    if android:
        sample_pids = {
            p["pid"] for p in tree if isinstance(p, dict) and p.get("origin") == "sample"
        }
        events += logcat_events(result / "android" / "logcat.txt", package, sample_pids)
    started = epoch(export.get("payload_started_at"))
    if started > 0:
        events.append(
            {
                "k": "action",
                "seq": 0,
                "t": round(started, 3),
                "actor": "sandbox",
                "by": "system",
                "action": "payload start",
                "detail": {"package": package} if package else {},
            }
        )
    events += input_events(result / "input.jsonl")
    # Only what happened while the run ran: the changed-files list carries each
    # file's own mtime, which can be months old (a dotfile the run touched).
    start = epoch(read_text(result / "host-started-at.txt") or read_text(result / "started-at.txt"))
    end = epoch(read_text(result / "finished-at.txt"))
    if start > 0:
        last = end + WINDOW_SLACK if end >= start else float("inf")
        events = [e for e in events if start - WINDOW_SLACK <= e["t"] <= last]
    label = (
        "the Android guest's process lists, logcat and the app's files"
        if android
        else "the sample's strace trace and the guest's changed files"
    )
    return events[:MAX_EXTRA], label


def state_for(result: Path, export: dict, job: str) -> dict:
    """The live state the runner kept for this run (replay-state.json), else the
    same built from the result directory (runs from before the runner wrote it)."""
    state = read_json(result / "replay-state.json", 1_000_000)
    feeds = state.get("feeds") if isinstance(state.get("feeds"), dict) else {}
    if not feeds:
        candidates = {
            "pcap": result / "network.pcap",
            "eve": result / "ids" / "eve.json",
            "mitm": result / "netgw" / "mitm" / "flows.jsonl",
            "actions": result / "actions.jsonl",
            "stats_log": result / "stats.jsonl",
        }
        feeds = {k: str(v) for k, v in candidates.items() if v.is_file() and not v.is_symlink()}
        if export.get("live_monitor"):
            feeds["console"] = str(result / "console.log")
    # Only files inside this run's result directory, never a symlink.
    root = result.resolve()
    clean = {}
    for key, value in feeds.items():
        if key == "guest_net" or not isinstance(value, str) or not value:
            continue
        path = Path(value)
        if path.is_symlink() or not path.is_file():
            continue
        try:
            path.resolve().relative_to(root)
        except ValueError:
            continue
        clean[key] = str(path)
    clean["guest_net"] = GUEST_NET
    run_id = str(export.get("run_id") or state.get("run_id") or "")
    meta = read_json(result / "screen.meta", 65536)
    published = epoch(meta.get("started_at")) if meta.get("file") or meta.get("frames") else 0.0
    return {
        "version": 1,
        "route": ROUTE,
        "run_id": run_id if RUN_RE.match(run_id) else "",
        "job": job,
        "interactive": bool(state.get("interactive")),
        "published_at": published or None,
        "ends_by": 0,
        "feeds": clean,
        "control": state.get("control") if isinstance(state.get("control"), dict) else {},
    }


def record(result: Path, export_path: Path, out_dir: Path, job: str) -> dict:
    if not JOB_RE.match(job or ""):
        return {"recorded": False, "reason": "bad job name"}
    export = read_json(export_path)
    if not export:
        return {"recorded": False, "reason": "no export to record from"}
    state = state_for(result, export, job)
    extra, label = extra_events(result, export)
    try:
        facts = live_feed.record_feed(
            state, out_dir / f"{job}.feed.jsonl", extra=extra, extra_from=label
        )
        pcap = state["feeds"].get("pcap")
        if pcap:
            facts["streams"] = live_feed.dump_streams(Path(pcap), out_dir, job, GUEST_NET)
        facts["recorded"] = True
        facts["extra_events"] = len(extra)
        facts["sources"] = sorted(k for k in state["feeds"] if k != "guest_net")
        return facts
    except Exception as exc:  # noqa: BLE001 - the run's evidence stands without its replay
        return {"recorded": False, "reason": str(exc)[:300]}


def main(argv=None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    rec = sub.add_parser("record")
    rec.add_argument("--result", required=True)
    rec.add_argument("--export", required=True)
    rec.add_argument("--out-dir", required=True)
    rec.add_argument("--job", required=True)
    args = parser.parse_args(argv)
    facts = record(Path(args.result), Path(args.export), Path(args.out_dir), args.job)
    print(json.dumps(facts))
    return 0 if facts.get("recorded") else 1


if __name__ == "__main__":
    raise SystemExit(main())
