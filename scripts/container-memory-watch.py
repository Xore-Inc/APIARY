#!/usr/bin/env python3
"""Alarm when an APIARY container is OOM-killed, restart-looping, or sitting
at its memory limit (#4196).

2026-12-01 03:13Z: `hp-apiary-backend` (limit 1 GiB, plus 1 GiB of swap) was
OOM-killed 28 times in 40 minutes. Nothing reported it; a dashboard leg
noticed the restarts by chance, and after the 10:00Z redeploy the same
container sat at 97% of its limit with 100 MB swapped, which looked "stable"
because the restart count was 0. The cause was a CAPE result list that
parsed an 87 MB document per request (fixed in the backend); this watch is
what would have said so at 03:15Z instead of at 03:25Z by accident.

Design mirrors disk-usage-watch.py (#2743): one open
`container-memory-alarm` issue at a time, appended to while the condition
holds and closed with the recovery evidence once it clears. It runs on the
homeserver runner, so `docker` here is the homeserver's daemon.

A container is in alarm when any of these holds:
- `State.OOMKilled` is true (the last exit was the kernel's OOM killer);
- `RestartCount` is above zero (dockerd restarted it in place; a redeploy
  creates a new container and resets it);
- its memory use is at or above --warn-percent of its own limit (containers
  without a limit are skipped for this check).

Usage:
  scripts/container-memory-watch.py [--dry-run] [--prefix hp-apiary-] [--warn-percent 90]
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

LABEL = "container-memory-alarm"
REPO = os.environ.get("GITHUB_REPOSITORY", "")
UNITS = {
    "b": 1,
    "kib": 1 << 10,
    "mib": 1 << 20,
    "gib": 1 << 30,
    "tib": 1 << 40,
    "kb": 1000,
    "mb": 1000**2,
    "gb": 1000**3,
    "tb": 1000**4,
}


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def run(*args: str) -> str:
    out = subprocess.run(list(args), capture_output=True, text=True)
    if out.returncode != 0:
        fail(f"{' '.join(args[:3])} failed: {out.stderr.strip()}")
    return out.stdout


def parse_size(text: str) -> int:
    """`995.6MiB` -> bytes. docker stats prints binary units for memory."""
    text = text.strip()
    number = text.rstrip("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
    unit = text[len(number) :].lower() or "b"
    if unit not in UNITS:
        raise ValueError(f"unknown size unit in {text!r}")
    return int(float(number) * UNITS[unit])


def findings(inspect: list[dict], stats: dict[str, str], warn_percent: int) -> list[str]:
    """One line per container in alarm. `inspect` is `docker inspect` output,
    `stats` maps a container name to the MemUsage column of `docker stats`
    (`used / limit`)."""
    lines = []
    for item in inspect:
        name = item.get("Name", "").lstrip("/")
        state = item.get("State") or {}
        reasons = []
        if state.get("OOMKilled"):
            reasons.append("last exit was an OOM kill")
        restarts = item.get("RestartCount") or 0
        if restarts > 0:
            reasons.append(
                f"restarted {restarts} time(s) since it was created {item.get('Created', '')[:19]}Z"
            )
        limit = (item.get("HostConfig") or {}).get("Memory") or 0
        usage = stats.get(name)
        if limit and usage:
            used = parse_size(usage.split("/")[0])
            percent = used * 100 // limit
            if percent >= warn_percent:
                reasons.append(f"memory {used >> 20} MiB of {limit >> 20} MiB ({percent}%)")
        if reasons:
            lines.append(f"- `{name}`: " + "; ".join(reasons))
    return lines


def collect(prefix: str) -> tuple[list[dict], dict[str, str]]:
    names = [
        n
        for n in run("docker", "ps", "-a", "--format", "{{.Names}}").split()
        if n.startswith(prefix)
    ]
    if not names:
        fail(f"no container named {prefix}* -- refusing to read that as healthy")
    inspect = json.loads(run("docker", "inspect", *names))
    stats = {}
    for line in run(
        "docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}", *names
    ).splitlines():
        if "\t" in line:
            name, usage = line.split("\t", 1)
            stats[name] = usage
    return inspect, stats


def open_alarm_issue() -> str:
    return run(
        "gh",
        "issue",
        "list",
        "-R",
        REPO,
        "--state",
        "open",
        "--label",
        LABEL,
        "--json",
        "number",
        "--jq",
        '.[0].number // ""',
    ).strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="hp-apiary-")
    ap.add_argument("--warn-percent", type=int, default=90)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    inspect, stats = collect(args.prefix)
    lines = findings(inspect, stats, args.warn_percent)
    now = datetime.now(UTC).strftime("%FT%TZ")
    print(f"{len(inspect)} {args.prefix}* container(s), {len(lines)} in alarm")
    for line in lines:
        print(line)
    if args.dry_run:
        return 0
    if not REPO:
        fail("GITHUB_REPOSITORY must be set")

    open_issue = open_alarm_issue()
    if not lines:
        if open_issue:
            run(
                "gh",
                "issue",
                "close",
                open_issue,
                "-R",
                REPO,
                "--comment",
                f"Recovered as of {now}: no {args.prefix}* container is OOM-killed, "
                f"restarted, or at {args.warn_percent}% of its memory limit. Closing; "
                "the next sweep in alarm reopens.",
            )
            print(f"closed {LABEL} issue #{open_issue}")
        return 0

    body = (
        f"Sweep at {now}: {len(lines)} container(s) in alarm.\n\n" + "\n".join(lines) + "\n\n"
        "Context: #4196, where `hp-apiary-backend` was OOM-killed in a loop with no "
        "alert. Look at `docker logs`, `journalctl -k | grep -i oom` and the backend's "
        "request log (`/opt/stacks/apiary/logs/dashboard-backend/app.jsonl`, slow "
        "routes just before each kill) before raising a limit.\n"
    )
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as fh:
        fh.write(body)
        body_path = Path(fh.name)
    subprocess.run(
        [
            "gh",
            "label",
            "create",
            LABEL,
            "-R",
            REPO,
            "-d",
            "Container OOM/restart/memory alarm (scripts/container-memory-watch.py)",
            "--color",
            "D93F0B",
        ],
        capture_output=True,
        text=True,
    )
    if open_issue:
        run("gh", "issue", "comment", open_issue, "-R", REPO, "--body-file", str(body_path))
        print(f"appended to {LABEL} issue #{open_issue}")
    else:
        run(
            "gh",
            "issue",
            "create",
            "-R",
            REPO,
            "--title",
            "ops: APIARY container OOM-killed, restarting, or at its memory limit (#4196 watch)",
            "--label",
            LABEL,
            "--body-file",
            str(body_path),
        )
        print(f"opened {LABEL} issue")
    body_path.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
