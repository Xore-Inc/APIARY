#!/usr/bin/env python3
"""Weekly report: which hosts wait for a restart or for a planned update.

Security updates install by themselves (ops/host-baseline). Two things stay
manual on purpose: restarts, and the packages kept for a planned window. This
reads `apiary-host-updates` on every host of /etc/apiary/alarm-collect.json and
keeps one issue (label `host-updates`): opened or updated while a host has
something to plan, closed when none has. Public issue: hosts by role, yes or no,
no package and no version. Exit 1 when a host cannot be read or its automatic
updates are off, so the unit alarm speaks.

  scripts/host-updates-watch.py [--dry-run] [--config FILE]
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

LABEL = "host-updates"
TITLE = "Planned host maintenance is due"
REPORT = "/usr/local/libexec/apiary-host-updates"
REPO = os.environ.get("GITHUB_REPOSITORY", "Xore-Inc/APIARY")


def run(args: list[str], stdin: str | None = None) -> str:
    out = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=300)
    if out.returncode:
        raise RuntimeError(f"{' '.join(args[:3])}: {out.stderr.strip()[-300:]}")
    return out.stdout


def read_host(alias: str) -> dict:
    command = ["sudo", "-n", REPORT]
    if alias != "local":
        command = ["ssh", "-n", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", alias, *command]
    return json.loads(run(command))


def table(reports: dict[str, dict]) -> str:
    def word(value: object) -> str:
        return "yes" if value else "no"

    rows = [
        f"| {host} | {word(r['restart'])} | {word(r['waiting'])} |"
        for host, r in sorted(reports.items())
    ]
    head = "| host | restart planned | updates waiting over 14 days |\n|---|---|---|\n"
    return head + "\n".join(rows)


def due(reports: dict[str, dict]) -> bool:
    return any(r["restart"] or r["waiting"] for r in reports.values())


def gh(*args: str, stdin: str | None = None) -> str:
    return run(["gh", *args, "-R", REPO], stdin=stdin)


def report(reports: dict[str, dict], dry_run: bool) -> None:
    now = datetime.now(UTC).strftime("%F")
    text = f"Weekly report, {now}.\n\n{table(reports)}\n"
    print(text)
    if dry_run:
        return
    rows = gh("issue", "list", "--label", LABEL, "--state", "open", "--json", "number")
    number = str(next((r["number"] for r in json.loads(rows)), ""))
    if due(reports):
        if number:
            gh("issue", "comment", number, "--body-file", "-", stdin=text)
            return
        gh("label", "create", LABEL, "--force", "--color", "FBCA04",
           "--description", "Opened and closed by scripts/host-updates-watch.py")  # fmt: skip
        text += "\nWhat to do: `ops/host-baseline/README.md`, section Weekly report.\n"
        gh("issue", "create", "--title", TITLE, "--label", LABEL, "--label", "ops",
           "--body-file", "-", stdin=text)  # fmt: skip
    elif number:
        gh("issue", "close", number, "--comment", f"Nothing to plan any more.\n\n{text}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--config", type=Path, default=Path("/etc/apiary/alarm-collect.json"))
    args = parser.parse_args()
    reports, failed = {}, []
    for host, alias in json.loads(args.config.read_text())["hosts"].items():
        try:
            reports[host] = read_host(alias)
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            print(f"{host}: {exc}", file=sys.stderr)
            failed.append(host)
    failed += [host for host, r in reports.items() if not r["automatic"]]
    if reports:
        report(reports, args.dry_run)
    if failed:
        print(f"not readable, or automatic updates off: {', '.join(failed)}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
