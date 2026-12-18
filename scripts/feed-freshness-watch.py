#!/usr/bin/env python3
"""Alarm when an upstream feed goes stale (#4339).

Feeds: every source the scheduled sync touches writes a status file
(/var/lib/apiary/knowledge/status/*.json, /var/lib/apiary/rules/status/*.json)
with `synced_at` (last successful sync, an unchanged upstream counts),
`status`, `last_error` and its own `stale_after_hours` (schedule interval plus
slack for one failed run). A source is stale when its last successful sync is
older than that window, or when it has never synced and its last attempt
failed. A source recorded as `disabled` (abuse.ch without an Auth-Key) is
listed, never alarmed: it is a known, documented gap, not a regression.

Issues (gh, logged in): one open issue labelled `feed-stale-alarm` (plus
`ops`), a comment only when the set of stale sources changes, closed with a
comment when everything is fresh again (scripts/pcap-flow-watch.py does the
same for the PCAP flow, label `pcap-flow-alarm`). Status files hold versions and timestamps only, never credentials.

Runs from .github/workflows/feed-freshness-watch.yml on the honeypot-home
deploy runner (the status files are world-readable, no helper needed):

  scripts/feed-freshness-watch.py                 # check, open/close issues
  scripts/feed-freshness-watch.py --dry-run       # print the report only

Exit status: 0 fresh, 1 something stale (the run shows red as well).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import subprocess
import sys

LABEL = "feed-stale-alarm"
STATUS_DIRS = ["/var/lib/apiary/knowledge/status", "/var/lib/apiary/rules/status"]
REPO = os.environ.get("GITHUB_REPOSITORY", "Xore-Inc/APIARY")


def parse_ts(value: str) -> dt.datetime | None:
    if not value:
        return None
    try:
        t = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.UTC)


def read_statuses(dirs: list[str]) -> list[dict]:
    rows = []
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            if not name.endswith(".json"):
                continue
            try:
                with open(os.path.join(d, name), encoding="utf-8") as f:  # fixed status directories
                    row = json.load(f)
            except (OSError, ValueError):
                continue
            if isinstance(row, dict) and row.get("source"):
                rows.append(row)
    return rows


def assess(row: dict, now: dt.datetime) -> dict:
    """One source's freshness: fresh / stale / disabled, with the age."""
    synced = parse_ts(row.get("synced_at", ""))
    window = float(row.get("stale_after_hours") or 204)
    age_h = (now - synced).total_seconds() / 3600 if synced else None
    status = row.get("status", "")
    if status == "disabled":
        state = "disabled"
    elif synced is None:
        state = "stale" if status == "failed" else "fresh"
    else:
        state = "stale" if age_h > window else "fresh"
    return {
        "source": row["source"],
        "state": state,
        "status": status,
        "version": row.get("version", ""),
        "synced_at": row.get("synced_at", ""),
        "age_hours": round(age_h, 1) if age_h is not None else None,
        "window_hours": window,
        "last_error": (row.get("last_error") or "")[:200],
        "schedule": row.get("schedule", ""),
    }


def gh(*args: str, stdin: str | None = None) -> str:
    r = subprocess.run(
        ["gh", *args], input=stdin, capture_output=True, text=True, timeout=60, check=False
    )
    if r.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:2])} failed: {r.stderr.strip()[:300]}")
    return r.stdout


def open_issue(label: str) -> dict | None:
    out = gh(
        "issue",
        "list",
        "-R",
        REPO,
        "--label",
        label,
        "--state",
        "open",
        "--json",
        "number,body",
        "--limit",
        "5",
    )
    rows = json.loads(out or "[]")
    return rows[0] if rows else None


def marker(keys: list[str]) -> str:
    return "<!-- stale-set: " + ",".join(sorted(keys)) + " -->"


def sync_issue(label: str, title: str, stale_keys: list[str], body: str, dry_run: bool) -> str:
    current = None if dry_run else open_issue(label)
    if not stale_keys:
        if current and not dry_run:
            gh(
                "issue",
                "close",
                str(current["number"]),
                "-R",
                REPO,
                "--comment",
                "Fresh again on the latest check; closing.",
            )
            return f"closed #{current['number']}"
        return "fresh"
    text = body + "\n\n" + marker(stale_keys)
    if dry_run:
        return "would alarm"
    if current is None:
        url = gh(
            "issue",
            "create",
            "-R",
            REPO,
            "--title",
            title,
            "--label",
            label,
            "--label",
            "ops",
            "--body-file",
            "-",
            stdin=text,
        )
        return "opened " + url.strip()
    if marker(stale_keys) not in (current.get("body") or ""):
        gh("issue", "comment", str(current["number"]), "-R", REPO, "--body-file", "-", stdin=text)
        gh("issue", "edit", str(current["number"]), "-R", REPO, "--body-file", "-", stdin=text)
        return f"updated #{current['number']}"
    return f"unchanged #{current['number']}"


def feeds_body(rows: list[dict]) -> str:
    lines = [
        "Upstream feed freshness (#4339). Sources past their window:",
        "",
        "| source | status | version | last successful sync | age (h) | window (h) | last error |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        if r["state"] == "stale":
            lines.append(
                f"| `{r['source']}` | {r['status']} | {r['version']} | {r['synced_at'] or 'never'} | {r['age_hours']} | {r['window_hours']} | {r['last_error']} |"
            )
    disabled = [r["source"] for r in rows if r["state"] == "disabled"]
    if disabled:
        lines += ["", f"Disabled (not alarmed): {', '.join(disabled)}."]
    lines += [
        "",
        'Runbook: docs/OPERATIONS.md, "Upstream feeds" (`systemctl status apiary-feeds-daily apiary-feeds-weekly`, the status files).',
    ]
    return "\n".join(lines)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--status-dir", action="append", default=None)
    p.add_argument("--dry-run", action="store_true")
    a = p.parse_args(argv)
    now = dt.datetime.now(dt.UTC)
    rows = [assess(r, now) for r in read_statuses(a.status_dir or STATUS_DIRS)]
    stale = [r["source"] for r in rows if r["state"] == "stale"]
    report = {"checked_at": now.isoformat(), "sources": rows, "stale": stale}
    if not rows:
        report["stale"] = stale = ["(no status files)"]
    report["action"] = sync_issue(
        LABEL, "Upstream feed stale: " + ", ".join(stale[:4]), stale, feeds_body(rows), a.dry_run
    )
    print(json.dumps(report, indent=1))
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
