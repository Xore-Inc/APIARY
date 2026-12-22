#!/usr/bin/env python3
"""Rebuild and scan every image once a night, and say so when that fails (#4995).

Main builds only the images whose sources changed. A break that comes from
outside (a package mirror, an upstream release, a new CVE in an unchanged
image) therefore shows up here: a Containers run on main with `full: true`
(every image, no layer cache, the SBOM and its vulnerability scan) and a full
base-image scan.

GitHub starts only a few of this repository's scheduled runs, at any hour of
the day (#4999), so a nightly `schedule:` would often not fire. Instead this
script is called often and starts the build when it is due, at night when
possible: by main-health-watch.yml whenever a workflow on main completes, and
by a timer on the backup host (ops/alarms/watches.txt).

It also keeps one open issue (label nightly-build-alarm) while the newest full
build is red, or while no full build or base-image scan has succeeded for
STALE_AFTER.

Usage: nightly-image-build.py [--dry-run]   (needs gh, GITHUB_REPOSITORY)
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

LABEL = "nightly-build-alarm"
BUILD, SCAN = "containers.yml", "image-security-scan.yml"
# The run-name of a full build, set by containers.yml.
FULL_TITLE = "Full image build"
NIGHT_UTC = range(5)
DUE_AT_NIGHT = timedelta(hours=16)  # so a build that started late catches up
DUE_ANYTIME = timedelta(hours=26)
STALE_AFTER = timedelta(hours=40)
# Written into the issue so that a sweep does not repeat itself.
MARKER = "<!-- nightly-build: {key} -->"

_spec = importlib.util.spec_from_file_location(
    "main_health_watch", Path(__file__).resolve().with_name("main-health-watch.py")
)
mhw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mhw)


def age(run: dict, now: datetime) -> timedelta:
    return now - datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))


def is_ours(comment: dict) -> bool:
    """Anyone can comment on a public issue; only the workflow and members count."""
    return comment["author"]["login"] == "github-actions" or comment["authorAssociation"] in (
        "OWNER",
        "MEMBER",
        "COLLABORATOR",
    )


def runs_of(workflow: str, repo: str) -> list[dict]:
    """Full runs of `workflow` on main, newest first, without cancelled ones."""
    path = f"repos/{repo}/actions/workflows/{workflow}/runs?branch=main&per_page=100"
    if workflow == BUILD:
        path += "&event=workflow_dispatch"
    return [
        r
        for r in mhw.gh_json("api", path)["workflow_runs"]
        if r["conclusion"] not in ("cancelled", "skipped")
        and (workflow != BUILD or r["display_title"] == FULL_TITLE)
    ]


def is_due(builds: list[dict], now: datetime) -> bool:
    if not builds:
        return True
    if builds[0]["status"] != "completed":
        return False
    since = age(builds[0], now)
    return since >= DUE_ANYTIME or (now.hour in NIGHT_UTC and since >= DUE_AT_NIGHT)


def problems(builds: list[dict], scans: list[dict], now: datetime) -> list[str]:
    found = []
    done = [r for r in builds if r["status"] == "completed"]
    if done and done[0]["conclusion"] != "success":
        found.append(
            f"The newest full image build ended with `{done[0]['conclusion']}`: {done[0]['html_url']}"
        )
    for name, runs in (("full image build", builds), ("base-image scan", scans)):
        good = next((r for r in runs if r["conclusion"] == "success"), None)
        # Before the first success, measure from the first attempt.
        since = good or (runs[-1] if runs else None)
        if since is None:
            found.append(f"There has never been a {name} on main.")
        elif age(since, now) > STALE_AFTER:
            hours = int(age(since, now).total_seconds() // 3600)
            what = "succeeded" if good else "was first tried"
            found.append(f"The last {name} {what} {hours} h ago: {since['html_url']}")
    return found


def sweep(repo: str, now: datetime, dry_run: bool = False) -> int:
    builds, scans = runs_of(BUILD, repo), runs_of(SCAN, repo)
    if is_due(builds, now):
        print("the nightly image build is due" + (" (dry run)" if dry_run else ", starting it"))
        if not dry_run:
            mhw.gh("workflow", "run", BUILD, "-R", repo, "--ref", "main", "-f", "full=true")
            mhw.gh("workflow", "run", SCAN, "-R", repo, "--ref", "main")
    # The first sweep has just started the first build: nothing to report yet.
    found = problems(builds, scans, now) if builds else []
    print("\n".join(found) or "nothing to report")
    if dry_run:
        return 0

    issues = mhw.gh_json(
        *("issue", "list", "-R", repo, "--label", LABEL, "--state", "open"),
        *("--json", "number,body,comments"),
    )
    issue = issues[0] if issues else None
    if not found:
        if issue:
            text = f"The nightly build is green again: {builds[0]['html_url']}" if builds else "ok"
            mhw.gh("issue", "close", str(issue["number"]), "-R", repo, "--comment", text)
        return 0
    marker = MARKER.format(key=builds[0]["id"])
    body = "\n".join(
        [
            "The nightly rebuild and scan of every image needs a look. Images that did not "
            "change are rebuilt only there, so this is where a break from outside the "
            "repository shows up. See `docs/CI-CD.md` (Nightly full build).",
            "",
            *(f"- {line}" for line in found),
            "",
            "Closes itself after the next green run.",
            marker,
        ]
    )
    if issue is None:
        mhw.gh(
            *("label", "create", LABEL, "-R", repo, "--force", "--color", "B60205"),
            *("--description", "nightly full image build failed or did not run"),
        )
        mhw.gh(
            *("issue", "create", "-R", repo, "--label", LABEL, "--label", "ops", "--label", "bug"),
            *("--title", "ci: the nightly image build failed or did not run", "--body", body),
        )
    else:
        own = [c["body"] for c in issue["comments"] if is_ours(c)]
        if not any(marker in text for text in (issue["body"], *own)):
            mhw.gh("issue", "comment", str(issue["number"]), "-R", repo, "--body", body)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not repo:
        print("FAIL: GITHUB_REPOSITORY must be set", file=sys.stderr)
        return 1
    return sweep(repo, datetime.now(UTC), args.dry_run)


if __name__ == "__main__":
    sys.exit(main())
