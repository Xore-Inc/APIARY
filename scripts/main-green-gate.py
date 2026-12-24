#!/usr/bin/env python3
"""Pull requests do not merge while main is red (#4308).

A PR's own checks say nothing about main: the PR runs on GitHub-hosted
runners, main's push runs on the homeserver runners, and the base-image scan
is differential on a PR but absolute on main. Red landed on main on
2026-12-02 and a PR that was green on its own still merged on top of it.

Two modes, both reading main the way scripts/main-health-watch.py does (the
newest completed run of each gated workflow on main decides):

  check  --pr N      The required "Main is green" check. Exit 1 while any of
                     those workflows is red on main, unless the PR carries the
                     `fixes-main` label (the PR that repairs main has to be
                     able to merge into a red main; the label is a statement
                     that its diff touches the failing lane, reviewed like any
                     other claim).
  rerun              Run by main-green.yml when a main workflow completes.
                     Re-runs the "Main is green" run of every open PR whose
                     recorded verdict no longer matches main, so a PR that was
                     green flips red when main breaks and a red one flips
                     green when main recovers, without a new push.

A job of main that waits for one of our runners for more than STALLED_AFTER blocks
as well: main has no result then, and our runners are probably down.

Needs gh and GITHUB_REPOSITORY.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

LABEL = "fixes-main"
# The workflows whose red on main stops a merge. The base-image scan is
# watched by the alarm (main-health-watch.py) but not gated yet: its full scan
# has been red since 2026-11-09 on upstream drift (#3923, 48 references, most
# of them third-party images with no fixed release), so gating on it would stop
# every merge, including the ones that repair other lanes, for as long as that
# takes. It joins this tuple when #3923 is closed -- the test pins that.
GATE_WORKFLOWS = ("quality.yml", "containers.yml", "security.yml")
GATE_WORKFLOW = "main-green.yml"
# A whole run of main takes about 10 minutes.
STALLED_AFTER = timedelta(minutes=45)

_spec = importlib.util.spec_from_file_location(
    "main_health_watch", Path(__file__).resolve().parent / "main-health-watch.py"
)
mhw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mhw)


def red_workflows(repo: str) -> dict[str, dict]:
    return {wf: e for wf, e in mhw.assess(repo, workflows=GATE_WORKFLOWS).items() if e["red"]}


def stalled_jobs(repo: str) -> list[dict]:
    """Jobs of main that have been waiting for one of our runners for too long."""
    limit = datetime.now(UTC) - STALLED_AFTER

    def old(date: str) -> bool:
        return datetime.fromisoformat(date.replace("Z", "+00:00")) < limit

    stalled = []
    for wf in GATE_WORKFLOWS:
        for status in ("queued", "in_progress"):
            for run in mhw.gh_json(
                *("run", "list", "-R", repo, "--workflow", wf, "--branch", "main"),
                *("--status", status, "--limit", "20", "--json", "databaseId,startedAt"),
            ):
                if not old(run["startedAt"]):
                    continue
                path = f"repos/{repo}/actions/runs/{run['databaseId']}/jobs?per_page=100"
                stalled += [
                    {**job, "workflow": wf}
                    for page in mhw.gh_json("api", path, "--paginate", "--slurp")
                    for job in page["jobs"]
                    if job["status"] == "queued"
                    and "self-hosted" in job["labels"]
                    and old(job["created_at"])
                ]
    return stalled


def pr_labels(repo: str, pr: int) -> set[str]:
    data = mhw.gh_json("pr", "view", str(pr), "-R", repo, "--json", "labels")
    return {label["name"] for label in data["labels"]}


def explain(red: dict[str, dict]) -> list[str]:
    lines = []
    for wf, e in red.items():
        latest = e["latest"]
        lines.append(f"{wf}: {latest['conclusion']} on {latest['headSha'][:10]} ({latest['url']})")
        if e.get("jobs"):
            lines.append(f"  failing jobs: {', '.join(e['jobs'])}")
    return lines


def explain_stalled(repo: str, stalled: list[dict]) -> list[str]:
    return [
        f"{job['workflow']}, {job['name']}: queued since {job['created_at']} ({job['html_url']})"
        for job in stalled
    ] + [
        "",
        "Main waits for our own runners. See whether they are online:",
        f"  gh api repos/{repo}/actions/runners --jq '.runners[] | [.name, .status, .busy]'",
        "If they cannot be brought back soon, move main to GitHub-hosted machines:",
        f"  gh variable set CI_OWN_RUNNERS -R {repo} --body off",
        "then cancel the waiting runs and start new ones instead of re-running them",
        '(docs/CI-CD.md, "Where jobs run"). Then re-run this check.',
    ]


def check(repo: str, pr: int) -> int:
    red = red_workflows(repo)
    stalled = stalled_jobs(repo)
    if stalled and LABEL not in pr_labels(repo, pr):
        print("::error::main has no result: jobs have been waiting for over 45 minutes")
        print("\n".join([*explain(red), *explain_stalled(repo, stalled)]))
        return 1
    if not red:
        print("main is green: the newest run of every workflow that runs on main succeeded")
        return 0
    lines = explain(red)
    if LABEL in pr_labels(repo, pr):
        print(f"main is red, but #{pr} is labelled {LABEL}: it is allowed to merge to repair it")
        print("\n".join(lines))
        return 0
    print(f"::error::main is red; #{pr} does not merge until it is green again")
    print("\n".join(lines))
    print()
    print(
        "Fix main first (a PR that repairs it carries the label "
        f"`{LABEL}`), or re-run the failed main run once if it was a flake. "
        "When main is green again this check re-runs on its own."
    )
    return 1


def verdict(red: dict[str, dict] | list[dict], labels: set[str]) -> str:
    return "failure" if red and LABEL not in labels else "success"


def rerun(repo: str) -> int:
    red = red_workflows(repo) or stalled_jobs(repo)
    prs = mhw.gh_json(
        "pr",
        "list",
        "-R",
        repo,
        "--state",
        "open",
        "--limit",
        "100",
        "--json",
        "number,headRefOid,labels",
    )
    flipped = 0
    for pr in prs:
        runs = mhw.gh_json(
            "run",
            "list",
            "-R",
            repo,
            "--workflow",
            GATE_WORKFLOW,
            "--commit",
            pr["headRefOid"],
            "--event",
            "pull_request",
            "--limit",
            "1",
            "--json",
            "databaseId,conclusion,status",
        )
        if not runs or runs[0]["status"] != "completed":
            continue  # never ran (a fresh push starts its own) or still running (it reads main when it runs)
        labels = {label["name"] for label in pr["labels"]}
        want = verdict(red, labels)
        if runs[0]["conclusion"] in ("success", "failure") and runs[0]["conclusion"] != want:
            mhw.gh("run", "rerun", str(runs[0]["databaseId"]), "-R", repo)
            flipped += 1
            print(f"#{pr['number']}: re-running the gate ({runs[0]['conclusion']} -> {want})")
    print(f"{flipped} open PR(s) re-evaluated; main is {'red' if red else 'green'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    c = sub.add_parser("check")
    c.add_argument("--pr", type=int, required=True)
    sub.add_parser("rerun")
    args = parser.parse_args(argv)
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not repo:
        print("FAIL: GITHUB_REPOSITORY must be set", file=sys.stderr)
        return 1
    return check(repo, args.pr) if args.mode == "check" else rerun(repo)


if __name__ == "__main__":
    sys.exit(main())
