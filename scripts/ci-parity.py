#!/usr/bin/env python3
"""Compare the checks of a merged PR with those of the commit it became (#4773).

A pull request and the push that follows it do not run the same jobs: main
publishes, scans and uses the self-hosted runners. This lists every job that
ran on one side only, or on another kind of runner, so each can be marked as
intended or as a gap.

Jobs are matched by workflow and job name, without the "(GitHub-hosted)"
suffix. A skipped job did not run. A re-run counts once, by its last attempt.

Usage: ci-parity.py PR_NUMBER [--repo owner/name]   (needs gh)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys

SUFFIX = " (GitHub-hosted)"
# The event whose runs count on each side of a merge.
PR_EVENT, MAIN_EVENT = "pull_request", "push"


def gh_pages(path: str) -> list[dict]:
    out = subprocess.run(
        ["gh", "api", path, "--paginate", "--slurp"], capture_output=True, text=True
    )
    if out.returncode != 0:
        sys.exit(f"ci-parity: gh api {path}: {out.stderr.strip()}")
    return json.loads(out.stdout)


def jobs(repo: str, sha: str, event: str, pages=gh_pages) -> dict[tuple[str, str], str]:
    """(workflow, job) -> runner kind, for every job that ran for `sha`."""
    found: dict[tuple[str, str], str] = {}
    query = f"repos/{repo}/actions/runs?head_sha={sha}&event={event}&per_page=100"
    runs = [run for page in pages(query) for run in page["workflow_runs"]]
    for run in sorted(runs, key=lambda r: r["id"]):
        for page in pages(f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=50"):
            for job in page["jobs"]:
                if job["conclusion"] == "skipped":
                    continue
                kind = "self-hosted" if "self-hosted" in job["labels"] else "hosted"
                found[(run["name"], job["name"].removesuffix(SUFFIX))] = kind
    return found


def compare(pr: dict[tuple[str, str], str], main: dict[tuple[str, str], str]) -> list[str]:
    lines = []
    for title, keys in (
        ("Only on the pull request", pr.keys() - main.keys()),
        ("Only on main", main.keys() - pr.keys()),
    ):
        lines += [f"## {title} ({len(keys)})", *(f"- {w}: {j}" for w, j in sorted(keys)), ""]
    moved = sorted(k for k in pr.keys() & main.keys() if pr[k] != main[k])
    lines.append(f"## Other kind of runner on main ({len(moved)})")
    lines += [f"- {w}: {j}: {pr[w, j]} -> {main[w, j]}" for w, j in moved]
    return lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("pr", type=int)
    ap.add_argument("--repo", default="Xore-Inc/APIARY")
    args = ap.parse_args(argv)
    pull = gh_pages(f"repos/{args.repo}/pulls/{args.pr}")[0]
    if not pull["merged"]:
        sys.exit(f"ci-parity: #{args.pr} is not merged")
    head, merged = pull["head"]["sha"], pull["merge_commit_sha"]
    print(f"# CI parity of #{args.pr}: {head[:10]} (PR) and {merged[:10]} (main)\n")
    before = jobs(args.repo, head, PR_EVENT)
    after = jobs(args.repo, merged, MAIN_EVENT)
    print("\n".join(compare(before, after)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
