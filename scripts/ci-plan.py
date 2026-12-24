#!/usr/bin/env python3
"""Decide which jobs of quality.yml a run needs.

`plan` prints the job ids as JSON. main, a release tag and a run started by hand
get every job. A pull request always gets the quick jobs, which read the whole
repository, and a slow job when a changed path can affect it (AREAS). A path
that KNOWN does not list, a change to the CI itself, or a comparison that fails
selects every job: a gap here costs time, never a check. So does a pull request
whose base is not main: it can be pointed at main later, and then brings along
what its old base changed. A draft gets the quickest jobs only, and its gate
stays red.

`languages` prints the languages that CodeQL analyses (security.yml).

`gate` reads the `needs` context on stdin and fails unless every planned job
succeeded and every other job was skipped.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]

ES_SETUP = "arcane/home/honeypot-init/analysis/elasticsearch-setup.sh"
BACKEND = "arcane/home/honeypot-dashboard/backend-service/"

DRAFT = ("scripts-and-compose", "python-checks")
QUICK = (*DRAFT, "repository-tests")

# job -> path prefixes that can change its result. `go` also gets every
# directory with a go.mod. scripts/tests/test_ci_plan.py compares this with the
# paths the tests name.
AREAS: dict[str, tuple[str, ...]] = {
    "go": (),
    "backend-service": (
        BACKEND,
        ES_SETUP,
        "arcane/home/honeypot-agent-intrusion-worker/analysis/agent-intrusion-corpus/",
        "arcane/home/honeypot-dnp3/dnp3-honeypot/main.go",
        "scripts/service-identity",
        "swarm/stacks/vps-portbridge/",
    ),
    "elasticsearch-tests": ("analysis/tests/", ES_SETUP),
    "keycloak-tests": (
        "arcane/home/honeypot-keycloak/",
        "scripts/test-keycloak-",
        "scripts/test-oauth2-proxy-gateway-resilience.sh",
        "scripts/tests/fixtures/realm",
        "swarm/stacks/edge-",
        "swarm/stacks/keycloak/",
        "swarm/stacks/vps-edge/",
    ),
    "sensor-golden": (
        "addons/",
        "arcane/home/honeypot-elk/",
        "arcane/home/honeypot-utilities/analysis/log-maintenance.sh",
        ES_SETUP,
        "scripts/apiary",
        "swarm/stacks/elk/",
        "vps/honeypot-firewall.sh",
    ),
    "benchmark-corpus": (
        "analysis/ghidra/benchmarks/corpus/",
        "analysis/ghidra/benchmarks/polarity.py",
    ),
}

# The CI itself: everything runs.
CI = (".github/", "scripts/ci-", "scripts/github-ci-runner/")

# Places whose changes the quick jobs cover, apart from what AREAS lists.
KNOWN = (
    *("addons/", "analysis/", "arcane/", "auth-events-worker/", "base-images/", "branding/"),
    *("deploy-profiles/", "dev/", "docs/", "llm-worker/", "ml-worker/", "modules/", "ops/"),
    *("personas/", "portbridge/", "sandbox/", "scripts/", "swarm/", "technitium/", "tests/"),
    *("vault-worker/", "vps/"),
)


def jobs() -> list[str]:
    return [*QUICK, *AREAS]


def go_modules(root: Path = ROOT) -> tuple[str, ...]:
    out = subprocess.run(
        ["git", "ls-files", "--", "go.mod", "*/go.mod"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return tuple(line.removesuffix("go.mod") for line in out.splitlines() if "/vendor/" not in line)


def select(changed: list[str] | None, modules: tuple[str, ...]) -> list[str]:
    """The jobs for these changed paths; None means that they are not known."""
    if not changed:
        return jobs()
    picked = set(QUICK)
    areas = {**AREAS, "go": modules}
    for path in changed:
        top_level_text = "/" not in path and path.endswith((".md", ".png"))
        if path.startswith(CI) or not (path.startswith(KNOWN) or top_level_text):
            return jobs()
        if PurePosixPath(path).name in ("go.mod", "go.sum") or path.endswith(".go"):
            picked.add("go")
        picked.update(job for job, prefixes in areas.items() if path.startswith(prefixes))
    return [job for job in jobs() if job in picked]


def changed_in_merge(root: Path = ROOT) -> list[str] | None:
    """What a pull request's merge commit changes on its base."""
    parents = subprocess.run(
        ["git", "rev-list", "--parents", "-n", "1", "HEAD"],
        cwd=root,
        capture_output=True,
        text=True,
    )
    if parents.returncode != 0 or len(parents.stdout.split()) != 3:
        return None
    diff = subprocess.run(
        ["git", "diff", "--no-renames", "--name-only", "-z", "HEAD^1", "HEAD"],
        cwd=root,
        capture_output=True,
        text=True,
    )
    return [p for p in diff.stdout.split("\0") if p] if diff.returncode == 0 else None


def plan(event: str, draft: bool, base: str = "main", root: Path = ROOT) -> list[str]:
    if event != "pull_request":
        return jobs()
    if draft:
        return list(DRAFT)
    if base != "main":
        return jobs()
    return select(changed_in_merge(root), go_modules(root))


LANGUAGES = {
    "go": (".go", "go.mod"),
    "javascript-typescript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"),
    "python": (".py",),
}


def languages(event: str, draft: bool, base: str = "main", root: Path = ROOT) -> list[str]:
    """What CodeQL (security.yml) analyses."""
    if draft and event == "pull_request":
        return []
    changed = changed_in_merge(root) if event == "pull_request" and base == "main" else None
    if not changed or any(p.startswith(".github/") for p in changed):
        return list(LANGUAGES)
    return [name for name, ends in LANGUAGES.items() if any(p.endswith(ends) for p in changed)]


def verdict(needs: dict, planned: list[str], draft: bool) -> list[str]:
    """What keeps the gate red, one line each."""
    results = {job: entry.get("result", "") for job, entry in needs.items()}
    errors = []
    if results.pop("plan", "") != "success":
        errors.append("plan: did not succeed, so nothing says which jobs had to run")
    if not planned or set(planned) - set(jobs()):
        errors.append(f"plan: not a usable list of jobs: {planned}")
    # The backend job has a twin for GitHub-hosted runners; one of them runs.
    twin = results.pop("backend-service-cloud", "skipped")
    if twin != "skipped":
        own = results.get("backend-service")
        results["backend-service"] = twin if own == "skipped" else f"{own} and {twin}"
    for job in jobs():
        want = "success" if job in planned else "skipped"
        got = results.pop(job, "missing from the gate's needs")
        if got != want:
            errors.append(f"{job}: expected {want}, got {got}")
    errors += [f"{job}: not known to scripts/ci-plan.py" for job in results]
    if draft:
        errors.append("draft: the full run starts when the pull request is marked ready")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "languages", "gate"))
    command = parser.parse_args().command
    draft = os.environ.get("DRAFT") == "true"
    if command != "gate":
        pick = plan if command == "plan" else languages
        print(
            json.dumps(
                pick(os.environ["GITHUB_EVENT_NAME"], draft, os.environ.get("GITHUB_BASE_REF", ""))
            )
        )
        return 0
    planned = json.loads(os.environ.get("PLANNED") or "[]")
    needs = json.load(sys.stdin)
    errors = verdict(needs, planned, draft)
    lines = ["## Quality", "", "| Job | Planned | Result |", "| --- | --- | --- |"]
    lines += [
        f"| {job} | {'yes' if job.removesuffix('-cloud') in [*planned, 'plan'] else 'no'} "
        f"| {entry.get('result')} |"
        for job, entry in needs.items()
    ]
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    for error in errors:
        print(f"::error::{error}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
