#!/usr/bin/env python3
"""Monthly cadence for #2315: notice when the pinned Elastic trio falls
behind upstream, and file the bump issue instead of relying on someone
remembering to check elastic.co/release-notes.

The pin at 9.5.1 sat unbumped until #2315 found it by hand during an
unrelated audit sweep -- exactly the "drift that happened to nobody
noticing" #1956 warned about. This script is the owner #2315 asked for:
it runs monthly, resolves the current manifest-list digest for each pinned
image's tag family, and opens (or updates) one tracking issue naming
whichever of elasticsearch/kibana/filebeat has a newer patch/minor
available than what the compose files pin today.

Every tracked file in the repository is scanned for an Elastic image pin
(#3995), not just two Compose files. The Compose files (honeypot-elk and
honeypot-init) are only part of it: the live Swarm stacks
(swarm/stacks/elasticsearch, swarm/stacks/kibana), the weekly schemathesis
workflow and the analysis/tests harnesses each pin the image too, and the
watcher used to see none of them. A pin that drifts in any of those places
must be seen here, not discovered by accident. All pins for one image must be
byte-identical (tag *and* digest); a divergence is reported as a failure, not
ignored. Markdown and docs/ are not scanned: they hold records and examples
(docs/runtime-compatibility-record.md quotes the old 9.5.1 pin on purpose).

It does NOT bump the pin itself -- verification (CONTAINER-UPDATES.md's
own checklist: real release notes, the Arkime-as-second-consumer check,
running the ES_IMAGE-hardcoding tests for real) is a human-in-the-loop
step, deliberately not automated here.

Exit status is the whole point of the guardrail:
  0  every image was checked and every pin is current
  1  at least one image could NOT be checked (fetch failure, missing pin,
     pins disagreeing between compose files), or a newer release exists.
A run that could not reach the registry must never look like a clean run,
so an unreachable image is an error naming that image -- never a silent
"trio is current" off a partial check.

Usage: python3 scripts/elastic-release-watch.py [--dry-run]
       --dry-run prints the issue it would file instead of touching GitHub.
Needs: GH_TOKEN (repo scope) in the environment for the gh CLI calls.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Directories whose contents are records or examples, not deployed pins.
SCAN_EXCLUDED_DIRS = {".git", "graphify-out", "docs", "node_modules", "target", ".grit"}
# Pins for the watched images are plain text: compose, YAML, shell, Python, Go,
# Rust sources and the GitHub workflows. Anything larger than this is skipped.
SCAN_MAX_BYTES = 2_000_000


def pin_files() -> list[Path]:
    """Every tracked text file that could carry an Elastic image pin.

    `git ls-files` is authoritative when the repo is a git checkout (the CI
    job and the homeserver both are); a plain walk is the fallback. Docs and
    Markdown are excluded on purpose, see the module docstring.
    """
    try:
        out = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z"],
            check=True,
            capture_output=True,
        ).stdout.decode("utf-8", "surrogateescape")
        rels = [r for r in out.split("\0") if r]
    except (subprocess.CalledProcessError, FileNotFoundError):
        rels = [str(p.relative_to(ROOT)) for p in ROOT.rglob("*") if p.is_file()]
    files: list[Path] = []
    for rel in rels:
        parts = Path(rel).parts
        if any(part in SCAN_EXCLUDED_DIRS for part in parts):
            continue
        if Path(rel).suffix.lower() == ".md":
            continue
        path = ROOT / rel
        if path.is_file() and path.stat().st_size <= SCAN_MAX_BYTES:
            files.append(path)
    return files


REPO = "Xore/APIARY"
TRACKING_LABELS = ["ops", "dependencies"]
# The repository is public: anyone can open an issue or comment on one. Only
# these authors are ever read. Same set as scripts/main-health-watch.py.
TRUSTED_LOGINS = frozenset({"xore", "xore-agent", "github-actions"})

# The docker.elastic.co tag lists are ~48k tags / ~2.5 MB each and measure
# 15-18s to transfer from a warm connection, so the original timeout=15 was
# below the real cost of the request and two of the three images timed out
# on every run. Budget ~5x the measured worst case, with one retry.
AUTH_TIMEOUT = 30
TAGS_TIMEOUT = 90
FETCH_ATTEMPTS = 2

# One row per pinned image this watch owns. "repo" is the docker.elastic.co
# path; "current" is read live from ELK_COMPOSE rather than hardcoded here,
# so this script can't itself drift out of sync with the pin it's checking.
IMAGES = [
    {"name": "elasticsearch", "repo": "elasticsearch/elasticsearch"},
    {"name": "kibana", "repo": "kibana/kibana"},
    {"name": "filebeat", "repo": "beats/filebeat"},
]

AUTH_URL = "https://docker-auth.elastic.co/auth?service=token-service&scope=repository:{repo}:pull"
TAGS_URL = "https://docker.elastic.co/v2/{repo}/tags/list"


def is_ours(item: dict) -> bool:
    """True for an issue or comment written by one of TRUSTED_LOGINS. gh spells
    the bot `github-actions`, `app/github-actions` or `github-actions[bot]`."""
    login = (item.get("author") or {}).get("login") or ""
    return login.lower().removeprefix("app/").removesuffix("[bot]") in TRUSTED_LOGINS


def tracking_issue(matches: list[dict], title: str) -> int | None:
    """The issue this watch filed earlier. `--search` is a full-text match over
    every issue in a public repository, so require our author and the exact title."""
    return next((m["number"] for m in matches if m.get("title") == title and is_ours(m)), None)


def find_pins(repo: str) -> list[tuple[Path, str, str]]:
    """Every pin of `repo` across the repository, as (file, version, full ref).

    Returns one entry per occurrence -- duplicates across (or within) files
    are kept, precisely so main() can assert they all agree.
    """
    pattern = re.compile(
        rf"docker\.elastic\.co/{re.escape(repo)}:(\d+\.\d+\.\d+)@(sha256:[0-9a-f]{{64}})"
    )
    pins: list[tuple[Path, str, str]] = []
    for path in pin_files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        for m in pattern.finditer(text):
            pins.append((path, m.group(1), f"{m.group(1)}@{m.group(2)}"))
    return pins


def find_derived_pins(name: str) -> list[tuple[Path, str, str]]:
    """#3923: the same image pinned through its derived base image
    (ghcr.io/xore-inc/base-<name>:X.Y.Z@sha256:...), as (file, version, ref).

    Compose files and stacks pin the derived image; the upstream ref lives in
    the definition and in test scripts. Both count toward the cadence check.
    """
    pattern = re.compile(
        rf"ghcr\.io/xore-inc/base-{re.escape(name)}:(\d+\.\d+\.\d+)@(sha256:[0-9a-f]{{64}})"
    )
    pins: list[tuple[Path, str, str]] = []
    for path in pin_files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        for m in pattern.finditer(text):
            pins.append((path, m.group(1), f"{m.group(1)}@{m.group(2)}"))
    return pins


def fetch_tags(repo: str) -> list[str]:
    last: Exception | None = None
    for attempt in range(1, FETCH_ATTEMPTS + 1):
        try:
            token_req = urllib.request.Request(AUTH_URL.format(repo=repo))
            with urllib.request.urlopen(token_req, timeout=AUTH_TIMEOUT) as resp:
                token = json.load(resp)["token"]
            tags_req = urllib.request.Request(
                TAGS_URL.format(repo=repo), headers={"Authorization": f"Bearer {token}"}
            )
            with urllib.request.urlopen(tags_req, timeout=TAGS_TIMEOUT) as resp:
                return json.load(resp).get("tags", [])
        except Exception as e:  # noqa: BLE001 -- retried, then surfaced as a failure
            last = e
            print(
                f"warn: attempt {attempt}/{FETCH_ATTEMPTS} to fetch tags for {repo} failed: {e}",
                file=sys.stderr,
            )
    raise RuntimeError(f"{FETCH_ATTEMPTS} attempts failed, last error: {last}")


def latest_stable(tags: list[str]) -> str | None:
    # Plain X.Y.Z tags only -- skip -SNAPSHOT/-beta/arch-suffixed variants.
    versions = []
    for t in tags:
        m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", t)
        if m:
            versions.append(tuple(int(x) for x in m.groups()))
    if not versions:
        return None
    versions.sort()
    return ".".join(str(x) for x in versions[-1])


def main(dry_run: bool = False) -> int:
    behind: list[str] = []
    # Anything that means "this image was NOT successfully checked". A
    # non-empty list makes the run red no matter what the checked images
    # said -- the original bug was warning to stderr and returning 0.
    unchecked: list[str] = []

    for image in IMAGES:
        name, repo = image["name"], image["repo"]

        pins = find_pins(repo)
        derived_pins = find_derived_pins(name)
        if not pins and not derived_pins:
            unchecked.append(f"{name}: no {repo} pin found in the repository's tracked files")
            continue

        # #2315's actual defect class: the same image pinned in two compose
        # files and only one of them bumped. Divergence is a finding, not a
        # detail to paper over by picking the first match.
        # The upstream ref (definition, test scripts) and the derived-image ref
        # (compose, stacks) each have one digest, and both name one version.
        bad = []
        for group, label in ((pins, "upstream"), (derived_pins, "derived")):
            if len({ref for _, _, ref in group}) > 1:
                detail = "; ".join(f"{p.relative_to(ROOT)} -> {ref}" for p, _, ref in group)
                bad.append(f"{label} pins disagree ({detail})")
        versions = {version for _, version, _ in pins + derived_pins}
        if len(versions) > 1:
            bad.append(f"upstream and derived pins name different versions ({sorted(versions)})")
        if bad:
            unchecked.append(f"{name}: " + "; ".join(bad))
            continue

        all_pins = pins + derived_pins
        pinned = all_pins[0][1]
        where = ", ".join(str(p.relative_to(ROOT)) for p, _, _ in all_pins)
        print(f"{name}: pinned {pinned} in {len(all_pins)} place(s): {where}")

        try:
            tags = fetch_tags(repo)
        except Exception as e:  # network egress, auth, or registry shape changed
            unchecked.append(f"{name}: could not fetch tags for {repo}: {e}")
            continue

        latest = latest_stable(tags)
        if latest is None:
            unchecked.append(f"{name}: no plain X.Y.Z tag found for {repo}")
            continue

        if tuple(map(int, latest.split("."))) > tuple(map(int, pinned.split("."))):
            behind.append(f"- **{name}**: pinned at {pinned}, {latest} is available")
            print(f"{name}: pinned {pinned} < latest {latest}")
        else:
            print(f"{name}: pinned {pinned} is current (latest seen: {latest})")

    if unchecked:
        print(
            f"elastic-release-watch: FAILED -- {len(unchecked)} of {len(IMAGES)} image(s) "
            "could not be checked, so this run proves nothing about them:",
            file=sys.stderr,
        )
        for line in unchecked:
            print(f"  - {line}", file=sys.stderr)

    if not behind:
        if unchecked:
            return 1
        print(
            f"elastic-release-watch: all {len(IMAGES)} images checked, trio is current, "
            "nothing to file"
        )
        return 0

    title = "Elastic trio has a newer release available"
    body = (
        "Filed automatically by `scripts/elastic-release-watch.py` (the #2315 monthly cadence).\n\n"
        + "\n".join(behind)
        + "\n\nMust-move-together: elasticsearch/kibana/filebeat may not lead or lag each other -- "
        "bump all three in one change even if only one moved. Every pin listed above is pinned in "
        "both `arcane/home/honeypot-elk/compose.yml` and (for elasticsearch) "
        "`arcane/home/honeypot-init/compose.yml` -- move them together. Follow "
        "`docs/CONTAINER-UPDATES.md`'s checklist, including the Arkime-as-second-ES-consumer check "
        "and running the ES_IMAGE-hardcoding tests under `analysis/tests/` for real against the new "
        "digest before merging."
    )
    if unchecked:
        body += "\n\n**Incomplete run** -- these images could not be checked at all:\n" + "\n".join(
            f"- {line}" for line in unchecked
        )

    if dry_run:
        print("elastic-release-watch: --dry-run, would file/update this issue:")
        print(f"  title: {title}")
        for line in body.splitlines():
            print(f"  | {line}")
        return 1 if unchecked else 0

    existing = subprocess.run(
        [
            "gh",
            "issue",
            "list",
            "-R",
            REPO,
            "--search",
            title,
            "--state",
            "open",
            "--json",
            "number,title,author",
            "--limit",
            "100",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    number = tracking_issue(json.loads(existing.stdout or "[]"), title)
    if number:
        subprocess.run(
            ["gh", "issue", "comment", str(number), "-R", REPO, "--body", body],
            check=True,
        )
        print(f"elastic-release-watch: updated existing issue #{number}")
    else:
        args = ["gh", "issue", "create", "-R", REPO, "--title", title, "--body", body]
        for label in TRACKING_LABELS:
            args += ["--label", label]
        result = subprocess.run(args, capture_output=True, text=True, check=True)
        print(f"elastic-release-watch: filed {result.stdout.strip()}")
    # An issue was filed, so the newer-release path has done its job and is
    # green; an image we could not check at all is still red.
    return 1 if unchecked else 0


if __name__ == "__main__":
    sys.exit(main("--dry-run" in sys.argv[1:]))
