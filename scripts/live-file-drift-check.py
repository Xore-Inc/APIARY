#!/usr/bin/env python3
"""Compare the compose files that are live on the VPS and the homeserver with
`origin/main`, and open an issue when they differ (#4264).

#4264 started with the live VPS `docker-compose.yml` found to differ from
`vps/docker-compose.yml` on `main` beyond the lines the change in hand touched
(the #3120 comment block, the oauth2-proxy lines). Nothing had noticed: a
deploy from the repo could silently revert a live fix, or the repo could be
missing one. The existing sweeps look elsewhere: `compose-drift-watch.py`
asks whether a service has any container at all, and
`arcane-sync-drift-report.py` reads Arcane's own sync timestamps, which says
nothing about whether the file on disk is the file in the repo.

What this compares
------------------
Content, byte for byte, as sha256:

* `vps`: `/root/vps/docker-compose.yml` against `vps/docker-compose.yml`.
* `homeserver`: for every Arcane gitops sync of type project/compose (the API
  lists them with their repository, branch and compose path), the stack's
  compose file under `/var/dockge/stacks/<project>/` against the same path on
  the sync's branch of its repository. Swarm stacks have no file on disk to
  compare; their record is the cluster's, not this check's.

`main` is read from GitHub (`gh api`), not from a local checkout, so the answer
does not depend on which worktree is on which branch, and a checkout that is
behind cannot hide drift.

* host files (#4418): every row of `scripts/host-files.manifest` (live path on a
  host, repo path on main): the installed workers, libexec scripts, sandbox host
  files and systemd units. The sandbox and drainer files drifted unnoticed
  before; this reads them with the same sha256 comparison and grace. A row of a
  module repository is read at the commit `modules/lock.json` pins on main, the
  commit its installers run from; what the module merged since is not expected.

Merged is not deployed
----------------------
Merging to `main` does not deploy (docs/ARCANE-GIT-SYNC.md), so a file that
changed on `main` a few hours ago legitimately differs from the live one.
A difference counts as DRIFT only when the repo file's last commit on the
branch is older than `--grace-hours` (default 24, `LIVE_DRIFT_GRACE_HOURS`);
younger differences are listed as `pending deploy`, not alarmed. For a module's
file the grace starts when the pin brought the new content.

What it never does
------------------
It never prints, uploads or stores the content of either file: a live compose
file can name things that do not belong in an issue. The report carries names,
paths, short hashes, sizes and counts of differing lines. It reads no secret,
and the Arcane API key (only needed to list the syncs) is read from
`ARCANE_API_KEY_FILE` and handed to curl on stdin through ssh, never on a
command line.

Only a complete run closes the alarm
----------------------------------
A run that did not look at everything (a list that could not be read,
`--vps-only`, `--no-host-files`, `--ignore`) names the gap and leaves the alarm
open (scripts/lib/watch_outcome.py). A state is reported unless it is the one
the newest report of our own already says, so one that comes back is reported
again.

Exit status: 0 nothing drifted, 1 drift (or a watched file that could not be
read: a broken check is never reported as a healthy one), 2 the check could not
see everything it should (a list could not be read) or could not run at all.
With `--dry-run` nothing is written to GitHub.

Run by `apiary-live-file-drift-check.timer` on the backup host
(`scripts/install-live-file-drift-check.sh`), which has ssh to both hosts and a
logged-in `gh`.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

LABEL = "live-file-drift-alarm"
DEFAULT_REPO = "Xore-Inc/APIARY"
VPS_HOST = os.environ.get("LIVE_DRIFT_VPS_HOST", "vps")
HOMESERVER_HOST = os.environ.get("LIVE_DRIFT_HOMESERVER_HOST", "homeserver")
VPS_LIVE_ROOT = "/root/vps"
STACKS_ROOT = "/var/dockge/stacks"
ARCANE_URL = os.environ.get("ARCANE_URL", "http://10.8.0.2:3552")
ARCANE_KEY_FILE = os.environ.get(
    "ARCANE_API_KEY_FILE", str(Path.home() / ".config/apiary/arcane-api-key")
)
MARKER = "live-file-drift-set:"
MARKED = re.compile(re.escape(MARKER) + r"[0-9a-f]{16}")
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]


def _load_watch_outcome():
    """lib/watch_outcome.py in a checkout, beside this file where it is installed."""
    here = Path(__file__).resolve().parent
    places = (here / "lib" / "watch_outcome.py", here / "watch_outcome.py")
    path = next((p for p in places if p.is_file()), places[0])
    spec = importlib.util.spec_from_file_location("watch_outcome", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


watch_outcome = _load_watch_outcome()
is_ours = watch_outcome.is_ours


@dataclass
class Watch:
    """One live file and the repo file it should equal."""

    host: str
    name: str
    live_path: str
    repo: str  # owner/name on GitHub
    repo_path: str
    branch: str = "main"  # or the pinned commit of a module
    pinned_in: str = ""  # the repository whose modules/lock.json pins that commit
    alt_live_paths: tuple[str, ...] = ()
    # A required file that is missing is an alarm. A sync-derived one may
    # legitimately have no compose on disk (a retired stack's directory keeps
    # only its .env), which is reported but is not drift.
    required: bool = False


@dataclass
class Result:
    watch: Watch
    state: str  # same | drift | pending | absent | unreadable
    detail: str = ""
    live_sha: str = ""
    repo_sha: str = ""
    live_bytes: int = 0
    repo_bytes: int = 0
    changed_lines: int = 0
    repo_changed: str = ""
    live_side: str = ""  # of a drifted file: which version the live one is


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr)
    sys.exit(2)


def run(
    args: list[str], stdin: str | None = None, timeout: int = 120
) -> subprocess.CompletedProcess:
    return subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)


def ssh(
    host: str, command: str, stdin: str | None = None, timeout: int = 120
) -> subprocess.CompletedProcess:
    return run(["ssh", *SSH_OPTS, host, command], stdin=stdin, timeout=timeout)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- the watch list --------------------------------------------------------


def static_watches(repo: str) -> list[Watch]:
    return [
        Watch(
            host=VPS_HOST,
            name="docker-compose.yml",
            live_path=f"{VPS_LIVE_ROOT}/docker-compose.yml",
            repo=repo,
            repo_path="vps/docker-compose.yml",
            required=True,
        )
    ]


MANIFEST_PATH = "scripts/host-files.manifest"
LOCK_PATH = "modules/lock.json"
COMMIT = re.compile(r"[0-9a-f]{40}")


def pinned_commit(lock: dict, repo: str) -> str | None:
    """The commit modules/lock.json pins `owner/name` at, None without a valid pin."""
    entry = lock.get(repo.rpartition("/")[2])
    commit = entry.get("commit") if isinstance(entry, dict) else None
    return commit if isinstance(commit, str) and COMMIT.fullmatch(commit) else None


def parse_manifest(text: str, repo: str, lock: dict) -> list[Watch]:
    """Rows of `host<TAB>live path<TAB>repo path`; `#` lines and blanks are comments.
    `owner/name:path` names a file of a module, read at the commit `lock` pins.
    A row names the host by role (`homeserver`, `vps`) so the aliases stay in one place."""
    hosts = {"homeserver": HOMESERVER_HOST, "vps": VPS_HOST}
    watches = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.rstrip("\n").split("\t")
        if (
            len(parts) != 3
            or parts[0] not in hosts
            or not parts[1].startswith("/")
            or not parts[2]
            or ".." in parts[2]
        ):
            raise ValueError(
                f"{MANIFEST_PATH}:{number}: expected 'homeserver|vps<TAB>/live/path<TAB>repo/path'"
            )
        other, _, path = parts[2].rpartition(":")
        commit = pinned_commit(lock, other) if other else "main"
        if commit is None:
            raise ValueError(f"{MANIFEST_PATH}:{number}: {LOCK_PATH} does not pin {other}")
        watches.append(
            Watch(
                host=hosts[parts[0]],
                name=parts[1],
                live_path=parts[1],
                repo=other or repo,
                repo_path=path,
                branch=commit,
                pinned_in=repo if other else "",
                required=True,
            )
        )
    return watches


def host_file_watches(repo: str) -> list[Watch]:
    """The manifest and the pins, read from the repo on GitHub like every other repo side."""
    manifest = github_file(repo, MANIFEST_PATH, "main")
    lock = github_file(repo, LOCK_PATH, "main")
    if manifest is None or lock is None:
        raise RuntimeError(f"{MANIFEST_PATH} or {LOCK_PATH} could not be read on {repo}@main")
    return parse_manifest(manifest.decode(), repo, json.loads(lock))


def repo_slug(url: str, fallback: str) -> str:
    """`https://github.com/Xore/APIARY.git` -> `Xore/APIARY` (GitHub redirects a
    renamed or transferred repository, `gh api` follows it)."""
    text = (url or "").strip()
    for prefix in ("https://github.com/", "git@github.com:", "ssh://git@github.com/"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
            break
    else:
        return fallback
    text = text.removesuffix(".git").strip("/")
    return text if text.count("/") == 1 else fallback


def watches_from_syncs(syncs: list[dict], fallback_repo: str) -> list[Watch]:
    """Project and plain-compose syncs only. A swarm stack has no file on the
    host to compare."""
    watches = []
    for sync in syncs:
        if sync.get("targetType") not in ("project", "compose"):
            continue
        project = sync.get("projectName") or sync.get("name")
        compose_path = sync.get("composePath")
        if not project or not compose_path:
            continue
        base = f"{STACKS_ROOT}/{project}"
        primary = f"{base}/{Path(compose_path).name}"
        alternates = tuple(
            p for p in (f"{base}/compose.yml", f"{base}/docker-compose.yml") if p != primary
        )
        watches.append(
            Watch(
                host=HOMESERVER_HOST,
                name=f"{project}",
                live_path=primary,
                alt_live_paths=alternates,
                repo=repo_slug((sync.get("repository") or {}).get("url", ""), fallback_repo),
                repo_path=compose_path,
                branch=sync.get("branch") or "main",
            )
        )
    unique: dict[tuple[str, str], Watch] = {}
    for watch in watches:
        unique.setdefault((watch.host, watch.live_path), watch)
    return sorted(unique.values(), key=lambda w: (w.host, w.name))


def fetch_syncs() -> list[dict]:
    """The Arcane sync records, through the homeserver (Arcane is internal-only
    and the backup host has no route to it). The key goes in on stdin as a curl
    header file, never on a command line or in the output."""
    try:
        key = Path(ARCANE_KEY_FILE).read_text().strip()
    except OSError as error:
        raise RuntimeError(
            f"cannot read the Arcane key file {ARCANE_KEY_FILE}: {error.strerror}"
        ) from None
    url = f"{ARCANE_URL.rstrip('/')}/api/agents/0/gitops/syncs?limit=100"
    done = ssh(
        HOMESERVER_HOST,
        f"curl -sS -m 30 -H @- {shlex.quote(url)}",
        stdin=f"X-API-Key: {key}\n",
        timeout=60,
    )
    if done.returncode != 0:
        raise RuntimeError(f"Arcane syncs request failed (curl exit {done.returncode})")
    try:
        data = json.loads(done.stdout)
    except ValueError:
        raise RuntimeError(
            "Arcane syncs answered something that is not JSON (401? expired key?)"
        ) from None
    items = data.get("data") if isinstance(data, dict) else data
    if not isinstance(items, list) or not items:
        raise RuntimeError("Arcane listed no syncs")
    return items


# --- reading both sides ----------------------------------------------------


def live_digests(host: str, watches: list[Watch]) -> dict[str, tuple[str, int] | None]:
    """sha256 and size of each live file (first existing candidate path), one
    ssh call per host. None = no readable file."""
    candidates = []
    for watch in watches:
        candidates.extend([watch.live_path, *watch.alt_live_paths])
    script = (
        'for p in "$@"; do '
        'if [ -r "$p" ]; then s=$(sha256sum "$p" | cut -d" " -f1); n=$(wc -c < "$p"); '
        'echo "$p $s $n"; fi; done'
    )
    sudo = "" if host == VPS_HOST else "sudo -n "
    quoted = " ".join(shlex.quote(p) for p in candidates)
    done = ssh(host, f"{sudo}sh -c {shlex.quote(script)} sh {quoted}")
    if done.returncode != 0:
        raise RuntimeError(f"ssh {host} failed (exit {done.returncode})")
    found: dict[str, tuple[str, int]] = {}
    for line in done.stdout.splitlines():
        parts = line.rsplit(" ", 2)
        if len(parts) == 3 and len(parts[1]) == 64:
            found[parts[0]] = (parts[1], int(parts[2]))
    out: dict[str, tuple[str, int] | None] = {}
    for watch in watches:
        out[watch.name] = next(
            (found[p] for p in (watch.live_path, *watch.alt_live_paths) if p in found), None
        )
    return out


def live_text(watch: Watch) -> str | None:
    sudo = "" if watch.host == VPS_HOST else "sudo -n "
    for path in (watch.live_path, *watch.alt_live_paths):
        done = ssh(watch.host, f"{sudo}cat {shlex.quote(path)}")
        if done.returncode == 0:
            return done.stdout
    return None


def github_file(repo: str, path: str, ref: str) -> bytes | None:
    done = subprocess.run(
        [
            "gh",
            "api",
            "-H",
            "Accept: application/vnd.github.raw",
            f"repos/{repo}/contents/{path}?ref={ref}",
        ],
        capture_output=True,
        timeout=60,
    )
    return done.stdout if done.returncode == 0 else None


def repo_file(watch: Watch) -> bytes | None:
    return github_file(watch.repo, watch.repo_path, watch.branch)


def last_commit(
    repo: str, path: str, ref: str, until: datetime | None = None
) -> tuple[str, datetime] | None:
    """The newest commit that touched the path, up to `until`."""
    query = f"path={path}&sha={ref}&per_page=1"
    if until:
        query += f"&until={until:%Y-%m-%dT%H:%M:%SZ}"
    jq = '.[0] // empty | .sha + " " + .commit.committer.date'
    done = run(["gh", "api", f"repos/{repo}/commits?{query}", "--jq", jq], timeout=60)
    sha, _, date = done.stdout.strip().partition(" ")
    if done.returncode != 0 or not date:
        return None
    try:
        return sha, datetime.fromisoformat(date.replace("Z", "+00:00"))
    except ValueError:
        return None


def repo_last_change(watch: Watch, grace_start: datetime) -> datetime | None:
    """When the repo side became what it is now. A module's file changes here
    when the pin moves to it, however old its own commit is: if the pin at
    `grace_start` still had other content, that is the date of the pin."""
    changed = last_commit(watch.repo, watch.repo_path, watch.branch)
    if not watch.pinned_in:
        return changed[1] if changed else None
    moved = last_commit(watch.pinned_in, LOCK_PATH, "main")
    before = last_commit(watch.pinned_in, LOCK_PATH, "main", until=grace_start)
    if moved and before and moved[0] != before[0]:
        lock = github_file(watch.pinned_in, LOCK_PATH, before[0])
        if lock is not None:
            old = pinned_commit(json.loads(lock), watch.repo)
            if not old or github_file(watch.repo, watch.repo_path, old) != repo_file(watch):
                return moved[1]
    return changed[1] if changed else None


def changed_line_count(a: str, b: str) -> int:
    return sum(
        1
        for line in difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="", n=0)
        if line[:1] in "+-" and not line.startswith(("+++", "---"))
    )


# --- which side is behind --------------------------------------------------

# Versions of a drifted file looked at, newest first.
HISTORY = 20


def history(repo: str, path: str, ref: str) -> list[str]:
    """The commits that touched the path, newest first; empty if they cannot be read."""
    query = f"path={path}&sha={ref}&per_page={HISTORY}"
    done = run(["gh", "api", f"repos/{repo}/commits?{query}", "--jq", ".[].sha"], timeout=60)
    return done.stdout.split() if done.returncode == 0 else []


def live_side(watch: Watch, live_sha: str) -> str:
    """`_live_side`, but a call that hangs only loses this hint, not the report."""
    try:
        return _live_side(watch, live_sha)
    except subprocess.TimeoutExpired:
        return "could not be determined"


def _live_side(watch: Watch, live_sha: str) -> str:
    """Which version on the branch the live file is: an earlier one (install it),
    one newer than a module's pin (move the pin) or none (changed on the host)."""
    commits = history(watch.repo, watch.repo_path, "main" if watch.pinned_in else watch.branch)
    unread = not commits
    for place, commit in enumerate(commits):
        data = github_file(watch.repo, watch.repo_path, commit)
        if data is None:
            unread = True
        elif sha256(data) == live_sha:
            if watch.pinned_in:
                expected = last_commit(watch.repo, watch.repo_path, watch.branch)
                if expected is None:
                    return f"another version (`{commit[:9]}`)"
                if expected[0] not in commits or place < commits.index(expected[0]):
                    return f"newer than the pin (`{commit[:9]}`)"
            return f"an earlier version (`{commit[:9]}`)"
    return "could not be determined" if unread else f"none of the last {len(commits)} versions"


# --- classification --------------------------------------------------------


def classify(
    watch: Watch,
    live: tuple[str, int] | None,
    repo_bytes: bytes | None,
    repo_changed: datetime | None,
    now: datetime,
    grace_hours: float,
) -> Result:
    if live is None:
        if watch.required:
            return Result(watch, "unreadable", "the live file is missing or unreadable")
        return Result(
            watch,
            "absent",
            "no compose file on disk for this stack (not deployed from this directory)",
        )
    if repo_bytes is None:
        return Result(
            watch,
            "unreadable",
            f"{watch.repo_path} could not be read on {watch.repo}@{watch.branch}",
            live_sha=live[0],
            live_bytes=live[1],
        )
    repo_sha = sha256(repo_bytes)
    result = Result(
        watch,
        "same",
        live_sha=live[0],
        repo_sha=repo_sha,
        live_bytes=live[1],
        repo_bytes=len(repo_bytes),
        repo_changed=repo_changed.strftime("%Y-%m-%dT%H:%MZ") if repo_changed else "",
    )
    if live[0] == repo_sha:
        return result
    if repo_changed is not None and (now - repo_changed).total_seconds() < grace_hours * 3600:
        result.state = "pending"
        result.detail = f"the repo file changed {repo_changed:%Y-%m-%d %H:%MZ}, inside the {grace_hours:g} h grace"
    else:
        result.state = "drift"
        result.detail = "the live file differs from the repo file that has been on the branch for longer than the grace"
    return result


def sweep(watches: list[Watch], grace_hours: float, now: datetime) -> list[Result]:
    results: list[Result] = []
    by_host: dict[str, list[Watch]] = {}
    for watch in watches:
        by_host.setdefault(watch.host, []).append(watch)
    for host, group in by_host.items():
        try:
            digests = live_digests(host, group)
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            for watch in group:
                results.append(Result(watch, "unreadable", f"cannot read {host}: {error}"))
            continue
        for watch in group:
            live = digests.get(watch.name)
            repo_bytes = repo_file(watch)
            # The commit date only matters for a file that differs: skip the API call for the identical ones.
            differs = repo_bytes is not None and live is not None and sha256(repo_bytes) != live[0]
            grace_start = now - timedelta(hours=grace_hours)
            changed = repo_last_change(watch, grace_start) if differs else None
            result = classify(watch, live, repo_bytes, changed, now, grace_hours)
            if result.state in ("drift", "pending"):
                text = live_text(watch)
                if text is not None and repo_bytes is not None:
                    result.changed_lines = changed_line_count(
                        repo_bytes.decode("utf-8", "replace"), text
                    )
            if result.state == "drift":
                result.live_side = live_side(watch, result.live_sha)
            results.append(result)
    return results


# --- the report ------------------------------------------------------------


def drift_set(results: list[Result], gaps: list[str] | tuple[str, ...] = ()) -> str:
    keys = sorted(
        f"{r.watch.host}/{r.watch.name}:{r.state}:{r.live_sha[:12]}:{r.repo_sha[:12]}"
        for r in results
        if r.state in ("drift", "unreadable")
    ) + sorted(f"not checked:{gap}" for gap in gaps)
    return hashlib.sha1("\n".join(keys).encode(), usedforsecurity=False).hexdigest()[:16]


def render(
    results: list[Result], grace_hours: float, host: str, gaps: list[str] | tuple[str, ...] = ()
) -> str:
    drifted = [r for r in results if r.state == "drift"]
    broken = [r for r in results if r.state == "unreadable"]
    pending = [r for r in results if r.state == "pending"]
    absent = [r for r in results if r.state == "absent"]
    lines = [
        f"Live compose files compared with the repo from `{host}` (scripts/live-file-drift-check.py, #4264).",
        "",
        f"{len(results)} file(s) watched: {len(results) - len(drifted) - len(broken) - len(pending) - len(absent)} identical, "
        f"{len(drifted)} drifted, {len(pending)} pending deploy (repo changed inside {grace_hours:g} h), {len(broken)} unreadable, "
        f"{len(absent)} with no compose file on disk.",
        "",
        "File contents are never printed here; hashes are the first 12 hex digits of sha256.",
    ]

    def table(title: str, rows: list[Result], side: bool = False) -> None:
        if not rows:
            return
        lines.extend(
            [
                "",
                f"### {title}",
                "",
                "| host | file | repo path | live (bytes, sha) | repo (bytes, sha) | differing lines | repo last changed |"
                + (" the live file is |" if side else ""),
                "|---|---|---|---|---|---|---|" + ("---|" if side else ""),
            ]
        )
        for r in rows:
            lines.append(
                f"| {r.watch.host} | `{r.watch.name}` | `{r.watch.repo}:{r.watch.repo_path}` | "
                f"{r.live_bytes} `{r.live_sha[:12]}` | {r.repo_bytes} `{r.repo_sha[:12]}` | {r.changed_lines} | {r.repo_changed or '?'} |"
                + (f" {r.live_side or '?'} |" if side else "")
            )

    if gaps:
        lines.extend(["", "### Not checked (no all-clear from this run)", ""])
        lines.extend(f"- {gap}" for gap in gaps)
    table("Drifted", drifted, side=True)
    if broken:
        lines.extend(["", "### Unreadable (a check that cannot read is not a healthy check)", ""])
        lines.extend(f"- {r.watch.host} `{r.watch.name}`: {r.detail}" for r in broken)
    table("Pending deploy (not an alarm yet)", pending)
    if absent:
        lines.extend(["", "### No compose file on disk (not drift)", ""])
        lines.extend(f"- {r.watch.host} `{r.watch.name}` (`{r.watch.repo_path}`)" for r in absent)
    lines.extend(
        [
            "",
            "To clear: decide per file which side is right. Repo behind live: port the live change through a PR. Live behind repo: "
            "a merge installs nothing on a host, so deploy it, with a timestamped backup. An installed script or unit: run, from an "
            "up-to-date checkout (a module's file: a checkout of the commit in `modules/lock.json`), the installer that names it (`git grep -l <file name> -- '*install*.sh'`), then start its unit once. "
            "A stack file: Arcane git sync. The VPS file: copy it. The next complete run closes this issue when nothing drifts.",
            "",
            f"<!-- {MARKER}{drift_set(results, gaps)} -->",
        ]
    )
    return "\n".join(lines)


def gh(*args: str) -> str:
    done = run(["gh", *args], timeout=120)
    if done.returncode != 0:
        fail(f"gh {' '.join(args[:2])} failed: {done.stderr.strip()[:300]}")
    return done.stdout


def last_reported(repo: str, issue: dict) -> str | None:
    """The marker of the newest report of our own, in the issue body or a comment."""
    for text in reversed(watch_outcome.own_texts(gh, repo, issue)):
        found = MARKED.findall(text)
        if found:
            return found[-1]
    return None


def publish(
    repo: str,
    results: list[Result],
    body: str,
    host: str,
    failed: list[str] | tuple[str, ...] = (),
    skipped: list[str] | tuple[str, ...] = (),
) -> None:
    """`failed`: sources that could not be read. `skipped`: left out on request."""
    run(
        [
            "gh",
            "label",
            "create",
            LABEL,
            "-R",
            repo,
            "-d",
            "A live compose file differs from the repo (scripts/live-file-drift-check.py)",
            "--color",
            "B60205",
        ]
    )
    existing = gh(
        "issue",
        "list",
        "-R",
        repo,
        "--state",
        "open",
        "--label",
        LABEL,
        "--json",
        "number,author,body,createdAt",
    ).strip()
    issues = [issue for issue in json.loads(existing or "[]") if is_ours(issue)]
    gaps = [*failed, *skipped]
    marker_now = f"{MARKER}{drift_set(results, gaps)}"
    problems = [r for r in results if r.state in ("drift", "unreadable")]
    if watch_outcome.outcome(problems, gaps) == watch_outcome.OK:
        for issue in issues:
            gh(
                "issue",
                "close",
                str(issue["number"]),
                "-R",
                repo,
                "--comment",
                f"Recovered as of {datetime.now(UTC):%Y-%m-%dT%H:%MZ}: every watched live file matches the repo "
                f"(or is inside the deploy grace). Closing; the next run that finds drift reopens.",
            )
            print(f"closed live-file-drift-alarm issue #{issue['number']} (recovered)")
        return
    if issues:
        issue = issues[0]
        if last_reported(repo, issue) == marker_now:
            print(f"issue #{issue['number']} already reports exactly this state")
            return
        with open_body(body) as path:
            gh("issue", "comment", str(issue["number"]), "-R", repo, "--body-file", path)
        print(f"appended to live-file-drift-alarm issue #{issue['number']}")
        return
    if not problems and not failed:
        print("nothing wrong in what was checked; no alarm open, none opened for a narrowed run")
        return
    names = ", ".join(sorted({r.watch.name for r in problems}))
    title = (
        f"ops: live compose drift from the repo ({len(problems)} file(s): {names})"[:240]
        if problems
        else "ops: live compose drift check could not check everything"
    )
    with open_body(body) as path:
        gh(
            "issue",
            "create",
            "-R",
            repo,
            "--title",
            title,
            "--label",
            LABEL,
            "--label",
            "ops",
            "--body-file",
            path,
        )
    print("opened live-file-drift-alarm issue")


class open_body:
    def __init__(self, text: str):
        import tempfile

        self.file = tempfile.NamedTemporaryFile("w", suffix=".md", delete=False)
        self.file.write(text)
        self.file.close()

    def __enter__(self) -> str:
        return self.file.name

    def __exit__(self, *exc) -> None:
        Path(self.file.name).unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo", default=os.environ.get("LIVE_DRIFT_REPO", DEFAULT_REPO))
    ap.add_argument(
        "--grace-hours", type=float, default=float(os.environ.get("LIVE_DRIFT_GRACE_HOURS", "24"))
    )
    ap.add_argument(
        "--dry-run", action="store_true", help="print the report, write nothing to GitHub"
    )
    ap.add_argument(
        "--vps-only", action="store_true", help="skip the homeserver stacks (no Arcane key needed)"
    )
    ap.add_argument(
        "--no-host-files",
        action="store_true",
        help=f"skip the installed host files ({MANIFEST_PATH})",
    )
    ap.add_argument(
        "--ignore",
        default=os.environ.get("LIVE_DRIFT_IGNORE", ""),
        help="comma-separated watch names to skip (a known, accepted difference)",
    )
    args = ap.parse_args(argv)

    watches = static_watches(args.repo)
    failed: list[str] = []
    skipped: list[str] = []
    if args.vps_only:
        skipped.append("homeserver stacks and installed host files (--vps-only)")
    elif args.no_host_files:
        skipped.append("installed host files (--no-host-files)")
    if not args.vps_only:
        try:
            watches += watches_from_syncs(fetch_syncs(), args.repo)
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            # Still check the VPS; a run that could not see the homeserver
            # stacks says so and exits non-zero rather than reading as healthy.
            print(f"homeserver stacks not checked: {error}", file=sys.stderr)
            failed.append("homeserver stacks: their list could not be read")
    if not args.vps_only and not args.no_host_files:
        try:
            watches += host_file_watches(args.repo)
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
            print(f"host files not checked: {error}", file=sys.stderr)
            failed.append("installed host files: their list could not be read")
    ignored = {n.strip() for n in args.ignore.split(",") if n.strip()}
    left_out = sorted({w.name for w in watches if w.name in ignored})
    if left_out:
        skipped.append(f"on the ignore list: {', '.join(left_out)}")
    watches = [w for w in watches if w.name not in ignored]
    if not watches:
        fail("nothing to watch")

    host = os.uname().nodename
    results = sweep(watches, args.grace_hours, datetime.now(UTC))
    body = render(results, args.grace_hours, host, [*failed, *skipped])
    drifted = [r for r in results if r.state in ("drift", "unreadable")]
    for r in results:
        if r.state != "same":
            print(
                f"{r.state.upper():10} {r.watch.host}/{r.watch.name}: {r.detail} (differing lines: {r.changed_lines})"
            )
    print(
        f"{len(results)} watched, {sum(r.state == 'same' for r in results)} identical, "
        f"{sum(r.state == 'drift' for r in results)} drift, {sum(r.state == 'pending' for r in results)} pending, "
        f"{sum(r.state == 'unreadable' for r in results)} unreadable, {sum(r.state == 'absent' for r in results)} absent"
    )
    if args.dry_run:
        print("\n" + body)
    else:
        publish(args.repo, results, body, host, failed, skipped)
    if drifted:
        return 1
    return 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
