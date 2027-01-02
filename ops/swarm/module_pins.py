"""The other APIARY repositories: their pinned platform.json files and their git contents.

modules/<repo>.json is a copy of that repository's generated platform.json, and
modules/lock.json names the commit it came from and its sha256. The repositories are public,
so git reads them without credentials through a bare clone in the user's cache.
"""

from __future__ import annotations

import io
import json
import os
import posixpath
import re
import subprocess
import tarfile
from pathlib import Path

ORG = "https://github.com/Xore-Inc"
FOLDER = "modules"
LOCK = f"{FOLDER}/lock.json"
CACHE = Path(os.environ.get("XDG_CACHE_HOME") or "~/.cache").expanduser() / "apiary/repos"
# A sync in Arcane follows a branch and nothing else (not a tag, not a commit: tried with v3.4.1).
# So an approved commit gets a branch of its own that never moves, named after the commit.
MARK = re.compile(r"approved/([0-9a-f]{40})")


class GitError(Exception):
    """git failed; the message names the repository, the step and what git said, on one line."""


def plain(stderr: bytes | str, code: int) -> str:
    """git's own message on one line, without access data or control characters."""
    text = stderr.decode("utf-8", "replace") if isinstance(stderr, bytes) else stderr
    lines = [ln.strip() for ln in text.splitlines()]
    text = "; ".join(ln for ln in lines if ln and not ln.startswith("hint:"))
    text = "".join(c if c.isprintable() else " " for c in text)
    text = re.sub(r"(\w+://)[^\s'\"]*@", r"\1", text)
    text = re.sub(r"[^\s'\"]+@(?=[\w\[])", "", text)  # git also repeats a login without the scheme
    text = re.sub(r"(\w+://[^\s'\"?]+)\?[^\s'\"]*", r"\1", text)
    text = re.sub(r"(?i)\b(authorization:|bearer|basic|token|password[=:])\s*\S+", r"\1 ***", text)
    text = re.sub(r"\b(gh[a-z]_|github_pat_|arc_)\w+", "***", text)
    return text[:300] or f"git ended with {code} and said nothing"


def git(root: Path, step: str, *args: str) -> bytes:
    """Run git in a repository; `step` says in the error what was being done."""
    done = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        stdin=subprocess.DEVNULL,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"},
    )
    if done.returncode:
        here = Path(args[-1]) if root == CACHE else root  # a clone into the cache
        name = here.stem if here.parent == CACHE else "APIARY"
        raise GitError(f"{name}: cannot {step}: {plain(done.stderr, done.returncode)}")
    return done.stdout


def mark(commit: str) -> str:
    return f"approved/{commit}"


def lock(root: Path) -> dict[str, dict[str, str]]:
    path = root / LOCK
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def documents(root: Path) -> dict[str, dict]:
    """{repository: its pinned platform.json}; apiary-build is locked too but has none."""
    return {
        repo: json.loads((root / FOLDER / f"{repo}.json").read_text(encoding="utf-8"))
        for repo, pin in sorted(lock(root).items())
        if "sha256" in pin
    }


def stacks(root: Path) -> dict[str, tuple[str, str]]:
    """{stack: (repository, path of its stack file there)}."""
    return {
        row["name"]: (repo, row["path"])
        for repo, doc in documents(root).items()
        for row in doc["stacks"]
    }


def stack_text(root: Path, name: str) -> str | None:
    """A stack file from this repository, else from the module that owns it, at its pinned commit."""
    here = root / "swarm/stacks" / name / "stack.yml"
    if here.is_file():
        return here.read_text(encoding="utf-8")
    if name not in (owned := stacks(root)):
        return None
    repo, path = owned[name]
    return show(repo, lock(root)[repo]["commit"], path).decode()


def beside_stack(root: Path, name: str, file: str) -> bytes:
    """A file named relative to a stack file (x-apiary-file), from where that stack file is."""
    here = root / "swarm/stacks" / name
    if (here / "stack.yml").is_file():
        return (here / file).read_bytes()
    repo, path = stacks(root)[name]
    target = posixpath.normpath(posixpath.join(posixpath.dirname(path), file))
    return show(repo, lock(root)[repo]["commit"], target)


def clone(repo: str) -> Path:
    """A bare clone of the repository; the caller fetches what it needs."""
    if not re.fullmatch(r"apiary-[a-z0-9-]+", repo):
        raise ValueError(f"{repo!r} is not the name of a module repository")
    path = CACHE / f"{repo}.git"
    if not (path / "HEAD").is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        git(path.parent, f"clone {repo}", "clone", "-q", "--bare", f"{ORG}/{repo}.git", str(path))
    return path


def on_main(repo: str, commit: str) -> bool:
    """A commit on a branch can disappear, and nobody has merged it."""
    root = clone(repo)
    git(root, "fetch main", "fetch", "-q", "origin", "+refs/heads/main:refs/heads/main")
    known = ["git", "-C", str(root), "merge-base", "--is-ancestor", commit, "refs/heads/main"]
    return subprocess.run(known, capture_output=True).returncode == 0


def has_commit(root: Path, commit: str) -> bool:
    have = ["git", "-C", str(root), "cat-file", "-e", f"{commit}^{{commit}}"]
    return subprocess.run(have, capture_output=True).returncode == 0


def fetch_commit(root: Path, commit: str) -> None:
    """Fetched only when it isn't there yet."""
    if not has_commit(root, commit):
        git(root, f"fetch commit {commit[:12]}", "fetch", "-q", "origin", commit)


def branch_head(root: Path, branch: str) -> str | None:
    """The commit a branch of the origin is at, with that commit in `root`; None: no such branch.

    Not through FETCH_HEAD: several people deploy from one cached clone at the same time, and
    the second fetch would change what the first one reads.
    """
    name = f"refs/heads/{branch}"
    rows = git(root, f"ask for branch {branch}", "ls-remote", "origin", name).decode().split("\n")
    commit = next((sha for sha, _, ref in (r.partition("\t") for r in rows) if ref == name), None)
    if commit:
        fetch_commit(root, commit)
    return commit


def fetched(repo: str, commit: str) -> Path:
    """The bare clone, with the commit in it."""
    root = clone(repo)
    fetch_commit(root, commit)
    return root


def show(repo: str, commit: str, path: str) -> bytes:
    """A file at a commit."""
    root = fetched(repo, commit)
    return git(root, f"read {path} at {commit[:12]}", "show", f"{commit}:{path}")


def files(repo: str, commit: str, folder: str) -> dict[str, str]:
    """{path: text} of every tracked file at or below a path, at a commit."""
    root = fetched(repo, commit)
    packed = git(root, f"read {folder} at {commit[:12]}", "archive", commit, folder)
    with tarfile.open(fileobj=io.BytesIO(packed)) as tar:
        found = ((m.name, tar.extractfile(m)) for m in tar if m.isfile())
        return {name: f.read().decode("utf-8", "replace") for name, f in found if f}
