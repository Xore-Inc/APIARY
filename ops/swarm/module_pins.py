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
        subprocess.run(["git", "clone", "-q", "--bare", f"{ORG}/{repo}.git", str(path)], check=True)
    return path


def on_main(repo: str, commit: str) -> bool:
    """A commit on a branch can disappear, and nobody has merged it."""
    git = ["git", "-C", str(clone(repo))]
    main = "+refs/heads/main:refs/heads/main"
    subprocess.run([*git, "fetch", "-q", "origin", main], check=True)
    known = [*git, "merge-base", "--is-ancestor", commit, "refs/heads/main"]
    return subprocess.run(known, capture_output=True).returncode == 0


def fetched(repo: str, commit: str) -> Path:
    """The bare clone, with the commit in it: fetched only when it isn't there yet."""
    root = clone(repo)
    have = ["git", "-C", str(root), "cat-file", "-e", f"{commit}^{{commit}}"]
    if subprocess.run(have, capture_output=True).returncode:
        subprocess.run(["git", "-C", str(root), "fetch", "-q", "origin", commit], check=True)
    return root


def show(repo: str, commit: str, path: str) -> bytes:
    """A file at a commit."""
    command = ["git", "-C", str(fetched(repo, commit)), "show", f"{commit}:{path}"]
    return subprocess.run(command, check=True, capture_output=True).stdout


def files(repo: str, commit: str, folder: str) -> dict[str, str]:
    """{path: text} of every tracked file at or below a path, at a commit."""
    command = ["git", "-C", str(fetched(repo, commit)), "archive", commit, folder]
    packed = subprocess.run(command, check=True, capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(packed)) as tar:
        found = ((m.name, tar.extractfile(m)) for m in tar if m.isfile())
        return {name: f.read().decode("utf-8", "replace") for name, f in found if f}
