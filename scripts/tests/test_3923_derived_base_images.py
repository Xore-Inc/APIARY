#!/usr/bin/env python3
"""Regression test for #3923: derived base images and their re-pin.

- scripts/base-images.py repin points every digest-pinned consumer ref of the
  upstream repo:tag (any spelling, any digest) and of the derived image at the
  new derived digest, and leaves the definition itself, docs, tests, vendored
  trees and unpinned refs alone;
- list-docker-base-images.py measures a definition at its output: the upstream
  FROM of base-images/<dir>/Dockerfile leaves the list only once a consumer
  pins the derived image by digest (which is then listed and scanned), so the
  switch hides nothing.

Each case runs the real scripts copied into a throwaway git repository.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
D_OLD = "a" * 64
D_OLD2 = "b" * 64
D_NEW = "c" * 64
UP_OLD = f"golang:1.27-alpine@sha256:{D_OLD}"
UP_OLD2 = f"golang:1.27-alpine@sha256:{D_OLD2}"
DERIVED = f"ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:{D_NEW}"

MANIFEST = """images:
  - dir: golang-1.27-alpine
    name: golang
    tag: "1.27-alpine"
    upstream: golang:1.27-alpine
"""


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()


def write(repo: Path, rel: str, text: str) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def commit(repo: Path) -> None:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", "x")


def run(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["python3", *args], cwd=repo, check=True, capture_output=True, text=True
    ).stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "config", "user.name", "test")
    (repo / "scripts").mkdir()
    for name in ("base-images.py", "list-docker-base-images.py"):
        shutil.copy(SCRIPTS / name, repo / "scripts" / name)
    write(repo, "base-images/images.yml", MANIFEST)
    write(
        repo,
        "base-images/golang-1.27-alpine/Dockerfile",
        f"FROM {UP_OLD}\nRUN apk --no-cache -U upgrade\n",
    )
    write(repo, "svc-a/Dockerfile", f"FROM {UP_OLD} AS build\nFROM scratch\n")
    write(repo, "svc-b/Dockerfile", f"FROM docker.io/library/{UP_OLD2} AS build\nFROM scratch\n")
    write(repo, "svc-c/compose.yml", f"services:\n  x:\n    image: {UP_OLD}\n")
    write(repo, "svc-d/run.sh", f"docker run --rm {UP_OLD} go version\n")
    write(repo, "docs/x.md", f"pinned {UP_OLD}\n")
    write(repo, "scripts/tests/test_x.py", f'REF = "{UP_OLD}"\n')
    write(repo, "vendored/vendor/Dockerfile", f"FROM {UP_OLD}\n")
    write(repo, "svc-e/Dockerfile", "FROM golang:1.27-alpine\n")
    commit(repo)
    return repo


def repin(repo: Path) -> None:
    (repo / "d.json").write_text(json.dumps({"golang-1.27-alpine": f"sha256:{D_NEW}"}))
    run(repo, "scripts/base-images.py", "repin", "d.json")
    (repo / "d.json").unlink()


def test_repin_rewrites_consumers_only(repo):
    repin(repo)
    assert (repo / "svc-a/Dockerfile").read_text().startswith(f"FROM {DERIVED} AS build")
    assert (repo / "svc-b/Dockerfile").read_text().startswith(f"FROM {DERIVED} AS build")
    assert DERIVED in (repo / "svc-c/compose.yml").read_text()
    assert DERIVED in (repo / "svc-d/run.sh").read_text()
    # Not consumers: the definition, docs, tests, vendored trees, unpinned refs.
    assert UP_OLD in (repo / "base-images/golang-1.27-alpine/Dockerfile").read_text()
    assert UP_OLD in (repo / "docs/x.md").read_text()
    assert UP_OLD in (repo / "scripts/tests/test_x.py").read_text()
    assert UP_OLD in (repo / "vendored/vendor/Dockerfile").read_text()
    assert (repo / "svc-e/Dockerfile").read_text() == "FROM golang:1.27-alpine\n"


def test_repin_moves_an_existing_derived_pin(repo):
    repin(repo)
    newer = "d" * 64
    (repo / "d.json").write_text(json.dumps({"golang-1.27-alpine": f"sha256:{newer}"}))
    run(repo, "scripts/base-images.py", "repin", "d.json")
    assert f"base-golang:1.27-alpine@sha256:{newer}" in (repo / "svc-a/Dockerfile").read_text()
    assert D_NEW not in (repo / "svc-a/Dockerfile").read_text()


def test_unpinned_definition_keeps_its_upstream_in_the_list(repo):
    # Before adoption the upstream FROM is measured (it is pulled anyway).
    (repo / "svc-a/Dockerfile").write_text("FROM scratch\n")
    (repo / "svc-b/Dockerfile").write_text("FROM scratch\n")
    (repo / "svc-c/compose.yml").write_text("services: {}\n")
    commit(repo)
    assert UP_OLD in run(repo, "scripts/list-docker-base-images.py").split()


def test_adopted_definition_is_measured_at_its_output(repo):
    repin(repo)
    commit(repo)
    listed = run(repo, "scripts/list-docker-base-images.py").split()
    assert DERIVED in listed
    # The vendored file still pulls the upstream ref itself, so it stays.
    assert UP_OLD in listed
    (repo / "vendored/vendor/Dockerfile").write_text("FROM scratch\n")
    commit(repo)
    listed = run(repo, "scripts/list-docker-base-images.py").split()
    assert DERIVED in listed
    assert UP_OLD not in listed and f"docker.io/library/{UP_OLD2}" not in listed


def test_a_swarm_stack_counts_as_a_consumer(repo):
    # #3956: with the Compose copies gone, a stack is the only consumer left.
    repin(repo)
    for rel in ("svc-a/Dockerfile", "svc-b/Dockerfile", "vendored/vendor/Dockerfile"):
        (repo / rel).write_text("FROM scratch\n")
    (repo / "svc-c/compose.yml").write_text("services: {}\n")
    stack = repo / "swarm/stacks/svc/stack.yml"
    stack.parent.mkdir(parents=True)
    own = "ghcr.io/xore-inc/honeypot-svc@sha256:" + "e" * 64
    stack.write_text(
        f"services:\n  a:\n    image: {DERIVED}\n  b:\n    image: {own}\n"
        "  c:\n    image: busybox:1.38.0\n"
    )
    commit(repo)
    listed = run(repo, "scripts/list-docker-base-images.py").split()
    assert DERIVED in listed and "busybox:1.38.0" in listed
    assert UP_OLD not in listed and own not in listed


def test_bump_upstream_rewrites_only_the_definition(repo):
    run(repo, "scripts/base-images.py", "bump-upstream", "golang-1.27-alpine", f"sha256:{D_NEW}")
    assert (
        (repo / "base-images/golang-1.27-alpine/Dockerfile")
        .read_text()
        .startswith(f"FROM golang:1.27-alpine@sha256:{D_NEW}\n")
    )
    assert UP_OLD in (repo / "svc-a/Dockerfile").read_text()


def test_label_lookup_drops_the_tag_skopeo_refuses(monkeypatch):
    # skopeo rejects `repo:tag@digest`; plan read every pinned output as
    # not-measured and rebuilt all of them on each run until this was fixed.
    import importlib.util

    spec = importlib.util.spec_from_file_location("base_images", SCRIPTS / "base-images.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    seen = []

    class Done:
        returncode = 0
        stdout = json.dumps({"Labels": {"apiary.base-image.definition": "abc"}})

    monkeypatch.setattr(mod.subprocess, "run", lambda cmd, **kw: seen.append(cmd) or Done())
    assert (
        mod.image_label(
            f"ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:{D_NEW}",
            "apiary.base-image.definition",
        )
        == "abc"
    )
    assert seen[-1][-1] == f"docker://ghcr.io/xore-inc/base-golang@sha256:{D_NEW}"
    mod.image_label(f"localhost:5000/base-x@sha256:{D_NEW}", "k")
    assert seen[-1][-1] == f"docker://localhost:5000/base-x@sha256:{D_NEW}"


def test_a_pull_request_builds_only_the_definitions_it_changes(tmp_path):
    spec = importlib.util.spec_from_file_location("base_images", SCRIPTS / "base-images.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.REPO_ROOT = tmp_path
    module.MANIFEST = tmp_path / "base-images/images.yml"
    names = ("alpine-3.25", "node-26", "zeek-9")

    def write(tags: dict) -> None:
        rows = "".join(
            f"  - {{dir: {n}, name: {n}, tag: '{tags.get(n, 1)}', upstream: 'x:1'}}\n"
            for n in names
        )
        module.MANIFEST.write_text(f"images:\n{rows}")

    for name in names:
        (tmp_path / "base-images" / name).mkdir(parents=True)
        (tmp_path / "base-images" / name / "Dockerfile").write_text("FROM x\n")
    write({})
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", "-A")
    git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base")

    def changed() -> list[str]:
        return [r["dir"] for r in module.changed_since(module.load(), "HEAD")]

    assert changed() == ["alpine-3.25"]  # only the loop itself changed: one sample
    (tmp_path / "base-images/node-26/Dockerfile").write_text("FROM y\n")
    assert changed() == ["node-26"]
    write({"zeek-9": 2})
    assert changed() == ["node-26", "zeek-9"]
