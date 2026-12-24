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


def test_a_compiler_moves_in_the_definitions_too_and_our_own_ref_in_vendored_trees(repo):
    # #5240: a Go program carries the standard library of the image it was built in.
    old = f"ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:{D_OLD}"
    manifest = MANIFEST + "  - {dir: tool-1, name: tool, tag: '1', upstream: 'tool:1'}\n"
    write(repo, "base-images/images.yml", manifest)
    tool = f"FROM {old} AS build\nFROM tool:1@sha256:{D_OLD}\n"
    write(repo, "base-images/tool-1/Dockerfile", tool)
    write(repo, "vendored/vendor/Ours.yml", f"image: {old}\n")
    commit(repo)
    repin(repo)
    assert (repo / "base-images/tool-1/Dockerfile").read_text() == tool.replace(old, DERIVED)
    assert (repo / "vendored/vendor/Ours.yml").read_text() == f"image: {DERIVED}\n"
    # The definition's own upstream line is not a consumer.
    assert UP_OLD in (repo / "base-images/golang-1.27-alpine/Dockerfile").read_text()


def base_images():
    spec = importlib.util.spec_from_file_location("base_images", SCRIPTS / "base-images.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_medium_finding_counts_only_where_a_rebuild_installs_the_fix(monkeypatch):
    module = base_images()

    def rows(*severities: str) -> list[dict]:
        return [{"Severity": s} for s in severities]

    report = {
        "Results": [
            {"Class": "os-pkgs", "Vulnerabilities": rows("HIGH", "MEDIUM", "MEDIUM")},
            {"Class": "lang-pkgs", "Vulnerabilities": rows("CRITICAL", "MEDIUM")},
        ]
    }

    class Done:
        returncode = 0
        stdout = json.dumps(report)

    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: Done())
    assert module.fixable_findings("x") == (2, 2)
    Done.returncode = 1
    assert module.fixable_findings("x") is None


def test_plan_reasons_and_the_daily_limit_of_age_rebuilds(monkeypatch, capsys):
    module = base_images()
    names = [f"old{n}" for n in range(module.AGED_PER_RUN + 2)] + [
        "fresh",
        "medium",
        "again",
        "gated",
    ]
    rows = [
        {"dir": n, "name": n, "image": f"r/base-{n}", "tag": "1", "upstream": "x:1"} for n in names
    ]
    days = {f"old{n}": 20 + n for n in range(module.AGED_PER_RUN + 2)}
    days["medium"] = 3
    # "again" was built a day ago and still has its medium findings.
    found = {"medium": (0, 3), "again": (0, 5), "gated": (1, 0)}
    monkeypatch.setattr(module, "pinned_from", lambda row: "x:1@d")
    monkeypatch.setattr(module, "resolve_digest", lambda ref: "d")
    monkeypatch.setattr(module, "pinned_outputs", lambda row: {f"{row['image']}:1@p"})
    monkeypatch.setattr(module, "image_label", lambda ref, key: "hash")
    monkeypatch.setattr(module, "definition_hash", lambda row: "hash")
    monkeypatch.setattr(
        module,
        "fixable_findings",
        lambda ref: found.get(ref.split("base-")[1].split(":")[0], (0, 0)),
    )
    monkeypatch.setattr(
        module, "age", lambda row, now: module.timedelta(days=days.get(row["dir"], 1))
    )

    class Args:
        changed_since = None
        force = False

    module.cmd_plan(rows, Args)
    plan = {p["dir"]: p for p in json.loads(capsys.readouterr().out)}
    assert plan["medium"]["reasons"] == "medium (3)" and plan["gated"]["reasons"] == "findings (1)"
    assert "fresh" not in plan and "again" not in plan
    # Its pin moves only when a package changed; a high finding moves it at once.
    assert plan["medium"]["compare_with"] and not plan["gated"]["compare_with"]
    aged = [d for d in plan if d.startswith("old")]
    # The oldest first, and only so many a day.
    assert aged == [f"old{n}" for n in range(module.AGED_PER_RUN + 1, 1, -1)]
    # Only an age rebuild is compared before its pin moves.
    assert plan[aged[0]]["compare_with"] == f"r/base-{aged[0]}:1@p"
    assert plan["gated"]["compare_with"] == ""


def test_the_age_is_that_of_the_newest_build_not_of_the_pin(monkeypatch):
    module = base_images()
    asked = []
    monkeypatch.setattr(
        module,
        "inspect_image",
        lambda ref: asked.append(ref) or {"Created": "2026-12-01T10:00:00.123456789Z"},
    )
    now = module.datetime(2026, 12, 21, 11, tzinfo=module.UTC)
    assert module.age({"image": "r/base-x", "tag": "1"}, now).days == 20
    assert asked == ["r/base-x:1"]
    monkeypatch.setattr(module, "inspect_image", lambda ref: None)
    assert module.age({"image": "r/base-x", "tag": "1"}, now).days == 0


KEYCLOAK_PIN = f"ghcr.io/xore-inc/base-keycloak:1@sha256:{D_OLD}"


def test_keycloak_is_never_repinned_beside_an_image_that_is(repo):
    manifest = MANIFEST + "  - {dir: keycloak-1, name: keycloak, tag: '1', upstream: 'kc/kc:1'}\n"
    write(repo, "base-images/images.yml", manifest)
    write(repo, "base-images/keycloak-1/Dockerfile", f"FROM kc/kc:1@sha256:{D_OLD}\n")
    stack = f"image: {KEYCLOAK_PIN}\nother: kc/kc:1@sha256:{D_OLD}\ndb: {UP_OLD}\n"
    write(repo, "swarm/stacks/keycloak/stack.yml", stack)
    commit(repo)
    digests = {"keycloak-1": f"sha256:{D_NEW}", "golang-1.27-alpine": f"sha256:{D_NEW}"}
    (repo / "d.json").write_text(json.dumps(digests))
    run(repo, "scripts/base-images.py", "repin", "d.json")
    assert (repo / "swarm/stacks/keycloak/stack.yml").read_text() == stack
    assert DERIVED in (repo / "svc-a/Dockerfile").read_text()


def test_a_pin_in_the_keycloak_stack_is_no_reason_for_a_rebuild(monkeypatch, tmp_path):
    module = base_images()
    row = {"dir": "g", "image": "ghcr.io/xore-inc/base-golang", "tag": "1"}
    held, other = tmp_path / "swarm/stacks/keycloak/stack.yml", tmp_path / "other.yml"
    held.parent.mkdir(parents=True)
    held.write_text(f"{row['image']}:1@sha256:{D_OLD}\n")
    other.write_text(f"{row['image']}:1@sha256:{D_NEW}\n")
    monkeypatch.setattr(module, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(module, "consumer_files", lambda: [held, other])
    assert module.pinned_outputs(row) == {f"{row['image']}:1@sha256:{D_NEW}"}
    monkeypatch.setattr(module, "consumer_files", lambda: [held])
    assert module.pinned_outputs(row) == {f"{row['image']}:1@sha256:{D_OLD}"}


def test_keycloak_is_reported_but_built_only_for_a_new_definition(monkeypatch, capsys, tmp_path):
    module = base_images()
    rows = [{"dir": "k", "name": "keycloak", "image": "r/k", "tag": "1", "upstream": "x:1"}]
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setattr(module, "pinned_from", lambda row: "x:1@d")
    monkeypatch.setattr(module, "resolve_digest", lambda ref: "sha256:moved")
    monkeypatch.setattr(module, "pinned_outputs", lambda row: {"r/k:1@p"})
    monkeypatch.setattr(module, "definition_hash", lambda row: "hash")
    monkeypatch.setattr(module, "fixable_findings", lambda ref: (2, 1))
    monkeypatch.setattr(module, "age", lambda row, now: module.timedelta(days=1))

    class Args:
        changed_since = None
        force = False

    def plan(label: str) -> list[dict]:
        monkeypatch.setattr(module, "image_label", lambda ref, key: label)
        module.cmd_plan(rows, Args)
        return json.loads(capsys.readouterr().out)

    assert plan("hash") == []
    assert "k is held back" in summary.read_text() and "findings (2)" in summary.read_text()
    built = plan("another")
    assert [entry["held"] for entry in built] == [True]


def test_the_workflow_records_no_digest_of_a_held_image():
    workflow = (SCRIPTS.parent / ".github/workflows/base-images.yml").read_text()
    step = workflow.split("- name: Record the digest", 1)[1].split("env:", 1)[0]
    assert "!matrix.held" in step
    module = base_images()
    assert {"keycloak", "ollama"} <= set(module.HOLD) <= {row["name"] for row in module.load()}
