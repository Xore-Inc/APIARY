"""#5121: the base-image gate measures every image the stacks pull, without a list of names,
and an image that nothing scans fails with its name."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
D1, D2 = "a" * 64, "b" * 64
COMMIT = "1" * 40
OWN = "ghcr.io/xore-inc/honeypot-"


def load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


gate = load(SCRIPTS / "check-base-image-gate.py", "gate_5121")


def stack(*images: str) -> str:
    return "services:\n" + "".join(f"  s{i}:\n    image: {ref}\n" for i, ref in enumerate(images))


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def commit(repo: Path, files: dict[str, str]) -> str:
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "x")
    return git(repo, "rev-parse", "HEAD")


MODULE = {
    "swarm-module/stack.yml": stack(
        f"ghcr.io/xore-inc/base-mongo:9@sha256:{D1}", f"{OWN}sensor@sha256:{D1}"
    ),
    ".github/images.yml": "images:\n  - image: sensor\n    context: s\n",
}


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """A platform repository with one own stack and one pinned module."""
    git(tmp_path, "init", "-q", "-b", "main")
    base = commit(
        tmp_path,
        {
            "swarm/stacks/edge/stack.yml": stack(
                f"registry:3@sha256:{D1}",
                f"quay.io/x/alert:v1@sha256:{D1}",
                f"{OWN}web:1@sha256:{D1}",
                f"ghcr.io/xore-inc/apiary-website:sha-1@sha256:{D1}",
            ),
            ".github/container-images.yml": "images:\n  - image: web\n    context: w\n",
            "modules/lock.json": json.dumps(
                {
                    "apiary-build": {"commit": COMMIT},
                    "apiary-sensors": {"commit": COMMIT, "sha256": "x"},
                }
            ),
            "modules/apiary-sensors.json": json.dumps(
                {"stacks": [{"name": "sensor", "path": "swarm-module/stack.yml"}]}
            ),
        },
    )
    (tmp_path / "scripts").mkdir()
    shutil.copy(SCRIPTS / "list-docker-base-images.py", tmp_path / "scripts")
    lister = load(tmp_path / "scripts/list-docker-base-images.py", "lister_5121")

    def show(repo, commit_, path):
        assert (repo, commit_) == ("apiary-sensors", COMMIT)
        return MODULE[path]

    monkeypatch.setattr(lister, "module_show", show)
    return tmp_path, lister, base


def test_every_pulled_image_is_measured_but_those_their_builder_scans(tree):
    _, lister, _ = tree
    assert {r.split("@")[0] for r in lister.collect_images()} == {
        "registry:3",
        "quay.io/x/alert:v1",
        "ghcr.io/xore-inc/base-mongo:9",
    }
    assert lister.uncovered() == {}


def test_an_image_no_list_covers_fails_with_its_name(tree):
    root, lister, _ = tree
    ref = f"{OWN}unbuilt:1@sha256:{D1}"
    commit(root, {"swarm/stacks/new/stack.yml": stack(ref)})
    assert lister.uncovered() == {ref: {"new"}}
    entries = gate.uncovered_entries(lister)
    assert [e["pass"] for e in entries] == [False]
    assert entries[0]["new"]["ref"] == ref
    assert "no list covers this image (stack new)" in entries[0]["message"]


def test_the_lists_are_read_at_the_revision_that_is_compared(tree):
    root, lister, base = tree
    commit(
        root,
        {"swarm/stacks/edge/stack.yml": stack(f"registry:3@sha256:{D2}")},
    )
    added = lister.collect_images() - lister.collect_images(base)
    assert added == {f"registry:3@sha256:{D2}"}


def test_a_module_that_cannot_be_read_stops_the_listing(tree, monkeypatch):
    _, lister, _ = tree

    def broken(*_):
        raise subprocess.CalledProcessError(128, "git fetch")

    monkeypatch.setattr(lister, "module_show", broken)
    with pytest.raises(subprocess.CalledProcessError):
        lister.collect_images()


def test_repository_of_keeps_a_registry_port():
    lister = load(SCRIPTS / "list-docker-base-images.py", "lister_5121_port")
    assert lister.repository_of(f"host:5000/a/b:1@sha256:{D1}") == "host:5000/a/b"
    assert lister.repository_of("busybox:1") == "busybox"


def test_every_stack_image_of_this_tree_is_covered():
    """The real tree: needs the module repositories, which CI reads over the network."""
    lister = load(SCRIPTS / "list-docker-base-images.py", "lister_5121_real")
    assert lister.uncovered() == {}
