"""#5240: the pins of the product images follow the packages of the nightly build."""

from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("repin", ROOT / "scripts/container-image-repin.py")
repin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repin)

OLD, NEW, OTHER = (f"sha256:{c * 64}" for c in "abc")


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def write(repo: Path, rel: str, text: str) -> None:
    (repo / rel).parent.mkdir(parents=True, exist_ok=True)
    (repo / rel).write_text(text)


def commit(repo: Path, subject: str) -> str:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", subject)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q")
    ref = f"{repin.REPOSITORY}galah@{OLD}"
    write(tmp_path, "addons/galah/addon.yaml", f"image: {ref}\n")
    write(tmp_path, "swarm/stacks/galah/stack.yml", f"image: {ref}\n")
    write(tmp_path, "docs/x.md", f"was {ref}\n")
    write(
        tmp_path,
        "swarm/stacks/broker/stack.yml",
        f"image: {repin.REPOSITORY}galah-llm-broker@{OLD}\n",
    )
    write(tmp_path, "src/galah/Dockerfile", f"FROM base@{OLD}\nRUN a\n")
    return tmp_path


def row(image: str, old_commit: str, new_commit: str, **pin) -> dict:
    default = {
        "digest": OLD,
        "revision": old_commit,
        "gated": [3, 0],
        "packages": ["libc 1 -> 2"],
        "settings": [],
        "stays": "",
    }
    return {"image": image, "digest": NEW, "revision": new_commit, "pins": [default | pin]}


def test_every_pin_moves_and_code_changes_are_named(repo):
    first = commit(repo, "first")
    write(repo, "src/galah/Dockerfile", f"FROM base@{NEW}\nRUN a\n")
    commit(repo, "newer base")
    write(repo, "src/galah/Dockerfile", f"FROM base@{NEW}\nRUN b\n")
    last = commit(repo, "other command")
    moved, text = repin.apply([row("galah", first, last)], {"galah": "src/galah"}, repo)
    for rel in ("addons/galah/addon.yaml", "swarm/stacks/galah/stack.yml"):
        assert (repo / rel).read_text() == f"image: {repin.REPOSITORY}galah@{NEW}\n"
    # Another image with the same start of its name, and a text about the old digest.
    assert OLD in (repo / "swarm/stacks/broker/stack.yml").read_text()
    assert OLD in (repo / "docs/x.md").read_text()
    assert [m["image"] for m in moved] == ["galah"]
    # A new base digest is a package update; the other command is our change.
    assert "other command" in text and "newer base" not in text


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"packages": []}, ""),
        ({"stays": "the pinned image is newer than this build"}, "newer than this build"),
        ({"revision": "0" * 40}, "not built from an earlier commit"),
        ({"digest": OTHER}, ""),  # the pin moved since the comparison
    ],
)
def test_a_pin_that_stays(repo, change, said):
    head = commit(repo, "first")
    moved, text = repin.apply([row("galah", head, head, **change)], {"galah": "src/galah"}, repo)
    assert moved == [] and git(repo, "status", "--porcelain") == ""
    assert (said in text) if said else ("pin not moved" not in text)


def test_held_images_stay_and_are_named(repo, monkeypatch):
    monkeypatch.setitem(repin.HOLD, "multipot", "a person moves it")
    write(repo, "swarm/stacks/m/stack.yml", f"image: {repin.REPOSITORY}multipot@{OLD}\n")
    head = commit(repo, "first")
    moved, text = repin.apply([row("multipot", head, head)], {"multipot": "src/m"}, repo)
    assert moved == [] and f"`multipot`: {repin.HOLD['multipot']}" in text


def test_every_held_image_exists():
    rows = yaml.safe_load((ROOT / ".github/container-images.yml").read_text())["images"]
    assert set(repin.HOLD) <= {r["image"] for r in rows}


def test_packages_of_a_report():
    report = {
        "Metadata": {
            "ImageConfig": {
                "created": "2026-12-24T01:00:00Z",
                "config": {
                    "Env": ["PATH=/bin", "PYTHON_VERSION=3.15.3"],
                    "Labels": {repin.REVISION: "abc"},
                },
            }
        },
        "Results": [
            {
                "Type": "debian",
                "Packages": [{"Name": "libc6", "Version": "2.41", "Release": "12"}],
                "Vulnerabilities": [{}, {}],
            },
            {
                "Type": "gobinary",
                "Packages": [
                    {"Name": "example.org/ours", "Version": "v0.0.0-1", "Relationship": "root"},
                    {"Name": "stdlib", "Version": "v1.27.5"},
                ],
            },
        ],
    }
    got = repin.summarize(report)
    assert got["packages"] == {
        "debian: libc6": ["2.41-12"],
        "gobinary: stdlib": ["v1.27.5"],
        "env: PYTHON_VERSION": ["3.15.3"],
    }
    assert (got["gated"], got["revision"]) == (2, "abc")
    newer = got["packages"] | {"debian: libc6": ["2.41-13"], "debian: x": ["1"]}
    assert repin.changed_packages(got["packages"], newer) == [
        "libc6 2.41-12 -> 2.41-13",
        "x none -> 1",
    ]


def test_never_back_and_never_worse():
    def build(created: str, gated: int) -> dict:
        return {"created": created, "gated": gated}

    old = build("2026-12-20T01:00:00.1Z", 1)
    assert repin.verdict(old, build("2026-12-21T01:00:00Z", 1), ["x"]) == ""
    assert "newer" in repin.verdict(old, build("2026-12-19T01:00:00Z", 0), ["x"])
    assert "1 -> 2" in repin.verdict(old, build("2026-12-21T01:00:00Z", 2), ["x"])


def test_the_workflow_compares_in_full_builds_only_and_never_merges():
    workflow = yaml.safe_load((ROOT / ".github/workflows/containers.yml").read_text())
    steps = [s for s in workflow["jobs"]["build"]["steps"] if "container-image-repin" in str(s)]
    assert steps and all(s["if"] == "inputs.full" for s in steps)
    job = workflow["jobs"]["repin"]
    assert "inputs.full" in job["if"] and "refs/heads/main" in job["if"]
    text = json.dumps(job)
    assert "gh pr merge" not in text and "stackctl" not in text


def test_the_day_of_the_build_is_no_update():
    def packages(day):
        version = f"0.1.dev1+gce7cbcb4f.d{day}"
        found = [{"Name": "cowrie", "Version": version}]
        return repin.summarize({"Results": [{"Type": "python-pkg", "Packages": found}]})["packages"]

    assert packages("20261222") == packages("20261223")


def image_report(created: str, **config) -> dict:
    labels = {"org.opencontainers.image.created": created}
    return {
        "Metadata": {"ImageConfig": {"created": created, "config": {**config, "Labels": labels}}}
    }


def test_start_settings_are_compared_and_a_build_time_is_not(repo, monkeypatch, tmp_path):
    runs = {"Entrypoint": ["/run"], "Cmd": ["serve"], "User": "app", "Env": ["PATH=/bin"]}
    reports = {
        OLD: image_report("2026-12-20T01:00:00Z", **runs),
        NEW: image_report("2026-12-21T01:00:00Z", **runs),
    }
    monkeypatch.setattr(repin, "scan", lambda ref: repin.summarize(reports[ref.split("@")[1]]))
    monkeypatch.setattr(repin, "pin_files", lambda image: {OLD: set()})

    def compare() -> list[str]:
        out = tmp_path / "row.json"
        repin.main(["compare", "galah", NEW, "--out", str(out)])
        return json.loads(out.read_text())["pins"][0]["settings"]

    assert compare() == []
    changed = {"Entrypoint": ["/new"], "Cmd": ["other"], "User": "root", "Env": ["A=1"]}
    reports[NEW] = image_report("2026-12-21T01:00:00Z", **changed)
    assert compare() == ["command", "entry point", "environment", "user"]


def test_a_new_start_command_moves_the_pin_and_is_shown(repo):
    head = commit(repo, "first")
    changed = row("galah", head, head, packages=[], settings=["command", "user"])
    moved, text = repin.apply([changed], {"galah": "src/galah"}, repo)
    assert [m["image"] for m in moved] == ["galah"]
    assert "start differently" in text and "- `galah`: command, user" in text


def test_a_pin_that_stays_still_says_that_it_would_start_differently(repo):
    head = commit(repo, "first")
    held = row("galah", head, head, packages=[], settings=["entry point"], stays="newer pin")
    moved, text = repin.apply([held], {"galah": "src/galah"}, repo)
    assert moved == [] and "starts differently: entry point" in text
