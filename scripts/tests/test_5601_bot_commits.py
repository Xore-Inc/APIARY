"""#5601 and #5158: the commits the workflows make carry the bot's own number and pass the
attribution check, and the job that pushes them can run twice."""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/push-bump.sh"
BRANCH = "bump/images-77"
# GitHub links a commit to a bot only by this number and name together
# (`gh api 'users/github-actions[bot]'`).
BOTS = {"github-actions[bot]": "41898282"}
MAIL = "41898282+github-actions[bot]@users.noreply.github.com"
ADDRESS = re.compile(r"(\d+)\+([\w-]+\[bot\])@users\.noreply\.github\.com")
NAMED = re.compile(
    r"(?:user\.name|GIT_(?:AUTHOR|COMMITTER)_NAME\s*[:=])\s*[\"']?([\w-]+\[bot\])|^bot=[\"']([\w-]+\[bot\])"
)


def writers() -> list[tuple[str, str]]:
    listed = subprocess.run(
        ["git", "ls-files", "--", ".github", "scripts", "ops"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.splitlines()
    return [
        (name, (ROOT / name).read_text(errors="replace"))
        for name in listed
        if not name.startswith("scripts/tests/")
    ]


def wrong_identities(text: str) -> list[str]:
    wrong = [
        f"{name} has number {number}"
        for number, name in ADDRESS.findall(text)
        if BOTS.get(name) != number
    ]
    mailed = {name for _, name in ADDRESS.findall(text)}
    for line in text.splitlines():
        for found in NAMED.finditer(line.strip()):
            name = found[1] or found[2]
            if name not in mailed:
                wrong.append(f"{name} is named without its own address")
    return wrong


def test_every_writer_pairs_the_bots_name_with_its_number():
    assert [f"{name}: {what}" for name, text in writers() for what in wrong_identities(text)] == []


@pytest.mark.parametrize(
    "text",
    [
        'git config user.email "41898296+github-actions[bot]@users.noreply.github.com"',
        'git config user.email "41898282+dependabot[bot]@users.noreply.github.com"',
        'git config user.name "github-actions[bot]"\ngit config user.email "a@b.test"',
        'GIT_AUTHOR_NAME: "github-actions[bot]"',
    ],
)
def test_the_check_sees_a_wrong_pair(text):
    assert wrong_identities(text)


def test_the_bots_commit_passes_the_attribution_check():
    spec = importlib.util.spec_from_file_location(
        "attribution", ROOT / "scripts/check-ai-attribution.py"
    )
    attribution = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(attribution)
    who = {"name": "github-actions[bot]", "email": MAIL}
    commit = {"commit": {"author": who, "committer": who, "message": "chore(images): pin"}}
    assert attribution.findings(attribution.commit_text(commit)) == []


def git(cwd: Path, *args: str) -> str:
    run = subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)
    return run.stdout.strip()


@pytest.fixture
def origin(tmp_path: Path) -> Path:
    bare, seed = tmp_path / "origin.git", tmp_path / "seed"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(bare))
    git(tmp_path, "init", "-q", "-b", "main", str(seed))
    (seed / "a.yml").write_text("a: old\n")
    (seed / "b.yml").write_text("b: old\n")
    git(seed, "add", "-A")
    git(seed, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-qm", "x")
    git(seed, "push", "-q", str(bare), "main")
    return bare


def attempt(tmp_path: Path, origin: Path, name: str, changes: dict[str, str]):
    """One attempt of the run: a fresh checkout, the pins changed, the script."""
    work = tmp_path / name
    git(tmp_path, "clone", "-q", str(origin), str(work))
    for path, text in changes.items():
        (work / path).write_text(text)
    message = tmp_path / f"{name}.txt"
    message.write_text("chore(images): pin\n\n# a heading that stays\n")
    return subprocess.run(
        ["bash", str(SCRIPT), BRANCH, str(message)],
        cwd=work,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull},
        capture_output=True,
        text=True,
    )


def head(origin: Path) -> str:
    return git(origin, "rev-parse", f"refs/heads/{BRANCH}")


def test_a_second_attempt_with_the_same_pins_pushes_nothing(tmp_path, origin):
    assert attempt(tmp_path, origin, "one", {"a.yml": "a: new\n"}).returncode == 0
    first = head(origin)
    assert git(origin, "log", "-1", "--format=%an|%ae|%ce", BRANCH) == (
        f"github-actions[bot]|{MAIL}|{MAIL}"
    )
    assert "# a heading that stays" in git(origin, "log", "-1", "--format=%B", BRANCH)
    again = attempt(tmp_path, origin, "two", {"a.yml": "a: new\n"})
    assert again.returncode == 0, again.stderr
    assert head(origin) == first


def test_other_pins_go_on_top_of_the_same_branch(tmp_path, origin):
    attempt(tmp_path, origin, "one", {"a.yml": "a: new\n"})
    first = head(origin)
    again = attempt(tmp_path, origin, "two", {"a.yml": "a: newer\n", "b.yml": "b: new\n"})
    assert again.returncode == 0, again.stderr
    assert git(origin, "rev-parse", f"{BRANCH}~1") == first
    assert git(origin, "show", f"{BRANCH}:a.yml") == "a: newer"
    assert git(origin, "show", f"{BRANCH}:b.yml") == "b: new"
    assert git(origin, "for-each-ref", "--format=%(refname:short)", "refs/heads/bump") == BRANCH


def test_a_commit_of_somebody_else_on_the_branch_is_left_alone(tmp_path, origin):
    attempt(tmp_path, origin, "one", {"a.yml": "a: new\n"})
    other = tmp_path / "other"
    git(tmp_path, "clone", "-q", "--branch", BRANCH, str(origin), str(other))
    (other / "c.yml").write_text("c: 1\n")
    git(other, "add", "-A")
    git(other, "-c", "user.name=p", "-c", "user.email=p@example.test", "commit", "-qm", "by hand")
    git(other, "push", "-q", "origin", BRANCH)
    before = head(origin)
    again = attempt(tmp_path, origin, "two", {"a.yml": "a: newer\n"})
    assert again.returncode == 1 and "left alone" in again.stdout
    assert head(origin) == before


def test_the_repin_job_pushes_through_the_script():
    text = (ROOT / ".github/workflows/containers.yml").read_text()
    assert 'scripts/push-bump.sh "bump/images-$GITHUB_RUN_ID"' in text
