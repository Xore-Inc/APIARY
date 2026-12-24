#!/usr/bin/env python3
"""Pin which jobs the runner hosts' job-started hook lets start.

The hook (scripts/github-ci-runner/job-started-hook.sh) applies the router's
rule on the host: only main and release tags. install-ci-runner.sh must wire
it through the systemd unit.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HOOK = ROOT / "scripts" / "github-ci-runner" / "job-started-hook.sh"
INSTALLER = ROOT / "scripts" / "github-ci-runner" / "install-ci-runner.sh"


MAIN = "refs/heads/main"
TAG = "refs/tags/v1.2.3"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    """A runner home for job-clean.sh; never the home of whoever runs this."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    return home


def run_hook(
    event: str | None, ref: str | None, workflow_ref: str | None = None, **extra: str
) -> int:
    env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], **extra}
    if event is not None:
        env["GITHUB_EVENT_NAME"] = event
    if ref is not None:
        env["GITHUB_REF"] = ref
        workflow_ref = workflow_ref or ref
    if workflow_ref is not None:
        env["GITHUB_WORKFLOW_REF"] = f"Xore-Inc/APIARY/.github/workflows/quality.yml@{workflow_ref}"
    return subprocess.run(["bash", str(HOOK)], env=env, capture_output=True).returncode


@pytest.mark.parametrize(
    "event", ["push", "workflow_dispatch", "schedule", "workflow_run", "dynamic"]
)
@pytest.mark.parametrize("ref", [MAIN, TAG])
def test_main_and_release_tags_start(event, ref):
    assert run_hook(event, ref) == 0


@pytest.mark.parametrize("event", ["push", "workflow_dispatch", "schedule"])
@pytest.mark.parametrize(
    "ref",
    [
        "refs/heads/feature",
        "refs/heads/main-2",
        "refs/heads/v1.2.3",
        "refs/tags/archive/v1",
        "",
        None,
    ],
)
def test_other_refs_are_refused(event, ref):
    assert run_hook(event, ref) != 0


@pytest.mark.parametrize("event", ["pull_request", "pull_request_target", "pull_request_review"])
@pytest.mark.parametrize("ref", ["refs/pull/7/merge", MAIN])
def test_pull_requests_are_refused(event, ref):
    assert run_hook(event, ref) != 0


def test_a_workflow_file_from_another_ref_is_refused():
    assert run_hook("workflow_dispatch", MAIN, "refs/heads/feature") != 0


def test_a_missing_event_is_refused():
    assert run_hook(None, MAIN) != 0


def _fill(home: Path) -> tuple[Path, Path]:
    workspace = home / "_work" / "APIARY" / "APIARY"
    for path in (
        workspace / ".git" / "hooks" / "post-checkout",
        workspace / "scripts" / "x.py",
        workspace.parent / "results" / "x.sarif",
        home / ".docker" / "cli-plugins" / "docker-buildx",
        home / ".config" / "go" / "env",
        home / ".config" / "systemd" / "user" / "x.service",
        home / ".gitconfig",
        home / ".cargo" / "config.toml",
        home / ".local" / "bin" / "python3",
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")
    kept = (
        home / "_work" / "_tool" / "go" / "x",
        home / ".cargo" / "bin" / "cargo",
        home / ".cargo" / "registry" / "x",
        home / ".cache" / "cargo-target" / "main" / "x",
        home / ".credentials",
        home / "config.sh",
    )
    for path in kept:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")
    return workspace, home


KEPT = {
    "_work/_tool/go/x",
    ".cargo/bin/cargo",
    ".cargo/registry/x",
    ".cache/cargo-target/main/x",
    ".credentials",
    "config.sh",
}


def _files(home: Path) -> set[str]:
    return {str(p.relative_to(home)) for p in home.rglob("*") if p.is_file()}


def test_a_job_starts_on_an_empty_work_folder_and_keeps_the_caches(home):
    workspace, _ = _fill(home)
    assert run_hook("push", MAIN, GITHUB_WORKSPACE=str(workspace)) == 0
    assert workspace.is_dir()
    assert _files(home) == KEPT


def test_a_refused_job_changes_nothing(home):
    workspace, _ = _fill(home)
    before = _files(home)
    assert run_hook("push", "refs/heads/feature", GITHUB_WORKSPACE=str(workspace)) != 0
    assert _files(home) == before


def test_the_completed_hook_cleans_and_never_fails(home):
    workspace, _ = _fill(home)
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "GITHUB_WORKSPACE": str(workspace),
    }
    hook = HOOK.with_name("job-completed-hook.sh")
    assert subprocess.run(["bash", str(hook)], env=env).returncode == 0
    assert _files(home) == KEPT


def _git(*args: str, cwd: Path) -> str:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
    done = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.org", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


def test_the_checkout_starts_from_the_hosts_copy_of_main(home, tmp_path):
    origin = tmp_path / "origin"
    origin.mkdir()
    _git("init", "-q", "-b", "main", cwd=origin)
    (origin / "file").write_text("from main")
    _git("add", "file", cwd=origin)
    _git("commit", "-q", "-m", "x", cwd=origin)
    copy = tmp_path / "git-objects"
    copy.mkdir()
    env = {**os.environ, "CI_GIT_OBJECTS_REPO": str(origin), "CI_GIT_OBJECTS_DIR": str(copy)}
    for _ in range(2):  # the first copy, then an update
        updater = HOOK.with_name("git-objects-update.sh")
        assert subprocess.run(["bash", str(updater)], env=env).returncode == 0

    workspace, _ = _fill(home)
    given = {
        "GITHUB_WORKSPACE": str(workspace),
        "GITHUB_REPOSITORY": "Xore-Inc/APIARY",
        "CI_GIT_OBJECTS_DIR": str(copy),
    }
    assert run_hook("push", MAIN, **given) == 0
    assert _git("rev-parse", "HEAD", cwd=workspace) == _git("rev-parse", "HEAD", cwd=origin)
    # What actions/checkout looks at before it reuses a folder.
    assert _git("remote", "get-url", "origin", cwd=workspace) == (
        "https://github.com/Xore-Inc/APIARY"
    )
    _git("reset", "--hard", "HEAD", cwd=workspace)
    assert (workspace / "file").read_text() == "from main"
    assert not (workspace / ".git" / "objects" / "info" / "alternates").exists()

    # A damaged copy: the job starts all the same, on an empty folder.
    (copy / "main.git" / "refs" / "heads" / "main").write_text("no commit")
    assert run_hook("push", MAIN, **given) == 0
    assert list(workspace.iterdir()) == []


def test_temporary_files_of_earlier_jobs_are_removed(home, tmp_path):
    temp = tmp_path / "temp"
    (temp / "left-by-a-job").mkdir(parents=True)
    (temp / "left-by-a-job" / "x").write_text("x")
    (temp / "trace.log").write_text("x")
    (temp / ".dotnet").mkdir()
    os.mkfifo(temp / "clr-debug-pipe-1")
    assert run_hook("push", MAIN, JOB_CLEAN_TEMP_DIR=str(temp)) == 0
    assert {p.name for p in temp.iterdir()} == {".dotnet", "clr-debug-pipe-1"}


@pytest.fixture
def stuck(tmp_path):
    """A folder with a file that its cleaner cannot remove, as another account's would be."""
    made = []

    def make(path: Path) -> Path:
        path.mkdir(parents=True)
        (path / "foreign").write_text("x")
        path.chmod(0o555)
        made.append(path)
        return path

    yield make
    for path in made:
        path.chmod(0o755)


@pytest.fixture
def no_namespaces(tmp_path):
    """PATH where unshare fails: root in a user namespace could chmod its way through."""
    fake = tmp_path / "no-unshare"
    fake.mkdir()
    (fake / "unshare").write_text("#!/bin/sh\nexit 1\n")
    (fake / "unshare").chmod(0o755)
    return f"{fake}:{os.environ['PATH']}"


@pytest.mark.skipif(os.geteuid() == 0, reason="root can remove everything")
def test_a_foreign_leftover_in_the_shared_temp_folder_does_not_stop_a_job(
    home, tmp_path, stuck, no_namespaces
):
    workspace, _ = _fill(home)
    temp = tmp_path / "temp"
    left = stuck(temp / "node-compile-cache" / "v22")
    (temp / "own").write_text("x")
    assert (
        run_hook(
            "push",
            MAIN,
            PATH=no_namespaces,
            JOB_CLEAN_TEMP_DIR=str(temp),
            GITHUB_WORKSPACE=str(workspace),
        )
        == 0
    )
    assert (left / "foreign").exists()
    assert not (temp / "own").exists()
    assert _files(home) == KEPT


@pytest.mark.skipif(os.geteuid() == 0, reason="root can remove everything")
def test_a_leftover_in_the_work_folder_stops_the_job(home, stuck, no_namespaces):
    workspace, _ = _fill(home)
    stuck(workspace / "cache")
    assert run_hook("push", MAIN, PATH=no_namespaces, GITHUB_WORKSPACE=str(workspace)) != 0


def test_a_workspace_outside_a_runner_is_left_alone(home, tmp_path):
    other = tmp_path / "project"
    other.mkdir()
    (other / "x").write_text("x")
    assert run_hook("push", MAIN, GITHUB_WORKSPACE=str(other)) == 0
    assert (other / "x").exists()


@pytest.mark.parametrize("address", ["", "unix:///var/run/docker.sock"])
def test_only_the_accounts_own_engine_is_emptied(home, tmp_path, address):
    log = tmp_path / "docker.log"
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "docker").write_text(f'#!/bin/sh\necho "$@" >>{log}\n')
    (fake / "docker").chmod(0o755)
    path = f"{fake}:{os.environ['PATH']}"
    assert run_hook("push", MAIN, PATH=path, DOCKER_HOST=address) == 0
    assert not log.exists()


def test_installer_wires_the_hook_through_the_unit():
    text = INSTALLER.read_text(encoding="utf-8")
    assert "job-started-hook.sh" in text
    assert "ACTIONS_RUNNER_HOOK_JOB_STARTED=" in text
    assert "ACTIONS_RUNNER_HOOK_JOB_COMPLETED=" in text


def test_ci_accounts_get_their_own_engine_and_not_the_hosts():
    text = INSTALLER.read_text(encoding="utf-8")
    assert "usermod -aG docker" not in text
    assert "for group in docker " in text
    assert 'provision-rootless-docker.sh" "$RUNNER_USER" --unit' in text
