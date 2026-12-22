"""#5075: the reset scripts stop Compose projects only, so they refuse on a Swarm host."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def run(tmp_path):
    """Run a script with stand-ins on PATH: docker answers `info`, everything is recorded."""
    calls = tmp_path / "calls"
    calls.touch()

    def runner(script: str, *args: str, swarm: str = "active"):
        for name, extra in {
            "docker": f'[ "$1" = info ] && echo {swarm}',
            "sudo": "true",
            "id": "echo 1000",
        }.items():
            stub = tmp_path / name
            stub.write_text(f'#!/bin/sh\necho "{name} $*" >> "{calls}"\n{extra}\nexit 0\n')
            stub.chmod(0o755)
        env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}
        done = subprocess.run(
            ["bash", str(ROOT / script), *args],
            env=env,
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=60,
        )
        return done, calls.read_text().splitlines()

    return runner


@pytest.mark.parametrize(
    ("script", "args"),
    [
        ("factory-reset.sh", ["--apply", "--wipe"]),
        ("factory-reset.sh", ["--apply", "--git-ref", "origin/main"]),
        ("scripts/reset-logs.sh", []),
        ("scripts/reset-logs.sh", ["cowrie"]),
    ],
)
def test_refuses_on_a_swarm_host_before_touching_anything(run, script, args):
    done, calls = run(script, *args)
    assert done.returncode == 3, done.stderr
    assert "Nothing was changed" in done.stderr
    assert [c for c in calls if not c.startswith("docker info")] == []


@pytest.mark.parametrize("script", ["factory-reset.sh", "scripts/reset-logs.sh"])
def test_refuses_when_docker_gives_no_answer(run, script):
    args = ["--apply", "--wipe"] if script == "factory-reset.sh" else []
    done, calls = run(script, *args, swarm="")
    assert done.returncode == 3, done.stderr
    assert not [c for c in calls if c.startswith("sudo")]


def test_factory_reset_goes_on_without_a_swarm(run):
    done, _ = run("factory-reset.sh", "--apply", "--wipe", swarm="inactive")
    assert "Run as root" in done.stderr


def test_preview_of_the_log_reset_still_works(run):
    done, calls = run("scripts/reset-logs.sh", "--dry-run", "cowrie")
    assert "Refusing" not in done.stderr
    assert "DRY" in done.stdout.upper()
    assert not [c for c in calls if c.startswith("sudo")]
