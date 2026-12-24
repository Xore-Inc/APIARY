"""canarytokens front end and switchboard run as 65534 without capabilities (#5272)."""

from __future__ import annotations

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[2]
STACK = yaml.safe_load((ROOT / "swarm/stacks/canarytokens/stack.yml").read_text())
SERVICES = ("frontend", "switchboard")


@pytest.mark.parametrize("name", SERVICES)
def test_service_runs_as_nobody_without_capabilities(name):
    service = STACK["services"][name]
    assert service["user"] == "65534:65534"
    assert service["cap_drop"] == ["ALL"]
    assert "cap_add" not in service


@pytest.mark.parametrize("name", SERVICES)
def test_uv_and_the_settings_secret_work_for_that_user(name):
    service = STACK["services"][name]
    assert service["environment"]["HOME"] == "/tmp"
    assert [(s["uid"], s["mode"]) for s in service["secrets"]] == [("65534", 0o400)]


def test_the_pid_file_is_not_written_into_the_program_folder():
    command = STACK["services"]["switchboard"]["command"][-1]
    assert "--pidfile=/tmp/switchboard.pid" in command
