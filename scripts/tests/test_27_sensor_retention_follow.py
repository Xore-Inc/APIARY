"""apiary-build#27: the daily run reads the sensors' newest main, not the pinned commit."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PIN, HEAD = "1" * 40, "2" * 40


def load():
    spec = importlib.util.spec_from_file_location(
        "sinks", ROOT / "scripts/check-json-sink-retention-parity.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fake_module(monkeypatch, sinks, stack: str) -> None:
    """apiary-sensors as it is pinned, plus a stack that only its main has."""
    pins = sinks.module_pins
    locked = {"apiary-sensors": {"commit": PIN, "sha256": "x"}}
    monkeypatch.setattr(pins, "lock", lambda root: locked)
    monkeypatch.setattr(pins, "documents", lambda root: {"apiary-sensors": {"stacks": []}})
    monkeypatch.setattr(pins, "on_main", lambda repo, commit: True)
    monkeypatch.setattr(pins, "clone", lambda repo: ROOT)

    def show(repo, commit, path):
        assert commit == HEAD
        if path == "platform.json":
            return json.dumps({"stacks": [{"name": "new-sensor", "path": "s.yml"}]}).encode()
        return stack.encode()

    monkeypatch.setattr(pins, "show", show)
    real = sinks.subprocess.run

    def run(command, **kwargs):
        if command[-2:] == ["rev-parse", "refs/heads/main"]:
            return sinks.subprocess.CompletedProcess(command, 0, HEAD + "\n", "")
        return real(command, **kwargs)

    monkeypatch.setattr(sinks.subprocess, "run", run)


def test_a_log_mount_that_only_main_has_is_seen(monkeypatch):
    sinks = load()
    stack = (
        "services:\n  s:\n    volumes:\n"
        "      - type: bind\n        source: /opt/stacks/apiary/logs/brand-new\n"
    )
    fake_module(monkeypatch, sinks, stack)
    pinned = set(sinks.mounted_log_dirs())
    assert sinks.follow("apiary-sensors") == (PIN, HEAD)
    assert set(sinks.mounted_log_dirs()) - pinned == {"/logs/brand-new"}


def test_a_module_pin_outside_its_main_is_refused(monkeypatch):
    sinks = load()
    fake_module(monkeypatch, sinks, "")
    monkeypatch.setattr(sinks.module_pins, "on_main", lambda repo, commit: False)
    with pytest.raises(SystemExit, match="not on its main"):
        sinks.follow("apiary-sensors")
