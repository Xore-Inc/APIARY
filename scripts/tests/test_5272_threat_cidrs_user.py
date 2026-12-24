"""init_threat-cidrs-refresh installs nothing at start and runs without root (#5272)."""

from __future__ import annotations

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[2]
SERVICE = yaml.safe_load((ROOT / "swarm/stacks/init/stack.yml").read_text())["services"][
    "threat-cidrs-refresh"
]
DOCKERFILE = (ROOT / "arcane/home/honeypot-init/threat-cidrs/Dockerfile").read_text()


def test_runs_as_the_folder_owner_without_capabilities():
    assert SERVICE["user"] == "980:977"
    assert SERVICE["cap_drop"] == ["ALL"]
    assert "cap_add" not in SERVICE


def test_installs_nothing_at_start():
    assert "apk " not in SERVICE["command"][-1]
    assert SERVICE["image"].startswith("ghcr.io/xore-inc/honeypot-threat-cidrs-refresh@sha256:")


def test_the_image_has_the_tools():
    assert "apk --no-cache add bash curl jq\n" in DOCKERFILE
