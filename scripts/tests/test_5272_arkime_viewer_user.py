"""elk_arkime-viewer runs as the capture service's user, not as root (#5272)."""

from __future__ import annotations

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[2]
SERVICES = yaml.safe_load((ROOT / "swarm/stacks/elk/stack.yml").read_text())["services"]


def test_viewer_runs_as_the_capture_user():
    viewer = SERVICES["arkime-viewer"]
    assert viewer["user"] == SERVICES["arkime-capture"]["user"] == "nobody:daemon"
    assert viewer["cap_drop"] == ["ALL"]
    assert "cap_add" not in viewer


def test_viewer_secrets_belong_to_that_user():
    secrets = SERVICES["arkime-viewer"]["secrets"]
    assert {(s["uid"], s["gid"], s["mode"]) for s in secrets} == {("65534", "1", 0o400)}


def test_viewer_cannot_delete_from_the_recording_volume():
    mounts = [v for v in SERVICES["arkime-viewer"]["volumes"] if v["source"] == "arkime-pcap"]
    assert [v["read_only"] for v in mounts] == [True]
