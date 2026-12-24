"""elk_pcap-sync runs as the owner of its folders, without DAC_OVERRIDE (#5272)."""

from __future__ import annotations

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[2]
PCAP_SYNC = yaml.safe_load((ROOT / "swarm/stacks/elk/stack.yml").read_text())["services"][
    "pcap-sync"
]


def test_pcap_sync_runs_as_the_folder_owner_without_capabilities():
    assert PCAP_SYNC["user"] == "998:998"
    assert PCAP_SYNC["cap_drop"] == ["ALL"]
    assert "cap_add" not in PCAP_SYNC


def test_the_folder_owner_is_the_one_log_init_sets():
    init = (ROOT / "arcane/home/honeypot-init/compose.yml").read_text()
    assert "chown -R 998:998 /logs/arkime-raw" in init
