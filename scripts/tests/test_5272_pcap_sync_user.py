"""elk_pcap-sync runs as the owner of its folders, without DAC_OVERRIDE (#5272)."""

from __future__ import annotations

import os
import subprocess
import time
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


def heartbeat_after_the_second_pass(tmp_path: Path, dst: Path) -> float:
    """The stack's loop with its folders moved under tmp_path, run for two passes."""
    for name in ("src", "markers", "tmp"):
        (tmp_path / name).mkdir()
    (tmp_path / "markers/log-init.done").touch()
    now = time.time()
    for index, name in enumerate(("log.pcap.1", "log.pcap.2")):
        (tmp_path / "src" / name).write_bytes(b"x" * 100)
        # Recent times: the loop deletes what is older than its retention.
        os.utime(tmp_path / "src" / name, (now - 100 + index, now - 100 + index))
    script = PCAP_SYNC["command"][-1].replace("$$", "$")
    # /tmp first: tmp_path itself lies under /tmp on Linux.
    script = script.replace("/tmp/", f"{tmp_path}/tmp/")
    for old, new in (
        ("/markers/", f"{tmp_path}/markers/"),
        ("/src", f"{tmp_path}/src/"),
        ("/dst", str(dst)),
    ):
        script = script.replace(old, new)
    beat = f"{tmp_path}/tmp/.pcap-sync-heartbeat"
    # After the first pass the heartbeat is set back; the second pass ends the run.
    pause = f"sleep() {{ passes=$((passes + 1)); [ $passes -lt 2 ] || exit 0; touch -d @1000 {beat}; }}\n"
    subprocess.run(
        ["sh", "-c", "passes=0\n" + pause + script], check=True, timeout=60, capture_output=True
    )
    return os.stat(beat).st_mtime


def test_the_heartbeat_beats_while_copies_work(tmp_path):
    (tmp_path / "dst").mkdir()
    assert heartbeat_after_the_second_pass(tmp_path, tmp_path / "dst") > 1000
    assert (tmp_path / "dst/log.pcap.1").stat().st_size == 100


def test_the_heartbeat_stands_still_when_the_target_cannot_be_written(tmp_path):
    # A file where the folder belongs fails every copy, for root as well.
    (tmp_path / "dst").write_text("")
    assert heartbeat_after_the_second_pass(tmp_path, tmp_path / "dst") == 1000
