"""Sandbox run evidence has byte limits and the run's record says what was cut (#5273)."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
RUNNER = (ROOT / "sandbox/run-linux-sample.sh").read_text()


def load(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    sys.path.insert(0, str((ROOT / path).parent))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module


def shell_function(name: str) -> str:
    return re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", RUNNER, re.M | re.S).group(0)


def bash(script: str) -> str:
    return subprocess.run(
        ["bash", "-euo", "pipefail", "-c", script],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout


def test_the_capture_is_stopped_at_the_byte_limit(tmp_path):
    pcap = tmp_path / "network.pcap"
    writer = (
        "trap 'exit 0' INT; while :; do head -c 4096 /dev/zero >>" + str(pcap) + "; sleep 0.1; done"
    )
    bash(
        shell_function("watch_capture_size")
        + f'set -m; bash -c "{writer}" & pid=$!\nwatch_capture_size "$pid" "{pcap}" 20000\nwait "$pid" || true'
    )
    assert (tmp_path / "network.pcap.cut").exists()
    assert 20000 <= pcap.stat().st_size < 200000


@pytest.mark.skipif(not shutil.which("jq"), reason="jq not installed")
def test_the_report_lists_what_was_cut(tmp_path):
    def cut() -> list:
        return json.loads(
            bash(
                f"result={tmp_path}; pcap_max_packets=10; zeek_max_bytes=100\n"
                + shell_function("evidence_cut")
                + "evidence_cut"
            )
        )

    assert cut() == []
    (tmp_path / "tcpdump.log").write_text("10 packets captured\n")
    (tmp_path / "zeek_logs").mkdir()
    (tmp_path / "zeek_logs/conn.log").write_bytes(b"x" * 100)
    (tmp_path / "ids").mkdir()
    (tmp_path / "ids/summary.json").write_text('{"output_cut": ["eve.json"]}')
    assert cut() == [
        "network.pcap: packet limit",
        "zeek_logs/conn.log: byte limit",
        "ids/eve.json: byte limit",
    ]
    (tmp_path / "network.pcap.cut").touch()
    assert cut()[0] == "network.pcap: byte limit"


def test_the_runner_uses_both_limits_and_the_recording_has_none_of_them():
    assert 'watch_capture_size "$pcap_pid" "$result/network.pcap" "$pcap_max_bytes"' in RUNNER
    assert '--ulimit "fsize=$zeek_max_bytes"' in RUNNER
    assert "evidence_cut:$evidence_cut" in RUNNER
    assert not re.search(r"recorder\.py.*(pcap_max|zeek_max)", RUNNER)


def test_the_detector_output_is_limited_and_named(tmp_path, monkeypatch):
    ids = load("sbx_ids_5273", "sandbox/ids/sbx_ids.py")
    argv = ids.detect_argv({"dir": "/rules"}, tmp_path, "198.18.0.2", "job")
    assert argv[argv.index("--ulimit") + 1] == f"fsize={ids.MAX_OUTPUT_BYTES}"
    monkeypatch.setattr(ids, "MAX_OUTPUT_BYTES", 10)
    (tmp_path / "eve.json").write_bytes(b"x" * 10)
    (tmp_path / "stats.log").write_bytes(b"x" * 9)
    assert ids.cut_files(tmp_path) == ["eve.json"]


def test_the_windows_guest_capture_is_stopped_and_exported(tmp_path, monkeypatch):
    winsbx = load("winsbx_5273", "sandbox/windows/orchestrate/winsbx.py")
    stopped = []
    monkeypatch.setattr(
        winsbx.subprocess,
        "Popen",
        lambda *a, **k: SimpleNamespace(
            terminate=lambda: stopped.append(1), wait=lambda timeout: 0
        ),
    )
    monkeypatch.setattr(winsbx.GuestCapture, "MAX_BYTES", 10)
    (tmp_path / "guest.pcap").write_bytes(b"x" * 10)
    capture = winsbx.GuestCapture(tmp_path, "vnet0")
    for _ in range(50):
        if stopped:
            break
        capture.done.wait(0.1)
    assert stopped
    capture.stop()
    export = load("win_export_5273", "sandbox/windows/orchestrate/export_result.py")
    result = export.merge_cut({"ids": {"output_cut": ["eve.json"]}}, tmp_path)
    assert result["evidence_cut"] == ["guest.pcap: byte limit", "ids/eve.json: byte limit"]
    assert export.merge_cut({}, tmp_path / "absent") == {}
