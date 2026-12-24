#!/usr/bin/env python3
"""Regression test for #2336: zeek-proxy must not start without an interface.

On a fresh host an empty ZEEK_PROXY_IFACE meant zeek-proxy bound to whatever
the kernel picked as "default" and degraded capture with log errors instead of
failing fast -- silently collecting partial session data that later reached the
dashboard as if complete (the #1677 class).

The gate script is taken from the elk stack's zeek-proxy entrypoint and executed
under `sh`, to prove it really exits non-zero.
"""

import os
import pathlib
import subprocess
import sys

import pytest
import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
STACK = REPO_ROOT / "swarm" / "stacks" / "elk" / "stack.yml"


def _service():
    return yaml.safe_load(STACK.read_text(encoding="utf-8"))["services"]["zeek-proxy"]


def _first_if_block(script_text, assign_prefix):
    """The iface assignment line through the first standalone `fi` after
    it -- i.e. just the unset/empty gate, not the rest of the startup
    script (interface-existence check, af_packet/libpcap selection, exec)."""
    lines = script_text.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.strip().startswith(assign_prefix))
    end = next(i for i, ln in enumerate(lines[start:], start) if ln.strip() == "fi")
    return "\n".join(lines[start : end + 1])


def _iface_gate_script():
    script = _service()["entrypoint"][-1].replace("$$", "$")  # undo the $${...} escape
    return _first_if_block(script, 'iface="${ZEEK_PROXY_IFACE')


def test_the_stack_names_the_interface():
    assert _service()["environment"]["ZEEK_PROXY_IFACE"], "zeek-proxy has no interface (#2336)"


def test_gate_script_exits_nonzero_when_iface_unset():
    gate = _iface_gate_script()
    env = {k: v for k, v in os.environ.items() if k != "ZEEK_PROXY_IFACE"}
    result = subprocess.run(["sh", "-c", gate], env=env, capture_output=True, text=True, timeout=5)
    assert result.returncode == 1, (
        f"gate did not exit non-zero for unset ZEEK_PROXY_IFACE (#2336); "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    assert "ZEEK_PROXY_IFACE" in result.stderr, (
        f"error message doesn't name the missing variable: {result.stderr!r}"
    )


def test_gate_script_exits_nonzero_when_iface_empty_string():
    gate = _iface_gate_script()
    env = {k: v for k, v in os.environ.items() if k != "ZEEK_PROXY_IFACE"}
    env["ZEEK_PROXY_IFACE"] = ""
    result = subprocess.run(["sh", "-c", gate], env=env, capture_output=True, text=True, timeout=5)
    assert result.returncode == 1, (
        f"gate did not exit non-zero for empty ZEEK_PROXY_IFACE (#2336); "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    assert "ZEEK_PROXY_IFACE" in result.stderr


def test_gate_script_does_not_block_a_real_interface():
    """The gate must trip only on empty/unset, never on a legitimately
    configured, existing interface -- `lo` is present on every Linux host."""
    gate = _iface_gate_script()
    env = {k: v for k, v in os.environ.items() if k != "ZEEK_PROXY_IFACE"}
    env["ZEEK_PROXY_IFACE"] = "lo"
    result = subprocess.run(["sh", "-c", gate], env=env, capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, (
        f"gate incorrectly rejected a non-empty ZEEK_PROXY_IFACE (#2336); stderr={result.stderr!r}"
    )
    assert "is unset" not in result.stderr


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
