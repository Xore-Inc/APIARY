#!/usr/bin/env python3
"""verify-linux-isolation.sh proves "blocked" instead of assuming it (#5004).

It looked its targets up by stopped Compose names, got the address "invalid",
and read every failed connect as "blocked". Now a target needs a running
task that listens, and only silence or a missing route counts as blocked."""

from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ops/swarm"))
import module_pins  # noqa: E402

VERIFIER = ROOT / "sandbox" / "verify-linux-isolation.sh"
GUEST = ROOT / "sandbox" / "isolation-probe-guest.sh"


def function(path: Path, name: str) -> str:
    text = path.read_text()
    start = text.index(f"{name}() {{")
    return text[start : text.index("\n}\n", start) + 3]


def bash(script: str, *args: str) -> str:
    return subprocess.run(
        ["bash", "-c", script, "-", *args], capture_output=True, text=True, check=True
    ).stdout.strip()


class VerdictTest(unittest.TestCase):
    CASES = (
        ("0", "", "reached"),
        ("124", "", "blocked"),
        ("1", "bash: connect: Connection timed out", "blocked"),
        ("1", "bash: connect: No route to host", "blocked"),
        ("1", "bash: connect: Network is unreachable", "blocked"),
        # A refusal is an answer from the target: the packets got through.
        ("1", "bash: connect: Connection refused", "reached"),
        ("1", "bash: line 1: invalid: Name or service not known", "unclear"),
        ("1", "bash: connect: Permission denied", "unclear"),
        ("127", "timeout: failed to run command", "unclear"),
    )

    def test_only_silence_or_no_route_is_blocked(self):
        for path in (VERIFIER, GUEST):
            script = function(path, "tcp_verdict") + 'tcp_verdict "$1" "$2"'
            for status, output, want in self.CASES:
                with self.subTest(script=path.name, status=status, output=output):
                    self.assertEqual(bash(script, status, output), want)

    def test_an_unclear_probe_fails_the_run(self):
        script = (
            "failures=0\nnote() { :; }\n"
            + function(VERIFIER, "result")
            + 'result x "$1" "$2" d; echo $failures'
        )
        for expect, observed, failures in (
            ("blocked", "blocked", "0"),
            ("blocked", "reached", "1"),
            ("blocked", "unclear", "1"),
            ("answers", "reached", "0"),
            ("answers", "blocked", "1"),
        ):
            with self.subTest(expect=expect, observed=observed):
                self.assertEqual(bash(script, expect, observed), failures)


class TargetTest(unittest.TestCase):
    def setUp(self):
        text = VERIFIER.read_text()
        block = text[text.index("internal_services=(") : text.index("internal_targets=()")]
        self.services = dict(re.findall(r'"([a-z-]+)=([^"]+)"', block))

    def test_the_backend_tasks_are_probed_on_their_listen_ports(self):
        stack = yaml.safe_load(module_pins.stack_text(ROOT, "backend-api") or "")
        for label, service in (("backend-api", "api"), ("backend-mounted", "mounted")):
            port = stack["services"][service]["environment"]["LISTEN_ADDR"].rsplit(":", 1)[1]
            self.assertEqual(self.services[label], f"backend-api_{service}:{port}")

    def test_the_same_services_as_the_other_verifiers(self):
        netgw = (ROOT / "sandbox/netgw/verify-netgw.py").read_text()
        table = netgw[netgw.index("INTERNAL_SERVICES = (") :]
        labels = re.findall(r'^    \("([a-z-]+)", r"', table[: table.index("\n)\n")], re.M)
        self.assertEqual(sorted(labels), sorted(self.services))

    def test_no_retired_compose_name_is_left(self):
        self.assertNotRegex(VERIFIER.read_text(), r"hp-(elasticsearch-shim|apiary-)")

    def test_a_missing_target_fails_the_run(self):
        self.assertIn('note "FAIL  target-', VERIFIER.read_text())


if __name__ == "__main__":
    unittest.main()
