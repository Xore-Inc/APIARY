#!/usr/bin/env python3
"""The sandbox isolation verifiers probe the live internal services (#4967).

verify-netgw.py and verify-cape-isolation.py find each internal service by
running container name and probe it from inside the sandbox namespace. After
the backend moved to the backend-api stack (#4950) they still looked for the
stopped hp-apiary-backend-mounted copy and quietly dropped the backend. These
tests read both INTERNAL_SERVICES tables without running the verifiers."""

from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ops/swarm"))
import module_pins  # noqa: E402

VERIFIERS = (
    ROOT / "sandbox" / "netgw" / "verify-netgw.py",
    ROOT / "sandbox" / "cape" / "verify-cape-isolation.py",
)


def internal_services(path: Path) -> tuple:
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "INTERNAL_SERVICES" for t in node.targets
        ):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{path.name}: no INTERNAL_SERVICES")


def stack_port(stack: str, service: str) -> int:
    doc = yaml.safe_load(module_pins.stack_text(ROOT, stack) or "")
    return int(doc["services"][service]["environment"]["LISTEN_ADDR"].rsplit(":", 1)[1])


class IsolationTargetsTest(unittest.TestCase):
    def test_both_verifiers_probe_the_same_services(self):
        self.assertEqual(internal_services(VERIFIERS[0]), internal_services(VERIFIERS[1]))

    def test_the_backend_stack_tasks_are_probed_on_their_listen_ports(self):
        table = {label: (regex, port) for label, regex, port in internal_services(VERIFIERS[0])}
        for label, service in (("backend-api", "api"), ("backend-mounted", "mounted")):
            with self.subTest(service=service):
                regex, port = table[label]
                self.assertTrue(re.match(regex, f"backend-api_{service}.1.abcdef"))
                self.assertEqual(port, stack_port("backend-api", service))

    def test_no_retired_compose_name_is_left(self):
        for path in VERIFIERS:
            for label, regex, _ in internal_services(path):
                with self.subTest(verifier=path.name, label=label):
                    self.assertNotIn("hp-apiary-", regex)
                    self.assertNotIn("elasticsearch-shim", regex)

    def test_a_missing_target_fails_the_run(self):
        for path in VERIFIERS:
            with self.subTest(verifier=path.name):
                self.assertIn("no running container matches", path.read_text())


if __name__ == "__main__":
    unittest.main()
