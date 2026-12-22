"""#3595 (#3587 phase H step 1): the VPS sniffers run as the vps-capture stack."""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACK = yaml.safe_load((ROOT / "swarm/stacks/vps-capture/stack.yml").read_text())
MOVED = ("zeek", "huginn-sidecar")


class VpsCaptureStackTest(unittest.TestCase):
    def test_sniffs_the_public_interface_with_capture_caps_only(self) -> None:
        self.assertEqual(sorted(STACK["services"]), sorted(MOVED))
        for name in MOVED:
            svc = STACK["services"][name]
            self.assertIn("eth0", " ".join(svc["command"]), name)
            self.assertEqual(svc["cap_drop"], ["ALL"], name)
            self.assertLessEqual(set(svc["cap_add"]), {"NET_RAW", "NET_ADMIN"}, name)
            self.assertEqual(svc["networks"], ["hostnet"], name)

    def test_pinned_to_the_edge_node_from_ghcr(self) -> None:
        self.assertEqual(STACK["networks"]["hostnet"], {"external": True, "name": "host"})
        for name in MOVED:
            svc = STACK["services"][name]
            self.assertIn("node.labels.edge == true", svc["deploy"]["placement"]["constraints"])
            self.assertTrue(svc["image"].startswith("ghcr.io/xore-inc/honeypot-vps-"), name)
            self.assertIn("@sha256:", svc["image"], name)


if __name__ == "__main__":
    unittest.main()
