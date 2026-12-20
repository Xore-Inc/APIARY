"""#3595 (#3587 phase H step 1): the vps-capture stack does what the VPS Compose sniffers do."""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACK = yaml.safe_load((ROOT / "swarm/stacks/vps-capture/stack.yml").read_text())
COMPOSE = yaml.safe_load((ROOT / "vps/docker-compose.yml").read_text())["services"]
MOVED = ("zeek", "huginn-sidecar")


def interpolate(args: list[str]) -> list[str]:
    """The Compose command as the VPS .env renders it (CAPTURE_INTERFACE=eth0)."""
    return [
        a.replace("${CAPTURE_INTERFACE:-eth0}", "eth0").replace(
            "${ZEEK_SITE_SCRIPT:-/usr/local/share/zeek-site/local.zeek}",
            "/usr/local/share/zeek-site/local.zeek",
        )
        for a in args
    ]


class VpsCaptureStackTest(unittest.TestCase):
    def test_same_services_and_legacy_compose(self) -> None:
        self.assertEqual(sorted(STACK["services"]), sorted(MOVED))
        for name in MOVED:
            self.assertEqual(COMPOSE[name].get("profiles"), ["legacy"], name)

    def test_same_commands_caps_and_mounts(self) -> None:
        for name in MOVED:
            svc, cs = STACK["services"][name], COMPOSE[name]
            self.assertEqual(svc["command"], interpolate(cs["command"]), name)
            self.assertEqual(sorted(svc["cap_add"]), sorted(cs["cap_add"]), name)
            mounts = sorted(f"{v['source']}:{v['target']}" for v in svc["volumes"])
            self.assertEqual(mounts, sorted(cs["volumes"]), name)
            self.assertEqual(svc["networks"], ["hostnet"], name)
            self.assertEqual(cs["network_mode"], "host", name)

    def test_pinned_to_the_edge_node_from_ghcr(self) -> None:
        self.assertEqual(STACK["networks"]["hostnet"], {"external": True, "name": "host"})
        for name in MOVED:
            svc = STACK["services"][name]
            self.assertIn("node.labels.edge == true", svc["deploy"]["placement"]["constraints"])
            self.assertTrue(svc["image"].startswith("ghcr.io/xore-inc/honeypot-vps-"), name)
            self.assertIn("@sha256:", svc["image"], name)


if __name__ == "__main__":
    unittest.main()
