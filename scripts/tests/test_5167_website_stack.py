"""#5167: the front page answers under one exact name and takes nothing from the decoys."""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACK = yaml.safe_load((ROOT / "swarm/stacks/website/stack.yml").read_text())
HTTP = yaml.safe_load((ROOT / "vps/traefik/dynamic.yml").read_text())["http"]


class WebsiteStackTest(unittest.TestCase):
    def test_route_is_one_exact_name_to_the_stack(self) -> None:
        router = HTTP["routers"]["website"]
        self.assertEqual(router["rule"], "Host(`apiary.honeypot.example`)")
        # The length of the rule is its priority; the catch-all has 1, a token label 5.
        self.assertNotIn("priority", router)
        url = HTTP["services"]["website"]["loadBalancer"]["servers"][0]["url"]
        aliases = STACK["services"]["web"]["networks"]["proxy"]["aliases"]
        self.assertEqual([url], [f"http://{name}:8080" for name in aliases])
        self.assertEqual(STACK["networks"]["proxy"]["name"], "vps-edge_proxy")

    def test_small_and_locked_down(self) -> None:
        web = STACK["services"]["web"]
        self.assertTrue(web["read_only"])
        self.assertEqual(web["cap_drop"], ["ALL"])
        self.assertNotIn("ports", web)
        self.assertEqual(web["deploy"]["placement"]["constraints"], ["node.labels.edge == true"])
        self.assertEqual(web["deploy"]["endpoint_mode"], "dnsrr")


if __name__ == "__main__":
    unittest.main()
