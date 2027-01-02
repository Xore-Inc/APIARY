"""Requests to the platform's own services are kept without content. Two lists
say which they are: the routers in filebeat.yml (the proxy's log) and the ports
in own-services.zeek (the sensor behind the proxy). A router or a published port
that is in neither list nor known as a decoy's fails here. What the two do is
tested with real traffic in tests/elasticsearch/test_own_service_records.py.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ELK = ROOT / "arcane/home/honeypot-elk"
# What these routers serve is a decoy: their requests stay complete.
DECOY_ROUTERS = {
    "honeypot-hellpot-root",
    "honeypot-galah",
    "honeypot-http",
    "honeypot-web",
    "honeypot-snare",
    "honeypot-canarytokens",
    "honeypot-canarytokens-apex",
}


def routers() -> set[str]:
    """The routers of dynamic.yml, read without a YAML parser."""
    text = (ROOT / "vps/traefik/dynamic.yml").read_text()
    section = re.search(r"(?ms)^http:\n.*?^  routers:\n(.*?)(?=^  \w|\Z)", text)
    assert section
    return set(re.findall(r"(?m)^    ([\w-]+):\s*(?:#.*)?$", section.group(1)))


def own_routers() -> dict[str, str]:
    text = (ELK / "analysis/filebeat.yml").read_text()
    table = re.search(r"(?s)var OWN = \{(.*?)\};", text)
    assert table
    return dict(re.findall(r'"([\w-]+)": "(\w+)"', table.group(1)))


def own_ports() -> set[int]:
    text = (ELK / "zeek-proxy/own-services.zeek").read_text()
    ports = re.search(r"(?s)const ports: set\[port\] = \{(.*?)\}", text)
    assert ports
    return {int(port) for port in re.findall(r"(\d+)/tcp", ports.group(1))}


def relayed_ports() -> set[int]:
    """Where the public relay sends a visitor: every one is a decoy."""
    text = (ROOT / "swarm/stacks/vps-portbridge/stack.yml").read_text()
    rules = re.search(r'"RULES=([^"]+)"', text)
    assert rules
    return {int(rule.split(":")[3]) for rule in rules.group(1).split()}


def guarded_ports() -> set[int]:
    """Published by this repository's own stacks, not by a decoy's module."""
    text = (ROOT / "ops/firewall/hosts/homeserver-swarm-host-ports.txt").read_text()
    return {int(p) for p in re.findall(r"(?m)^tcp (\d+)", text.split("# BEGIN GENERATED")[0])}


class OwnServiceRecordsTest(unittest.TestCase):
    def test_every_router_is_ours_or_a_decoy_s(self) -> None:
        known = routers()
        self.assertGreater(len(known), 30)
        own = set(own_routers())
        self.assertEqual(DECOY_ROUTERS - known, set())
        self.assertEqual(own & DECOY_ROUTERS, set())
        self.assertEqual(
            known - own - DECOY_ROUTERS,
            set(),
            "say whose it is: OWN in filebeat.yml, or DECOY_ROUTERS here",
        )

    def test_a_service_with_a_sign_in_keeps_no_path(self) -> None:
        own = own_routers()
        self.assertEqual(set(own.values()), {"service", "site"})
        for name, kind in own.items():
            if re.match(r"honeypot-|keycloak|traefik-", name):
                self.assertEqual(kind, "service", name)

    def test_the_ports_are_ours_and_all_of_ours(self) -> None:
        own = own_ports()
        self.assertEqual(own & relayed_ports(), set(), "a visitor's port is a decoy's")
        self.assertEqual(guarded_ports() - own, set(), "missing in own-services.zeek")

    def test_our_requests_go_to_their_own_family(self) -> None:
        text = (ELK / "analysis/filebeat.yml").read_text()
        place = {
            name: text.index(f'- index: "{name}')
            for name in ("capture-stats-v1", "own-service-v1-proxy", "own-service-v1-zeek",
                         "traefik-v1", "zeek-proxy-v1")
        }  # fmt: skip
        for own in ("own-service-v1-proxy", "own-service-v1-zeek"):
            self.assertLess(place[own], place["traefik-v1"])
            self.assertLess(place[own], place["zeek-proxy-v1"])
        setup = (ROOT / "arcane/home/honeypot-init/analysis/elasticsearch-setup.sh").read_text()
        self.assertIn('"index_patterns": ["own-service-v1-*"]', setup)


if __name__ == "__main__":
    unittest.main()
