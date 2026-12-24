"""#3587: CAPE's MongoDB as the swarm stack `cape-mongo`.

Pins what the stack relies on: a pinned image, the volume by name, and the
host port CAPE reads (127.0.0.1:27018, from its reporting override) on the
guard's loopback-only list.
"""

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACK = ROOT / "swarm/stacks/cape-mongo/stack.yml"
REPORTING = ROOT / "sandbox/cape/capev2-overrides/conf/reporting.conf.d/50-apiary.conf"
LOOPBACK = ROOT / "ops/firewall/hosts/homeserver-swarm-loopback-ports.txt"
HUB = ROOT / "ops/firewall/hosts/homeserver-swarm-host-ports.txt"


def port_rows(path: Path) -> set[tuple[str, int]]:
    rows = set()
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) == 2 and not parts[0].startswith("#"):
            rows.add((parts[0], int(parts[1])))
    return rows


class CapeMongoStackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = yaml.safe_load(STACK.read_text())
        cls.mongo = cls.doc["services"]["mongo"]

    def test_port_is_the_one_cape_reads_and_loopback_only(self) -> None:
        cape_port = int(re.search(r"^port\s*=\s*(\d+)", REPORTING.read_text(), re.M).group(1))
        self.assertEqual(
            self.mongo["ports"],
            [{"target": 27017, "published": cape_port, "protocol": "tcp", "mode": "host"}],
        )
        self.assertIn(("tcp", cape_port), port_rows(LOOPBACK))
        self.assertNotIn(("tcp", cape_port), port_rows(HUB))

    def test_existing_volume_and_pinned_image(self) -> None:
        self.assertIn("@sha256:", self.mongo["image"])
        self.assertEqual(
            self.doc["volumes"]["data"], {"external": True, "name": "cape_cape-mongo-data"}
        )
        self.assertEqual(self.mongo["volumes"][0]["target"], "/data/db")

    def test_pinned_to_the_homeserver(self) -> None:
        self.assertEqual(
            self.mongo["deploy"]["placement"]["constraints"], ["node.hostname == supermicro"]
        )


if __name__ == "__main__":
    unittest.main()
