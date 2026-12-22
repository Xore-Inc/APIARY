"""#4974 (epic #3587): the Ghidra tooling as the swarm stack `ghidra`.

Pins what the cutover relies on: the four services, the Compose volumes by
name, every host port on the guard's loopback-only list, the llm stack's
overlay for the model, and the Compose file as a legacy-only rollback.
"""

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACK = ROOT / "swarm/stacks/ghidra/stack.yml"
COMPOSE = ROOT / "analysis/ghidra/docker-compose.ghidra.yml"
LOOPBACK = ROOT / "ops/firewall/hosts/homeserver-swarm-loopback-ports.txt"
HUB = ROOT / "ops/firewall/hosts/homeserver-swarm-host-ports.txt"


def port_rows(path: Path) -> set[tuple[str, int]]:
    rows = set()
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) == 2 and not parts[0].startswith("#"):
            rows.add((parts[0], int(parts[1])))
    return rows


class GhidraStackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = yaml.safe_load(STACK.read_text())
        cls.services = cls.doc["services"]

    def test_four_services(self) -> None:
        self.assertEqual(
            set(self.services), {"ghidra", "statictools", "revdeck", "ollama-loopback"}
        )

    def test_ports_are_loopback_only(self) -> None:
        loopback = port_rows(LOOPBACK)
        hub = port_rows(HUB)
        published = {}
        for name, svc in self.services.items():
            for p in svc["ports"]:
                self.assertEqual(p["mode"], "host", name)
                published[name] = (p.get("protocol", "tcp"), p["published"])
        self.assertEqual(
            published,
            {
                "ghidra": ("tcp", 9090),
                "statictools": ("tcp", 9091),
                "revdeck": ("tcp", 19500),
                "ollama-loopback": ("tcp", 11434),
            },
        )
        for row in published.values():
            self.assertIn(row, loopback)
            self.assertNotIn(row, hub)

    def test_ghidra_service_tokens(self) -> None:
        """#3974: the service gets every client's token, a client only its own."""
        service, revdeck = self.services["ghidra"], self.services["revdeck"]
        self.assertEqual([s["source"] for s in service["secrets"]], ["service_tokens"])
        self.assertEqual([s["source"] for s in revdeck["secrets"]], ["revdeck_token"])
        for svc, variable in (
            (service, "GHIDRA_SERVICE_TOKENS_FILE"),
            (revdeck, "GHIDRA_SERVICE_TOKEN_FILE"),
        ):
            (secret,) = svc["secrets"]
            self.assertEqual(svc["environment"][variable], f"/run/secrets/{secret['target']}")
            self.assertEqual(secret["mode"], 0o400)
        self.assertEqual(service["secrets"][0]["uid"], "65532")
        self.assertEqual(revdeck["secrets"][0]["uid"], "10001")

    def test_compose_volumes_kept_by_name(self) -> None:
        vols = self.doc["volumes"]
        self.assertEqual(
            {v["name"] for v in vols.values()},
            {"ghidra_ghidra_projects", "ghidra_revdeck2_data", "ghidra_revdeck2_logs"},
        )
        self.assertTrue(all(v.get("external") is True for v in vols.values()))
        self.assertNotIn("ghidra_ollama_models", STACK.read_text())

    def test_model_comes_from_the_llm_stack(self) -> None:
        self.assertEqual(self.doc["networks"]["llm"], {"external": True, "name": "llm_ollama"})
        self.assertEqual(
            self.services["ollama-loopback"]["command"],
            ["TCP4-LISTEN:11434,fork,reuseaddr", "TCP4:ollama:11434"],
        )
        env = self.services["revdeck"]["environment"]
        self.assertEqual(env["API_BASE"], "http://ollama:11434/v1")
        self.assertEqual(env["GHIDRA_API_BASE"], "http://ghidra:9090")
        self.assertNotIn("API_KEY", env)

    def test_pinned_to_the_homeserver(self) -> None:
        for name, svc in self.services.items():
            self.assertIn(
                "node.hostname == supermicro", svc["deploy"]["placement"]["constraints"], name
            )
            self.assertEqual(svc["deploy"]["labels"]["apiary.pause"], "unit", name)

    def test_compose_services_are_legacy_only(self) -> None:
        compose = yaml.safe_load(COMPOSE.read_text())["services"]
        for name in ("ghidra", "statictools", "revdeck", "ollama-loopback", "ollama"):
            self.assertEqual(compose[name].get("profiles"), ["legacy"], name)


if __name__ == "__main__":
    unittest.main()
