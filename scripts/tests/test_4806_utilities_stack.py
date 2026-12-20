"""#4806 (#3587 phase D step 2): the utilities stack matches its Compose rollback."""

from __future__ import annotations

import unittest
from pathlib import Path

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover
    HAVE_YAML = False

ROOT = Path(__file__).resolve().parents[2]
STACK = ROOT / "swarm/stacks/utilities"
COMPOSE = ROOT / "arcane/home/honeypot-utilities"
SERVICES = (
    "log-maintenance",
    "docker-socket-proxy",
    "disk-space-monitor",
    "autoheal",
    "docker-hygiene",
    "reporter",
)
CONFIG_SOURCES = {
    "log-maintenance.sh": COMPOSE / "analysis/log-maintenance.sh",
    "disk-space-check.sh": COMPOSE / "analysis/disk-space-check.sh",
    "docker-hygiene.sh": COMPOSE / "analysis/docker-hygiene.sh",
    "whitelist.txt": COMPOSE / "reporter/whitelist.txt",
}


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class UtilitiesStackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = yaml.safe_load((STACK / "stack.yml").read_text())
        self.compose = yaml.safe_load((COMPOSE / "compose.yml").read_text())

    def test_config_copies_match_the_compose_files(self) -> None:
        for name, source in CONFIG_SOURCES.items():
            self.assertEqual(
                (STACK / "configs" / name).read_bytes(),
                source.read_bytes(),
                f"{name}: bump its utilities_*_vN config and copy it again",
            )

    def test_same_services_and_compose_copies_are_legacy(self) -> None:
        self.assertEqual(sorted(self.stack["services"]), sorted(SERVICES))
        for name in SERVICES:
            svc = self.compose["services"][name]
            self.assertEqual(svc.get("profiles"), ["legacy"], name)

    def test_same_images_except_the_reporter_build(self) -> None:
        for name in SERVICES:
            if name == "reporter":
                self.assertIn("build", self.compose["services"][name])
                self.assertIn(
                    "ghcr.io/xore-inc/honeypot-reporter@sha256:",
                    self.stack["services"][name]["image"],
                )
                continue
            self.assertEqual(
                self.stack["services"][name]["image"],
                self.compose["services"][name]["image"],
                name,
            )

    def test_socket_only_on_the_proxy_and_proxy_net_internal(self) -> None:
        for name, svc in self.stack["services"].items():
            sources = [v["source"] for v in svc.get("volumes", [])]
            if name == "docker-socket-proxy":
                self.assertEqual(sources, ["/var/run/docker.sock"])
                self.assertTrue(svc["volumes"][0]["read_only"])
            else:
                self.assertNotIn("/var/run/docker.sock", sources, name)
        nets = self.stack["networks"]
        for internal in ("proxy", "isolated"):
            self.assertTrue(nets[internal]["internal"], internal)
        self.assertEqual(
            sorted(n for n, s in self.stack["services"].items() if "proxy" in s["networks"]),
            ["autoheal", "docker-hygiene", "docker-socket-proxy"],
        )

    def test_never_paused_and_pinned_to_the_homeserver(self) -> None:
        for name, svc in self.stack["services"].items():
            deploy = svc["deploy"]
            self.assertEqual(deploy["labels"]["apiary.pause"], "never", name)
            self.assertIn("node.hostname == supermicro", deploy["placement"]["constraints"])

    def test_es_credentials_are_secrets_not_environment(self) -> None:
        dsm = self.stack["services"]["disk-space-monitor"]
        self.assertNotIn("ES_USERNAME", dsm["environment"])
        self.assertNotIn("ES_PASSWORD", dsm["environment"])
        self.assertEqual(
            sorted(s["source"] for s in dsm["secrets"]), ["es_password", "es_username"]
        )
        for secret in self.stack["secrets"].values():
            self.assertIs(secret["external"], True)

    def test_reporter_stays_dry_run(self) -> None:
        env = self.stack["services"]["reporter"]["environment"]
        for key in (
            "REPORTER_LIVE",
            "ABUSEIPDB_API_KEY",
            "BLOCKLISTDE_SENDER",
            "BLOCKLISTDE_API_KEY",
            "GREYNOISE_API_KEY",
        ):
            self.assertNotIn(key, env)

    def test_volumes_are_reused_not_created(self) -> None:
        for name, vol in self.stack["volumes"].items():
            self.assertIs(vol["external"], True, name)
            self.assertEqual(vol["name"], name)


if __name__ == "__main__":
    unittest.main()
