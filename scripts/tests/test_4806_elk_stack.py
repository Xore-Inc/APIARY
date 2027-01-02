"""#4806 (#3587 phase D step 4): the collectors and capture tools as the elk stack."""

from __future__ import annotations

import unittest
from pathlib import Path

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover
    HAVE_YAML = False

ROOT = Path(__file__).resolve().parents[2]
STACK = ROOT / "swarm/stacks/elk"
COMPOSE = ROOT / "arcane/home/honeypot-elk"
MOVED = (
    "filebeat",
    "evebox",
    "pcap-sync",
    "arkime-capture",
    "arkime-viewer",
    "extracted-file-importer",
    "zeek-proxy",
)
COPIES = {
    "filebeat.yml": COMPOSE / "analysis/filebeat.yml",
    "extracted-file-importer.py": COMPOSE / "analysis/extracted-file-importer.py",
    "arkime-config.ini": COMPOSE / "arkime/config.ini",
    "local.zeek": COMPOSE / "zeek-proxy/local.zeek",
    "extract.zeek": COMPOSE / "zeek-proxy/extract.zeek",
    "own-services.zeek": COMPOSE / "zeek-proxy/own-services.zeek",
}


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class ElkStackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = yaml.safe_load((STACK / "stack.yml").read_text())
        self.ss = self.stack["services"]
        self.compose = yaml.safe_load((COMPOSE / "compose.yml").read_text())
        self.cs = self.compose["services"]

    def test_config_copies_match_their_sources(self) -> None:
        for name, source in COPIES.items():
            self.assertEqual(
                (STACK / "configs" / name).read_bytes(),
                source.read_bytes(),
                f"{name}: bump its elk_*_vN config and copy it again",
            )

    def test_services_and_the_compose_one_shot(self) -> None:
        self.assertEqual(sorted(self.ss), sorted(MOVED))
        # #4910: the pcap chown stays a Compose one-shot, nothing else does.
        self.assertEqual(sorted(self.cs), ["arkime-pcap-init", "elk-init-complete"])
        self.assertNotIn("profiles", self.cs["arkime-pcap-init"])

    def test_one_registry_reader(self) -> None:
        fb = self.ss["filebeat"]
        self.assertEqual(fb["deploy"]["update_config"]["order"], "stop-first")
        self.assertEqual(fb["deploy"]["rollback_config"]["order"], "stop-first")
        sources = [v["source"] for v in fb["volumes"] if isinstance(v, dict)]
        self.assertIn("/opt/stacks/apiary/state/filebeat", sources)

    def test_filebeat_metrics_network(self) -> None:
        fb = self.ss["filebeat"]
        self.assertEqual(fb["networks"]["metrics"]["aliases"], ["filebeat"])
        metrics = self.stack["networks"]["metrics"]
        self.assertTrue(metrics["attachable"])
        self.assertTrue(metrics["internal"])

    def test_viewer_keeps_its_node_alias_and_ports_are_guarded(self) -> None:
        self.assertEqual(self.ss["arkime-viewer"]["networks"]["front"]["aliases"], ["honeypot-vps"])
        guard = (ROOT / "ops/firewall/hosts/homeserver-swarm-host-ports.txt").read_text()
        for svc, port in (("evebox", 19636), ("arkime-viewer", 19080)):
            published = [p["published"] for p in self.ss[svc]["ports"]]
            self.assertEqual(published, [port], svc)
            self.assertIn(f"\ntcp {port}\n", guard)

    def test_zeek_on_the_host_network_with_only_its_capture_caps(self) -> None:
        zeek = self.ss["zeek-proxy"]
        self.assertEqual(zeek["networks"], ["hostnet"])
        self.assertEqual(self.stack["networks"]["hostnet"], {"external": True, "name": "host"})
        self.assertEqual(sorted(zeek["cap_add"]), ["NET_ADMIN", "NET_RAW"])
        self.assertIn("honeypot-vps-zeek@sha256:", zeek["image"])

    def test_services_without_root_can_read_their_secrets(self) -> None:
        for name in ("evebox", "extracted-file-importer"):
            svc = self.stack["services"][name]
            self.assertEqual(svc["user"], "65534:65534", name)
            self.assertNotIn("cap_add", svc, name)
            for secret in svc["secrets"]:
                self.assertEqual((secret["uid"], secret["gid"]), ("65534", "65534"), name)

    def test_credentials_only_as_secrets(self) -> None:
        for name, svc in self.ss.items():
            env = svc.get("environment") or {}
            for key in env:
                self.assertNotRegex(key, r"PASSWORD|BasicAuth|passwordSecret|USERNAME", name)
        for secret in self.stack["secrets"].values():
            self.assertIs(secret["external"], True)
        self.assertEqual(
            self.stack["secrets"]["arkime_password_secret"]["name"], "arkime_password_secret_v1"
        )

    def test_volumes_are_the_existing_ones(self) -> None:
        for vol in self.stack["volumes"].values():
            self.assertIs(vol["external"], True)
            self.assertTrue(vol["name"].startswith("honeypot-elk_"))


if __name__ == "__main__":
    unittest.main()
