"""#4806 (#3587 phase D step 4): the elk stack does what honeypot-elk did."""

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
}


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class ElkStackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = yaml.safe_load((STACK / "stack.yml").read_text())
        self.ss = self.stack["services"]
        self.compose = yaml.safe_load((COMPOSE / "compose.yml").read_text())
        self.cs = self.compose["services"]

    def test_config_copies_match_compose(self) -> None:
        for name, source in COPIES.items():
            self.assertEqual(
                (STACK / "configs" / name).read_bytes(),
                source.read_bytes(),
                f"{name}: bump its elk_*_vN config and copy it again",
            )

    def test_same_services_and_compose_copies_are_legacy(self) -> None:
        self.assertEqual(sorted(self.ss), sorted(MOVED))
        for name in MOVED:
            self.assertEqual(self.cs[name].get("profiles"), ["legacy"], name)
        # The filebeat relay and the ES shim are legacy rollback copies since
        # their consumers became stacks or joined apiary-es (#3592, #4892).
        self.assertEqual(self.cs["elasticsearch-shim"].get("profiles"), ["legacy"])
        self.assertEqual(self.cs["filebeat-relay"].get("profiles"), ["legacy"])

    def test_inline_scripts_are_the_compose_ones(self) -> None:
        self.assertEqual(self.ss["pcap-sync"]["command"], self.cs["pcap-sync"]["command"])
        self.assertEqual(
            self.ss["pcap-sync"]["healthcheck"]["test"], self.cs["pcap-sync"]["healthcheck"]["test"]
        )
        self.assertEqual(self.ss["zeek-proxy"]["entrypoint"], self.cs["zeek-proxy"]["entrypoint"])
        # #4910: the pcap chown stays a default Compose one-shot.
        self.assertNotIn("arkime-pcap-init", self.ss)
        self.assertNotIn("profiles", self.cs["arkime-pcap-init"])

    def test_one_registry_reader(self) -> None:
        fb = self.ss["filebeat"]
        self.assertEqual(fb["deploy"]["update_config"]["order"], "stop-first")
        self.assertEqual(fb["deploy"]["rollback_config"]["order"], "stop-first")
        sources = [v["source"] for v in fb["volumes"] if isinstance(v, dict)]
        self.assertIn("/opt/stacks/apiary/state/filebeat", sources)

    def test_filebeat_metrics_reach_the_compose_consumers(self) -> None:
        fb = self.ss["filebeat"]
        self.assertEqual(fb["networks"]["metrics"]["aliases"], ["filebeat"])
        metrics = self.stack["networks"]["metrics"]
        self.assertTrue(metrics["attachable"])
        self.assertTrue(metrics["internal"])
        relay = self.cs["filebeat-relay"]
        self.assertEqual(relay["networks"]["honeynet"]["aliases"], ["filebeat"])
        self.assertIn("TCP4:elk_filebeat:5066,connect-timeout=5", relay["command"])
        self.assertEqual(self.compose["networks"]["metrics"]["name"], "elk_metrics")
        attach = (ROOT / "ops/swarm/hosts/homeserver-overlay-attach.txt").read_text()
        self.assertIn("start hp-filebeat-relay elk_metrics\n", attach)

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

    def test_volumes_are_the_compose_projects(self) -> None:
        for vol in self.stack["volumes"].values():
            self.assertIs(vol["external"], True)
            self.assertTrue(vol["name"].startswith("honeypot-elk_"))


if __name__ == "__main__":
    unittest.main()
