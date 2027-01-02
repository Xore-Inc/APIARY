"""#3595 (#3587 phase H step 3): portbridge and its helpers run as the vps-portbridge stack."""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACK_DIR = ROOT / "swarm/stacks/vps-portbridge"
STACK = yaml.safe_load((STACK_DIR / "stack.yml").read_text())
SS = STACK["services"]
MOVED = {
    "portbridge": "portbridge",
    "p0f": "p0f",
    "portbridge-log-maintenance": "log-maintenance",
    "portbridge-blackhole-refresh": "blackhole-refresh",
}
COPIES = {
    "portbridge-log-maintenance.sh": ROOT / "vps/portbridge-log-maintenance.sh",
    "portbridge-blackhole-refresh.sh": ROOT / "vps/portbridge-blackhole-refresh.sh",
}


def env(svc: dict) -> dict[str, str]:
    raw = svc.get("environment") or {}
    if isinstance(raw, dict):
        return {k: str(v) for k, v in raw.items()}
    return dict(item.split("=", 1) for item in raw)


class VpsPortbridgeStackTest(unittest.TestCase):
    def test_config_copies_match_vps_folder(self) -> None:
        for name, source in COPIES.items():
            self.assertEqual(
                (STACK_DIR / "configs" / name).read_bytes(),
                source.read_bytes(),
                f"{name}: bump its vps-portbridge_*_vN config and copy it again",
            )

    def test_every_config_file_is_wired(self) -> None:
        files = {c["x-apiary-file"] for c in STACK["configs"].values()}
        self.assertEqual(files, {f"./configs/{n}" for n in COPIES})

    def test_services(self) -> None:
        self.assertEqual(sorted(SS), sorted(MOVED.values()))
        # Xore 2026-12-21, #4929: known mass scanners are dropped.
        self.assertEqual(SS["blackhole-refresh"]["deploy"]["replicas"], 1)

    def test_same_portbridge_settings(self) -> None:
        settings = env(SS["portbridge"])
        self.assertNotIn("PUBLIC_IP", settings)
        self.assertEqual(settings["PUBLIC_IP_FILE"], "/run/secrets/public_ip")
        self.assertTrue(settings["RULES"])
        self.assertEqual(
            [s["source"] for s in SS["portbridge"]["secrets"]], ["public_ip", "slow_limits"]
        )
        self.assertEqual(
            SS["portbridge"]["healthcheck"]["test"], ["CMD", "/portbridge", "-healthcheck"]
        )
        mounts = {v["target"]: v for v in SS["portbridge"]["volumes"]}
        self.assertEqual(mounts["/logs/portbridge"]["source"], "/opt/stacks/apiary/logs/portbridge")
        self.assertTrue(mounts["/run/p0f"]["read_only"])
        self.assertTrue(mounts["/blackhole"]["read_only"])

    def test_p0f_keeps_its_hardening_and_check(self) -> None:
        s = SS["p0f"]
        self.assertEqual(s["cap_drop"], ["ALL"])
        self.assertTrue(s["read_only"])
        self.assertIn("no-new-privileges:true", s["security_opt"])
        self.assertTrue(s["healthcheck"]["test"])

    def test_volumes_are_the_compose_projects(self) -> None:
        """The host timer writes manual.txt into the Compose volume, and the
        rollback finds the socket where it left it."""
        self.assertEqual(
            STACK["volumes"],
            {
                "p0f-api-socket": {"external": True, "name": "vps_p0f-api-socket"},
                "blackhole": {"external": True, "name": "vps_portbridge-blackhole"},
                "slow": {},
            },
        )

    def test_pinned_to_the_edge_node(self) -> None:
        self.assertEqual(STACK["networks"]["hostnet"], {"external": True, "name": "host"})
        for name, svc in SS.items():
            self.assertIn("node.labels.edge == true", svc["deploy"]["placement"]["constraints"])
            self.assertIn("@sha256:", svc["image"], name)
            self.assertEqual(svc["deploy"]["update_config"]["order"], "stop-first", name)
        for name in ("portbridge", "p0f", "blackhole-refresh"):
            self.assertEqual(SS[name]["networks"], ["hostnet"], name)

    def test_blackhole_refresh_can_fetch_on_the_vps(self) -> None:
        """#4929: maltrail serves the list from data/ (trails/static/ is 404),
        and the VPS endpoint proxy re-signs GitHub's TLS, so the stack
        verifies against the host's CA bundle."""
        script = (ROOT / "vps/portbridge-blackhole-refresh.sh").read_text()
        self.assertIn("stamparm/maltrail/master/data/mass_scanner.txt", script)
        self.assertNotIn("trails/static/mass_scanner.txt", script)
        bundle = "/etc/ssl/host-ca-bundle.pem"
        host = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
        stack = SS["blackhole-refresh"]
        self.assertEqual(env(stack)["CURL_CA_BUNDLE"], bundle)
        mounts = {v["target"]: v for v in stack["volumes"]}
        self.assertEqual(mounts[bundle]["source"], host)
        self.assertTrue(mounts[bundle]["read_only"])
        # Unhealthy once the list is older than two refreshes plus an hour.
        self.assertIn("-mmin -2940", " ".join(stack["healthcheck"]["test"]))

    def test_no_workflow_starts_the_compose_blackhole(self) -> None:
        """#4929: the refresher is a stack service, never a Compose profile."""
        for wf in (ROOT / ".github/workflows").glob("*.yml"):
            self.assertNotIn("--profile blackhole", wf.read_text(), wf.name)


if __name__ == "__main__":
    unittest.main()
