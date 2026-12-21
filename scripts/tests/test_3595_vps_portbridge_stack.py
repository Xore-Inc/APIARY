"""#3595 (#3587 phase H step 3): the vps-portbridge stack does what the VPS Compose portbridge does."""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACK_DIR = ROOT / "swarm/stacks/vps-portbridge"
STACK = yaml.safe_load((STACK_DIR / "stack.yml").read_text())
SS = STACK["services"]
COMPOSE_DOC = yaml.safe_load((ROOT / "vps/docker-compose.yml").read_text())
COMPOSE = COMPOSE_DOC["services"]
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
    def test_config_copies_match_compose(self) -> None:
        for name, source in COPIES.items():
            self.assertEqual(
                (STACK_DIR / "configs" / name).read_bytes(),
                source.read_bytes(),
                f"{name}: bump its vps-portbridge_*_vN config and copy it again",
            )

    def test_every_config_file_is_wired(self) -> None:
        files = {c["x-apiary-file"] for c in STACK["configs"].values()}
        self.assertEqual(files, {f"./configs/{n}" for n in COPIES})

    def test_moved_services_are_legacy_or_opt_in(self) -> None:
        self.assertEqual(sorted(SS), sorted(MOVED.values()))
        for name in ("portbridge", "p0f", "portbridge-log-maintenance"):
            self.assertEqual(COMPOSE[name].get("profiles"), ["legacy"], name)
        # The Compose rollback keeps its opt-in profile; the stack runs it
        # (Xore 2026-12-21, #4929: known mass scanners are dropped).
        self.assertEqual(COMPOSE["portbridge-blackhole-refresh"].get("profiles"), ["blackhole"])
        self.assertEqual(SS["blackhole-refresh"]["deploy"]["replicas"], 1)

    def test_rules_are_the_compose_rules(self) -> None:
        """vps/docker-compose.yml stays the RULES source (apiary_addon, firewall
        check, topology parity); the stack copy must be the same string."""
        self.assertEqual(env(SS["portbridge"])["RULES"], env(COMPOSE["portbridge"])["RULES"])

    def test_same_portbridge_settings(self) -> None:
        stack, compose = env(SS["portbridge"]), env(COMPOSE["portbridge"])
        self.assertEqual(compose.pop("PUBLIC_IP"), "${PUBLIC_IP:-}")
        self.assertEqual(stack.pop("PUBLIC_IP_FILE"), "/run/secrets/public_ip")
        self.assertEqual(stack, compose)
        self.assertEqual([s["source"] for s in SS["portbridge"]["secrets"]], ["public_ip"])
        self.assertEqual(
            SS["portbridge"]["healthcheck"]["test"], ["CMD", "/portbridge", "-healthcheck"]
        )
        mounts = {v["target"]: v for v in SS["portbridge"]["volumes"]}
        self.assertEqual(mounts["/logs/portbridge"]["source"], "/opt/stacks/apiary/logs/portbridge")
        self.assertTrue(mounts["/run/p0f"]["read_only"])
        self.assertTrue(mounts["/blackhole"]["read_only"])

    def test_p0f_keeps_its_hardening_and_check(self) -> None:
        s, c = SS["p0f"], COMPOSE["p0f"]
        for key in ("cap_drop", "cap_add", "security_opt", "read_only", "healthcheck"):
            self.assertEqual(s[key], c[key], key)

    def test_volumes_are_the_compose_projects(self) -> None:
        """The host timer writes manual.txt into the Compose volume, and the
        rollback finds the socket where it left it."""
        self.assertEqual(
            STACK["volumes"],
            {
                "p0f-api-socket": {"external": True, "name": "vps_p0f-api-socket"},
                "blackhole": {"external": True, "name": "vps_portbridge-blackhole"},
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
        and the VPS endpoint proxy re-signs GitHub's TLS, so both the stack
        and the Compose rollback verify against the host's CA bundle."""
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
        compose = COMPOSE["portbridge-blackhole-refresh"]
        self.assertEqual(env(compose)["CURL_CA_BUNDLE"], bundle)
        self.assertIn(f"{host}:{bundle}:ro", compose["volumes"])
        # Unhealthy once the list is older than two refreshes plus an hour.
        self.assertIn("-mmin -2940", " ".join(stack["healthcheck"]["test"]))

    def test_no_workflow_starts_the_compose_blackhole(self) -> None:
        """#4929: the opt-in is the stack's replicas; a workflow that starts
        the Compose profile would run a second, legacy copy."""
        for wf in (ROOT / ".github/workflows").glob("*.yml"):
            self.assertNotIn("--profile blackhole", wf.read_text(), wf.name)


if __name__ == "__main__":
    unittest.main()
