"""#3592 group 6: the dashboard as the dashboard stack, in place on the homeserver."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover
    HAVE_YAML = False

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ops/swarm"))
import module_pins  # noqa: E402

STACK = ROOT / "swarm/stacks/dashboard/stack.yml"
SESSIONS = ROOT / "swarm/stacks/dashboard-sessions/stack.yml"
GUARD = ROOT / "ops/firewall/hosts/homeserver-swarm-host-ports.txt"
ATTACH = ROOT / "ops/swarm/hosts/homeserver-overlay-attach.txt"


def load(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class DashboardStackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load(STACK)
        self.svc = self.doc["services"]["dashboard"]
        self.env = self.svc["environment"]

    def test_image_is_the_ghcr_build_pinned_by_digest(self) -> None:
        """A release, or the build of one main commit between two releases
        (docs/BACKEND-DEPLOY.md). Always with its digest."""
        self.assertRegex(
            self.svc["image"],
            r"^ghcr\.io/xore-inc/apiary-dashboard:(v\d+\.\d+\.\d+|sha-[0-9a-f]{7,40})"
            r"@sha256:[0-9a-f]{64}$",
        )

    def test_backend_urls_are_backend_api_aliases_on_bff(self) -> None:
        # The dashboard joins the network the pinned apiary-backend declares.
        backend = yaml.safe_load(module_pins.stack_text(ROOT, "backend-api") or "")
        self.assertTrue(backend["networks"]["bff"]["attachable"])
        api_aliases = backend["services"]["api"]["networks"]["bff"]["aliases"]
        mounted_aliases = backend["services"]["mounted"]["networks"]["bff"]["aliases"]
        self.assertIn("backend-service", api_aliases)
        self.assertIn("backend-service-mounted", mounted_aliases)
        self.assertEqual(self.env["BACKEND_URL"], "http://backend-service:8081")
        self.assertEqual(self.env["BACKEND_MOUNTED_URL"], "http://backend-service-mounted:8082")
        self.assertEqual(self.doc["networks"]["bff"], {"external": True, "name": "backend-api_bff"})
        self.assertIn("bff", self.svc["networks"])

    def test_sessions_go_straight_to_the_session_store(self) -> None:
        sessions = load(SESSIONS)
        self.assertIn("valkey", sessions["services"])
        self.assertTrue(sessions["networks"]["store"]["attachable"])
        self.assertEqual(
            self.env["OIDC_SESSION_REDIS_URL"], "redis://dashboard-sessions_valkey:6379/0"
        )
        self.assertEqual(
            self.doc["networks"]["sessions"],
            {"external": True, "name": "dashboard-sessions_store"},
        )
        self.assertIn("sessions", self.svc["networks"])

    def test_the_store_and_the_dashboard_share_one_password(self) -> None:
        store = load(SESSIONS)
        self.assertEqual(
            self.doc["secrets"]["session_store_password"], store["secrets"]["password"]
        )
        self.assertIn("requirepass $$password", store["services"]["valkey"]["command"][0])
        self.assertNotIn("cap_add", store["services"]["valkey"])

    def test_port_is_host_mode_and_guarded(self) -> None:
        self.assertEqual(
            self.svc["ports"],
            [{"target": 3000, "published": 19092, "protocol": "tcp", "mode": "host"}],
        )
        self.assertRegex(GUARD.read_text(), r"(?m)^tcp 19092$")
        front = self.doc["networks"]["front"]
        self.assertFalse(
            front.get("internal", False), "a host-mode port needs a non-internal network"
        )
        self.assertIn("front", self.svc["networks"])

    def test_one_task_replaced_stop_first(self) -> None:
        deploy = self.svc["deploy"]
        self.assertEqual(deploy["replicas"], 1)
        self.assertEqual(deploy["update_config"]["order"], "stop-first")
        self.assertEqual(deploy["rollback_config"]["order"], "stop-first")
        self.assertIn("node.labels.sensor == true", deploy["placement"]["constraints"])
        self.assertEqual(deploy["labels"]["apiary.pause"], "never")

    def test_secrets_bind_and_groups(self) -> None:
        binds = {v["source"]: v for v in self.svc["volumes"] if v["type"] == "bind"}
        secrets = binds["/var/dockge/stacks/apiary-dashboard/secrets"]
        self.assertEqual(secrets["target"], "/run/secrets/dashboard")
        self.assertTrue(secrets["read_only"])
        self.assertTrue(binds["/run/apiary-live/sock"]["read_only"])
        self.assertEqual(self.svc["group_add"], ["977", "963"])
        for key, value in self.env.items():
            if key == "OIDC_SESSION_REDIS_PASSWORD_FILE":
                self.assertEqual(value, "/run/secrets/session_store_password")
            elif key.endswith("_FILE") and key != "DASHBOARD_BFF_LOG_FILE":
                self.assertTrue(value.startswith("/run/secrets/dashboard/"), key)
        self.assertNotIn("SERVICE_TOKEN", self.env)
        self.assertNotIn("EXPORT_TOKEN", self.env)
        self.assertNotIn("EXPORT_TOKEN_FILE", self.env)
        self.assertEqual(self.env["EXPORT_IDENTITY_MODE"], "enforce")

    def test_domain_settings_come_from_stack_env_only(self) -> None:
        script = self.svc["entrypoint"][2]
        allowed = re.search(r"\n\s*([A-Z_|]+)\)\n\s*export", script).group(1).split("|")
        for key in ("OIDC_ISSUER_URL", "EXTERNAL_URL", "HONEYPOT_DOMAIN", "KIBANA_PUBLIC_URL"):
            self.assertIn(key, allowed)
            self.assertNotIn(key, self.env, f"{key} names the production domain")
        self.assertIn("exec /usr/local/bin/docker-entrypoint.sh", script)
        self.assertEqual(self.svc["command"], ["bun", "run", "server.ts"])

    def test_overlay_attach_no_longer_connects_the_compose_dashboard(self) -> None:
        lines = [ln.strip() for ln in ATTACH.read_text().splitlines() if not ln.startswith("#")]
        self.assertFalse([ln for ln in lines if ln.startswith("connect hp-apiary-dashboard ")])


if __name__ == "__main__":
    unittest.main()
