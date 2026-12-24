"""#3592 group 5: the backend API as the backend-api stack, in place on the homeserver."""

from __future__ import annotations

import unittest
from pathlib import Path

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover
    HAVE_YAML = False

ROOT = Path(__file__).resolve().parents[2]

# stack service -> (Compose file, Compose service)
# Compose variables that become `<NAME>_FILE` secrets (or the entrypoint
# export, CANARY_SECRET_KEY), or that are empty/unset on the live hosts.
SERVICES = ("api", "mounted")
# Secrets, or settings left at their default: never in the service environment.
SECRET_OR_UNSET = {
    "ELASTICSEARCH_PASSWORD",
    "HONEYPOT_SELF_IPS",
    "SERVICE_TOKEN",
    "ACTOR_ASSERTION_PUBLIC_KEY",
    "DEV_SERVICE_TOKEN",
    "DEV_ACTOR_ASSERTION_PUBLIC_KEY",
    "CANARY_SECRET_KEY",
    "LIVE_VIEW_KEY",
    "HONEYFS_IMPLANT_TOKEN",
    "APIARY_ALLOW_UNAUTH_DEV",
    "SERVICE_TOKEN_PREVIOUS",
    "SERVICE_TOKEN_PREVIOUS_UNTIL",
    "ACTOR_ASSERTION_PUBLIC_KEY_PREVIOUS",
    "ACTOR_ASSERTION_PUBLIC_KEY_PREVIOUS_UNTIL",
    "DIAGNOSTICS_TOKEN",
    "DIAGNOSTICS_TOKEN_PREVIOUS",
    "DIAGNOSTICS_TOKEN_PREVIOUS_UNTIL",
    "UPLOAD_MAX_BYTES",
}


def load(rel: str) -> dict:
    return yaml.safe_load((ROOT / rel).read_text())


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class BackendApiStackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = load("swarm/stacks/backend-api/stack.yml")

    def test_pinned_to_the_homeserver(self) -> None:
        deploy = self.stack["x-deploy-common"]
        self.assertEqual(deploy["replicas"], 1)
        self.assertIn("node.labels.sensor == true", deploy["placement"]["constraints"])
        self.assertEqual(deploy["update_config"]["order"], "stop-first")

    def test_same_backend_build_as_the_workers(self) -> None:
        workers = load("swarm/stacks/backend-workers/stack.yml")["services"]["worker"]["image"]
        self.assertEqual(self.stack["x-backend-common"]["image"], workers)
        self.assertRegex(workers, r"@sha256:[0-9a-f]{64}$")

    def test_the_dashboard_keeps_its_backend_names(self) -> None:
        aliases = {
            name: self.stack["services"][name]["networks"]["bff"]["aliases"] for name in SERVICES
        }
        self.assertIn("backend-service", aliases["api"])
        self.assertIn("backend-service-mounted", aliases["mounted"])
        bff = self.stack["networks"]["bff"]
        self.assertTrue(bff["attachable"])
        self.assertTrue(bff["internal"])
        self.assertEqual(bff["driver_opts"]["encrypted"], "true")

    def test_no_credential_in_the_environment(self) -> None:
        for name in SERVICES:
            env = self.stack["services"][name]["environment"]
            for key in SECRET_OR_UNSET:
                self.assertNotIn(key, env, f"{name}: {key}")
        self.assertIn(
            "/run/secrets/canary_secret_key", " ".join(self.stack["services"]["api"]["entrypoint"])
        )

    def test_the_dashboard_stack_joins_bff(self) -> None:
        # Group 6: the dashboard stack joins bff itself (no overlay-attach line).
        dashboard = load("swarm/stacks/dashboard/stack.yml")
        self.assertEqual(
            dashboard["networks"]["bff"], {"external": True, "name": "backend-api_bff"}
        )
        self.assertTrue(self.stack["networks"]["bff"]["attachable"])


if __name__ == "__main__":
    unittest.main()
