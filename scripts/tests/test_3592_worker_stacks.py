"""#3592 (#3587 phase E): settings the backend's worker stack must keep."""

from __future__ import annotations

import unittest
from pathlib import Path

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover
    HAVE_YAML = False

ROOT = Path(__file__).resolve().parents[2]


def load(rel: str) -> dict:
    return yaml.safe_load((ROOT / rel).read_text())


BACKEND_SERVICES = {
    "worker",
    "importer",
    "enrichment",
    "payload-inventory",
    "cowrie-download-readable",
    "services-adapter",
}


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class BackendWorkersStackTest(unittest.TestCase):
    """#3592 group 4: honeypot-backend-workers as the stack backend-workers."""

    def setUp(self) -> None:
        self.stack = load("swarm/stacks/backend-workers/stack.yml")

    def test_every_worker_service_is_there(self) -> None:
        self.assertEqual(set(self.stack["services"]), BACKEND_SERVICES)

    def test_one_writer_on_the_homeserver(self) -> None:
        for name, svc in self.stack["services"].items():
            deploy = svc["deploy"]
            self.assertEqual(deploy["replicas"], 1, name)
            self.assertIn("node.labels.sensor == true", deploy["placement"]["constraints"], name)
            self.assertEqual(deploy["update_config"]["order"], "stop-first", name)
            self.assertIn(deploy["labels"]["apiary.pause"], {"never", "safe"}, name)

    def test_images_are_digest_pinned_and_shared(self) -> None:
        backend = {
            svc["image"]
            for name, svc in self.stack["services"].items()
            if name != "services-adapter"
        }
        self.assertEqual(len(backend), 1, backend)
        for svc in self.stack["services"].values():
            self.assertRegex(
                svc["image"], r"^ghcr\.io/xore-inc/honeypot-[a-z-]+@sha256:[0-9a-f]{64}$"
            )

    def test_es_over_the_overlay_with_secrets(self) -> None:
        self.assertEqual(self.stack["networks"]["es"], {"external": True, "name": "apiary-es"})
        for name in ("worker", "importer", "payload-inventory"):
            env = self.stack["services"][name]["environment"]
            self.assertEqual(env["ELASTICSEARCH_URL"], "https://elasticsearch:9200", name)
            self.assertNotIn("ELASTICSEARCH_PASSWORD", env, name)
            self.assertEqual(env["ELASTICSEARCH_PASSWORD_FILE"], "/run/secrets/es_password", name)
            # #3790: the fleet's public addresses never in git.
            self.assertNotIn("HONEYPOT_SELF_IPS", env, name)
            self.assertEqual(env["HONEYPOT_SELF_IPS_FILE"], "/run/secrets/self_ips", name)

    def test_no_network_services_stay_isolated(self) -> None:
        for name, net in (("enrichment", "isolated"), ("services-adapter", "adapter")):
            self.assertEqual(list(self.stack["services"][name]["networks"]), [net], name)
            self.assertTrue(self.stack["networks"][net]["internal"], net)
            users = [n for n, s in self.stack["services"].items() if net in s["networks"]]
            self.assertTrue(
                set(users) <= {"enrichment", "cowrie-download-readable", "services-adapter"}, users
            )

    def test_enrichment_keeps_the_deploy_runner_group(self) -> None:
        self.assertEqual(self.stack["services"]["enrichment"]["user"], "65534:977")


if __name__ == "__main__":
    unittest.main()
