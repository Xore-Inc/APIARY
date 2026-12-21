"""#3592 (#3587 phase E): the standalone worker stacks match their Compose services."""

from __future__ import annotations

import unittest
from pathlib import Path

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover
    HAVE_YAML = False

ROOT = Path(__file__).resolve().parents[2]

# stack -> (Compose file, Compose service)
WORKERS = {
    "ml-worker": ("ml-worker/docker-compose.yml", "ml-worker"),
    "auth-events-worker": ("auth-events-worker/docker-compose.yml", "auth-events-worker"),
}


def load(rel: str) -> dict:
    return yaml.safe_load((ROOT / rel).read_text())


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class WorkerStacksTest(unittest.TestCase):
    def test_compose_services_are_legacy(self) -> None:
        for stack, (compose, service) in WORKERS.items():
            svc = load(compose)["services"][service]
            self.assertEqual(svc.get("profiles"), ["legacy"], stack)

    def test_pinned_to_the_homeserver_one_writer(self) -> None:
        for stack in WORKERS:
            for name, svc in load(f"swarm/stacks/{stack}/stack.yml")["services"].items():
                deploy = svc["deploy"]
                self.assertEqual(deploy["replicas"], 1, name)
                self.assertIn(
                    "node.labels.sensor == true", deploy["placement"]["constraints"], name
                )
                self.assertEqual(deploy["update_config"]["order"], "stop-first", name)

    def test_es_over_the_overlay_with_a_secret(self) -> None:
        for stack in WORKERS:
            doc = load(f"swarm/stacks/{stack}/stack.yml")
            self.assertEqual(doc["networks"]["es"], {"external": True, "name": "apiary-es"})
            for name, svc in doc["services"].items():
                env = svc["environment"]
                self.assertEqual(env["ES_HOST"], "https://elasticsearch:9200", name)
                self.assertNotIn("ES_PASSWORD", env, name)
                self.assertEqual(env["ES_PASSWORD_FILE"], "/run/secrets/es_password", name)
                self.assertTrue(svc["read_only"], name)
                self.assertEqual(svc["cap_drop"], ["ALL"], name)

    def test_same_settings_as_compose(self) -> None:
        for stack, (compose, service) in WORKERS.items():
            old = load(compose)["services"][service]["environment"]
            new = load(f"swarm/stacks/{stack}/stack.yml")["services"][service]["environment"]
            for key in (
                "POLL_INTERVAL",
                "LOG_LEVEL",
                "ML_ALERT_THRESHOLD",
                "AUTH_EVENTS_PAGE_SIZE",
            ):
                if key in old:
                    self.assertEqual(str(new[key]), str(old[key]), f"{stack} {key}")

    def test_ml_home_net_stays_out_of_git(self) -> None:
        svc = load("swarm/stacks/ml-worker/stack.yml")["services"]["ml-worker"]
        self.assertNotIn("ML_HOME_NET", svc["environment"])
        self.assertIn("/run/secrets/ml_home_net", " ".join(svc["entrypoint"]))

    def test_keycloak_is_not_joined(self) -> None:
        doc = load("swarm/stacks/auth-events-worker/stack.yml")
        for net in doc["networks"].values():
            self.assertNotIn("keycloak", str(net.get("name", "")))
        self.assertNotIn("internal", doc["networks"]["egress"])


if __name__ == "__main__":
    unittest.main()
