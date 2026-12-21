"""#3592 (#3587 phase E): the standalone worker stacks match their Compose services."""

from __future__ import annotations

import re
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
    "llm-worker": ("llm-worker/docker-compose.yml", "llm-worker"),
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
                    # A `${VAR:-default}` in Compose compares by its default.
                    want = re.sub(r"^\$\{[A-Z_]+:-(.*)\}$", r"\1", str(old[key]))
                    self.assertEqual(str(new[key]), want, f"{stack} {key}")

    def test_ml_home_net_stays_out_of_git(self) -> None:
        svc = load("swarm/stacks/ml-worker/stack.yml")["services"]["ml-worker"]
        self.assertNotIn("ML_HOME_NET", svc["environment"])
        self.assertIn("/run/secrets/ml_home_net", " ".join(svc["entrypoint"]))

    def test_llm_worker_stays_in_captured_data_mode(self) -> None:
        live = load("llm-worker/docker-compose.captured-data.yml")["services"]["llm-worker"]
        svc = load("swarm/stacks/llm-worker/stack.yml")["services"]["llm-worker"]
        env = svc["environment"]
        self.assertEqual(env["LLM_DRY_RUN"], "false")
        self.assertEqual(env["LLM_ALLOW_CAPTURED_DATA"], "true")
        self.assertEqual(env["OLLAMA_URL"], live["environment"]["OLLAMA_URL"])
        self.assertEqual(
            env["LLM_EXPECTED_MODEL_DIGEST"], live["environment"]["LLM_EXPECTED_MODEL_DIGEST"]
        )
        self.assertEqual(env["LLM_PAYLOAD_ROOTS"], live["environment"]["LLM_PAYLOAD_ROOTS"])
        self.assertEqual(svc["networks"], ["es", "ollama"])
        mounts = {m["target"]: m for m in svc["volumes"]}
        for target in ("/payloads/cowrie", "/payloads/scripts"):
            self.assertTrue(mounts[target]["read_only"], target)

    def test_keycloak_is_not_joined(self) -> None:
        doc = load("swarm/stacks/auth-events-worker/stack.yml")
        for net in doc["networks"].values():
            self.assertNotIn("keycloak", str(net.get("name", "")))
        self.assertNotIn("internal", doc["networks"]["egress"])


if __name__ == "__main__":
    unittest.main()
