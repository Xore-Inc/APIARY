"""#3592 (#3587 phase E): settings the worker stacks must keep."""

from __future__ import annotations

import sys
import types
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

# stack -> (Compose file, Compose service)


def load(rel: str) -> dict:
    return yaml.safe_load((ROOT / rel).read_text())


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class WorkerStacksTest(unittest.TestCase):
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

    def test_ml_home_net_stays_out_of_git(self) -> None:
        svc = load("swarm/stacks/ml-worker/stack.yml")["services"]["ml-worker"]
        self.assertNotIn("ML_HOME_NET", svc["environment"])
        self.assertIn("/run/secrets/ml_home_net", " ".join(svc["entrypoint"]))

    def test_llm_worker_stays_in_captured_data_mode(self) -> None:
        svc = load("swarm/stacks/llm-worker/stack.yml")["services"]["llm-worker"]
        env = svc["environment"]
        self.assertEqual(env["LLM_DRY_RUN"], "false")
        self.assertEqual(env["LLM_ALLOW_CAPTURED_DATA"], "true")
        self.assertRegex(env["LLM_EXPECTED_MODEL_DIGEST"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            env["LLM_PAYLOAD_ROOTS"], "/payloads/cowrie:/payloads/scripts/script-payloads"
        )
        self.assertEqual(svc["networks"], ["es", "ollama"])
        mounts = {m["target"]: m for m in svc["volumes"]}
        for target in ("/payloads/cowrie", "/payloads/scripts"):
            self.assertTrue(mounts[target]["read_only"], target)

    def test_the_poller_joins_keycloaks_front_network_only(self) -> None:
        """The poller joins the existing overlay from its own side, so Keycloak
        is not updated. The database network stays Keycloak's alone."""
        doc = load("swarm/stacks/auth-events-worker/stack.yml")
        keycloak = load("swarm/stacks/keycloak/stack.yml")
        self.assertEqual(doc["networks"]["keycloak"], {"external": True, "name": "keycloak_egress"})
        self.assertIn("egress", keycloak["services"]["keycloak"]["networks"])
        self.assertNotIn("egress", keycloak["services"]["postgres"]["networks"])
        env = doc["services"]["auth-events-worker"]["environment"]
        self.assertEqual(env["KEYCLOAK_ISSUER_URL"], "http://keycloak:8080/realms/apiary")


WORKERS = ("ml-worker", "auth-events-worker", "llm-worker")


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class ServicesAdapterTest(unittest.TestCase):
    def test_every_service_it_may_name_is_declared_by_a_stack(self) -> None:
        """The adapter is in apiary-backend, the stacks are in several repositories."""
        commit = module_pins.lock(ROOT)["apiary-backend"]["commit"]
        code = module_pins.show("apiary-backend", commit, "services-adapter/services-adapter.py")
        adapter = types.ModuleType("services_adapter")
        exec(compile(code, "services-adapter.py", "exec"), adapter.__dict__)
        self.assertGreater(len(adapter.SWARM_SERVICES), 5)
        for service in adapter.SWARM_SERVICES.values():
            stack, _, key = service.partition("_")
            text = module_pins.stack_text(ROOT, stack)
            self.assertIn(f"\n  {key}:\n", text or "", f"{stack} does not declare {key}")


if __name__ == "__main__":
    unittest.main()
