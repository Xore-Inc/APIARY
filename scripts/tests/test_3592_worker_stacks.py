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


BACKEND_WORKERS = "arcane/home/honeypot-backend-workers/compose.yml"
# stack service -> Compose service of honeypot-backend-workers
BACKEND_SERVICES = {
    "worker": "backend-worker",
    "importer": "backend-worker-importer",
    "enrichment": "backend-worker-enrichment",
    "payload-inventory": "backend-worker-payload-inventory",
    "cowrie-download-readable": "cowrie-download-readable",
    "services-adapter": "services-adapter",
}


def compose_env(svc: dict) -> dict:
    out = {}
    for item in svc.get("environment", []):
        key, _, value = item.partition("=")
        out[key] = value
    return out


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class BackendWorkersStackTest(unittest.TestCase):
    """#3592 group 4: honeypot-backend-workers as the stack backend-workers."""

    def setUp(self) -> None:
        self.stack = load("swarm/stacks/backend-workers/stack.yml")
        self.compose = load(BACKEND_WORKERS)

    def test_every_compose_service_moves_and_stays_as_legacy(self) -> None:
        self.assertEqual(set(self.compose["services"]), set(BACKEND_SERVICES.values()))
        self.assertEqual(set(self.stack["services"]), set(BACKEND_SERVICES))
        for name, svc in self.compose["services"].items():
            self.assertEqual(svc.get("profiles"), ["legacy"], name)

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

    def test_same_loops_and_settings_as_compose(self) -> None:
        for new_name, old_name in BACKEND_SERVICES.items():
            old = compose_env(self.compose["services"][old_name])
            new = self.stack["services"][new_name].get("environment", {})
            for key in (
                "WORKER_LOOPS",
                "BACKEND_ROLE",
                "LISTEN_ADDR",
                "PAYLOAD_DIRS",
                "IMPORTER_STATE",
            ):
                if key in old:
                    self.assertEqual(str(new[key]), old[key], f"{new_name} {key}")
            for key in old:
                self.assertIn(
                    key,
                    set(new) | {"ELASTICSEARCH_PASSWORD", "HONEYPOT_SELF_IPS"},
                    f"{new_name} lost {key}",
                )

    def test_same_mount_targets_as_compose(self) -> None:
        for new_name, old_name in BACKEND_SERVICES.items():
            old = set()
            for m in self.compose["services"][old_name].get("volumes", []):
                old.add(m["target"] if isinstance(m, dict) else m.split(":")[1])
            new = {m["target"] for m in self.stack["services"][new_name].get("volumes", [])}
            self.assertEqual(new, old, new_name)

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
