"""Swarm phase 9 leg D (#3596): Elasticsearch as a homeserver stack.

Pins what a redeploy and a rollback rely on: a pinned digest, the homeserver pin, one stop-first replica on the reused
volume, memlock and the 120 s grace, dnsrr on the D2 overlay with the
`elasticsearch` alias, never a published port (portbridge forwards the public
9200 to 10.8.0.2).
"""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover - CI installs PyYAML
    HAVE_YAML = False


def load(rel: str) -> dict:
    return yaml.safe_load((ROOT / rel).read_text(encoding="utf-8"))


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class ElasticsearchStackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = load("swarm/stacks/elasticsearch/stack.yml")
        self.svc = self.stack["services"]["es"]
        self.deploy = self.svc["deploy"]

    def test_security_and_tls_on_http_and_transport(self) -> None:
        env = self.svc["environment"]
        # #3981 stage 3: no anonymous access.
        self.assertFalse([k for k in env if k.startswith("xpack.security.authc.anonymous")])
        self.assertEqual(env["xpack.security.enabled"], "true")
        for layer in ("http", "transport"):
            self.assertEqual(env[f"xpack.security.{layer}.ssl.enabled"], "true")
            self.assertEqual(env[f"xpack.security.{layer}.ssl.key"], "certs/node.key")
            self.assertEqual(
                env[f"xpack.security.{layer}.ssl.certificate_authorities"], "certs/ca.crt"
            )
        targets = {s["source"]: s["target"] for s in self.svc["secrets"]}
        self.assertEqual(targets["node_key"], "/usr/share/elasticsearch/config/certs/node.key")
        for name, secret in self.stack["secrets"].items():
            self.assertTrue(secret["external"], name)
            self.assertRegex(secret["name"], r"_v\d+$")
        # Never a credential in the probe; 200 (stage 1) or 401 both pass.
        probe = self.svc["healthcheck"]["test"][1]
        self.assertIn("https://localhost:9200", probe)
        self.assertNotIn("-u ", probe)

    def test_pinned_single_stop_first_replica(self) -> None:
        d = self.deploy
        self.assertEqual(d["placement"]["constraints"], ["node.hostname == supermicro"])
        self.assertIn(d["replicas"], (0, 1))
        self.assertEqual(d["endpoint_mode"], "dnsrr")
        self.assertEqual(d["update_config"]["order"], "stop-first")
        self.assertEqual(d["rollback_config"]["order"], "stop-first")
        self.assertEqual(d["rollback_config"]["failure_action"], "pause")
        self.assertEqual(d["labels"]["apiary.pause"], "never")  # honeypot-pause.sh NEVER
        self.assertIn("memory", d["resources"]["limits"])
        self.assertRegex(self.svc["image"], r"@sha256:[0-9a-f]{64}$")

    def test_memlock_and_grace(self) -> None:
        self.assertEqual(self.svc["ulimits"]["memlock"], {"soft": -1, "hard": -1})
        self.assertEqual(self.svc["cap_drop"], ["ALL"])
        self.assertEqual(self.svc["cap_add"], ["IPC_LOCK"])
        self.assertEqual(self.svc["environment"]["bootstrap.memory_lock"], "true")
        self.assertEqual(self.svc["stop_grace_period"], "120s")
        self.assertEqual(self.svc["healthcheck"]["start_period"], "300s")

    def test_reused_volume_and_binds(self) -> None:
        self.assertEqual(
            self.stack["volumes"]["data"], {"external": True, "name": "honeypot-elk_es-data"}
        )
        by_target = {v["target"]: v for v in self.svc["volumes"]}
        self.assertEqual(by_target["/usr/share/elasticsearch/data"]["source"], "data")
        self.assertTrue(by_target["/usr/share/elasticsearch/config/ingest-geoip"]["read_only"])
        self.assertEqual(
            by_target["/snapshots"]["source"], "/opt/stacks/apiary/state/elasticsearch-snapshots"
        )

    def test_d2_overlay_only_and_no_port(self) -> None:
        self.assertNotIn("ports", self.svc)
        self.assertEqual(self.svc["networks"], {"es": {"aliases": ["elasticsearch"]}})
        self.assertEqual(self.stack["networks"]["es"], {"external": True, "name": "apiary-es"})


if __name__ == "__main__":
    unittest.main()
