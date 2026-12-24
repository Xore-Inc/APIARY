"""#3981: the Elasticsearch role matrix covers what its consumers touch.

A role pattern that misses an index does not fail loudly: a wildcard search
just leaves the index out. So every index constant the backend declares must
match a pattern the backend role grants, and every user's roles must exist.
"""

from __future__ import annotations

import fnmatch
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ops/swarm"))
import module_pins  # noqa: E402

SPEC = json.loads((ROOT / "ops/elasticsearch/security.json").read_text())
BUILTIN = {"superuser", "kibana_admin"}


def granted(role: str) -> list[str]:
    return [n for block in SPEC["roles"][role]["indices"] for n in block["names"]]


class EsSecurityMatrixTest(unittest.TestCase):
    def test_every_backend_index_constant_is_granted(self) -> None:
        commit = module_pins.lock(ROOT)["apiary-backend"]["commit"]
        source = module_pins.files("apiary-backend", commit, "backend-service/src")
        names = set()
        for path, text in source.items():
            if not path.endswith(".rs"):
                continue
            for m in re.finditer(r'const [A-Z0-9_]*INDEX[A-Z0-9_]*: &str = "([^"]+)"', text):
                names.add(m.group(1))
        self.assertGreater(len(names), 20)
        patterns = granted("apiary_backend")
        missing = sorted(
            n
            for n in names
            if not any(
                fnmatch.fnmatchcase(n.rstrip("*") or n, p) or fnmatch.fnmatchcase(n, p)
                for p in patterns
            )
        )
        self.assertEqual(
            missing, [], "add these to apiary_backend in ops/elasticsearch/security.json"
        )

    def test_every_user_role_exists_and_no_password_is_stored(self) -> None:
        for user, entry in SPEC["users"].items():
            for role in entry["roles"]:
                self.assertTrue(role in SPEC["roles"] or role in BUILTIN, f"{user}: {role}")
            self.assertNotIn("password", entry)
        self.assertNotIn("password", json.dumps(SPEC["roles"]))

    def test_only_the_break_glass_user_is_superuser(self) -> None:
        supers = [u for u, e in SPEC["users"].items() if "superuser" in e["roles"]]
        self.assertEqual(supers, ["apiary-admin"])

    def test_filebeat_covers_every_output_index(self) -> None:
        text = (ROOT / "arcane/home/honeypot-elk/analysis/filebeat.yml").read_text()
        prefixes = {m.group(1).split("%{")[0] for m in re.finditer(r'index: "([^"]+)"', text)}
        patterns = granted("apiary_filebeat")
        for prefix in prefixes:
            probe = prefix if not prefix.endswith("-") else prefix + "x"
            self.assertTrue(any(fnmatch.fnmatchcase(probe, p) for p in patterns), prefix)


if __name__ == "__main__":
    unittest.main()


class WorkerClientsCarryCredentialsTest(unittest.TestCase):
    """Every Elasticsearch client a Python worker builds sends its own
    credential: the llm-worker's startup probe once did not, and with the
    worker on https it failed certificate verification and looped."""

    def test_every_client_construction_passes_es_auth_kwargs(self) -> None:
        for rel in ("llm-worker/worker.py", "ml-worker/worker.py", "auth-events-worker/worker.py"):
            text = (ROOT / rel).read_text()
            calls = re.findall(r"Elasticsearch\([^\n]*", text)
            self.assertTrue(calls, rel)
            for call in calls:
                self.assertIn("**es_auth_kwargs()", call, f"{rel}: {call}")


class CaMountedWhereItIsNamedTest(unittest.TestCase):
    """A consumer that names the CA must mount it: Arkime once had
    caTrustFile without the mount and its viewer could not start."""

    def test_every_service_naming_the_ca_mounts_the_ca_directory(self) -> None:
        import yaml

        for path in sorted((ROOT / "arcane/home").glob("*/compose.yml")):
            doc = yaml.safe_load(path.read_text())
            for name, svc in (doc.get("services") or {}).items():
                env = svc.get("environment") or []
                env_text = (
                    " ".join(env)
                    if isinstance(env, list)
                    else " ".join(f"{k}={v}" for k, v in env.items())
                )
                if "es-ca" not in env_text and "APIARY_ES_CA_CERT" not in env_text:
                    continue
                mounts = " ".join(
                    v if isinstance(v, str) else str(v.get("source"))
                    for v in svc.get("volumes") or []
                )
                self.assertIn("/etc/apiary/es-ca", mounts, f"{path.parent.name}/{name}")
