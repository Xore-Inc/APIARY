"""#3981: the Elasticsearch role matrix covers what its consumers touch.

A role pattern that misses an index does not fail loudly: a wildcard search
just leaves the index out. So every index constant the backend declares must
match a pattern the backend role grants, and every user's roles must exist.
"""
from __future__ import annotations

import fnmatch
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = json.loads((ROOT / "ops/elasticsearch/security.json").read_text())
BUILTIN = {"superuser", "kibana_admin"}


def granted(role: str) -> list[str]:
    return [n for block in SPEC["roles"][role]["indices"] for n in block["names"]]


class EsSecurityMatrixTest(unittest.TestCase):
    def test_every_backend_index_constant_is_granted(self) -> None:
        src = ROOT / "arcane/home/honeypot-dashboard/backend-service/src"
        names = set()
        for path in src.rglob("*.rs"):
            for m in re.finditer(r'const [A-Z0-9_]*INDEX[A-Z0-9_]*: &str = "([^"]+)"', path.read_text()):
                names.add(m.group(1))
        self.assertGreater(len(names), 20)
        patterns = granted("apiary_backend")
        missing = sorted(n for n in names
                         if not any(fnmatch.fnmatchcase(n.rstrip("*") or n, p) or fnmatch.fnmatchcase(n, p)
                                    for p in patterns))
        self.assertEqual(missing, [], "add these to apiary_backend in ops/elasticsearch/security.json")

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
