"""#3512: published digests are signed by a job of their own, never for a pull request."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
JOBS = yaml.safe_load((ROOT / ".github/workflows/containers.yml").read_text())["jobs"]
SIGNING = {"id-token", "attestations"}


class BuildProvenanceTest(unittest.TestCase):
    def test_only_the_attest_job_holds_signing_rights(self) -> None:
        holders = [n for n, j in JOBS.items() if SIGNING & set(j.get("permissions") or {})]
        self.assertEqual(holders, ["attest"])
        self.assertIn("github.event_name != 'pull_request'", JOBS["attest"]["if"])
        self.assertRegex(JOBS["attest"]["uses"], r"/reuse-attest\.yml@[0-9a-f]{40}$")

    def test_every_published_digest_reaches_it(self) -> None:
        uploads = [
            s
            for s in JOBS["build"]["steps"]
            if re.match("actions/upload-artifact@", s.get("uses", ""))
        ]
        attest = [s for s in uploads if s["with"]["name"].startswith("attest-")]
        self.assertEqual([s["if"] for s in attest], ["github.event_name != 'pull_request'"])

    def test_a_failed_attestation_fails_the_gate_and_is_not_published(self) -> None:
        for name in ("containers-gate", "digest-manifest"):
            self.assertIn("attest", JOBS[name]["needs"], name)


if __name__ == "__main__":
    unittest.main()
