"""#4995: checks share jobs, but none may hide another."""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
JOBS = yaml.safe_load((ROOT / ".github/workflows/quality.yml").read_text())["jobs"]
SHARED = (
    *("scripts-and-compose", "python-checks", "repository-tests"),
    *("elasticsearch-tests", "keycloak-tests", "sensor-golden", "benchmark-corpus"),
)
SETUP = {"Set up uv", "Install Python 3.15.2 and put it on PATH"}
CHECKS = [s for job in SHARED for s in JOBS[job]["steps"] if "run" in s and s["name"] not in SETUP]


class SharedJobTests(unittest.TestCase):
    def test_every_check_runs_even_after_a_failed_one(self) -> None:
        self.assertGreater(len(CHECKS), 80)
        for step in CHECKS:
            self.assertEqual(step["if"], "${{ !cancelled() }}", step["name"])
            self.assertNotIn("continue-on-error", step)

    def test_no_check_is_listed_twice(self) -> None:
        names = [step["name"] for step in CHECKS]
        self.assertEqual(len(names), len(set(names)))


if __name__ == "__main__":
    unittest.main()
