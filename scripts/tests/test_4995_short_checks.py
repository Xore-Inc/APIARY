"""#4995: the short checks share jobs, but none may hide another or go ungated."""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
JOBS = yaml.safe_load((ROOT / ".github/workflows/quality.yml").read_text())["jobs"]
GROUPS = {name: job for name, job in JOBS.items() if name.startswith("short-checks-")}
MATRIX = JOBS["scripts-and-compose"]["strategy"]["matrix"]["include"]


class ShortCheckTests(unittest.TestCase):
    def checks(self) -> list[dict]:
        setup = {"Set up uv", "Install Python 3.15.2 and put it on PATH"}
        return [
            step
            for job in GROUPS.values()
            for step in job["steps"]
            if "run" in step and step["name"] not in setup
        ]

    def test_every_check_runs_even_after_a_failed_one(self) -> None:
        self.assertGreater(len(self.checks()), 50)
        for step in self.checks():
            self.assertEqual(step["if"], "${{ !cancelled() }}", step["name"])
            self.assertNotIn("continue-on-error", step)

    def test_no_check_is_listed_twice(self) -> None:
        names = [step["name"] for step in self.checks()] + [row["name"] for row in MATRIX]
        self.assertEqual(len(names), len(set(names)))

    def test_every_group_is_gated(self) -> None:
        gate = JOBS["scripts-and-compose-complete"]
        self.assertEqual(set(gate["needs"]), {"scripts-and-compose", *GROUPS})
        [fail] = [s for s in gate["steps"] if s.get("name") == "Fail if any check failed"]
        for job in gate["needs"]:
            self.assertIn(f"needs.{job}.result != 'success'", fail["if"])


if __name__ == "__main__":
    unittest.main()
