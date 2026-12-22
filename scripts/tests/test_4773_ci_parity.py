"""#4773: PR-versus-main job comparison against a fake gh."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "ci-parity.py"
_spec = importlib.util.spec_from_file_location("ci_parity", SCRIPT)
parity = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(parity)


def job(name, conclusion="success", labels=("ubuntu-latest",)):
    return {"name": name, "conclusion": conclusion, "labels": list(labels)}


class ParityTests(unittest.TestCase):
    def test_names_match_across_runner_suffix_and_skips_do_not_count(self):
        def pages(path):
            if "head_sha=" in path:
                return [{"workflow_runs": [{"id": 2, "name": "Q"}, {"id": 1, "name": "Q"}]}]
            run = path.split("/runs/")[1].split("/")[0]
            first = [job("unit (GitHub-hosted)"), job("skipped", "skipped")]
            again = [job("unit", labels=("self-hosted", "linux"))]
            return [{"jobs": first if run == "1" else again}]

        self.assertEqual(parity.jobs("o/r", "abc", "push", pages), {("Q", "unit"): "self-hosted"})

    def test_compare_lists_both_sides_and_moved_jobs(self):
        pr = {("Q", "a"): "hosted", ("Q", "b"): "hosted"}
        main = {("Q", "b"): "self-hosted", ("C", "publish"): "hosted"}
        out = "\n".join(parity.compare(pr, main))
        self.assertIn("## Only on the pull request (1)\n- Q: a", out)
        self.assertIn("## Only on main (1)\n- C: publish", out)
        self.assertIn("- Q: b: hosted -> self-hosted", out)


if __name__ == "__main__":
    unittest.main()
