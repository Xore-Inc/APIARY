"""#3500: the latency harness reconciles offered against indexed events."""

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "pipeline-latency.py"
_spec = importlib.util.spec_from_file_location("pipeline_latency", SCRIPT)
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)


class LatencyTests(unittest.TestCase):
    def run_with(self, deliver):
        now = [1000.0]
        lines: list[str] = []

        def sleep(seconds):
            now[0] += seconds

        return bench.measure(
            lines.append,
            lambda: deliver(lines),
            "r",
            10,
            10,
            0.5,
            5,
            clock=lambda: now[0],
            sleep=sleep,
        )

    def test_all_delivered(self):
        out = self.run_with(lambda lines: [json.loads(x)["path"] for x in lines])
        self.assertEqual((out["indexed"], out["missing"], out["duplicates"]), (10, 0, 0))
        self.assertLessEqual(out["p99_s"], 0.5)

    def test_loss_and_duplicates_are_counted(self):
        def deliver(lines):
            paths = [json.loads(x)["path"] for x in lines][:8]
            return paths + paths[:1]

        out = self.run_with(deliver)
        self.assertEqual((out["indexed"], out["missing"], out["duplicates"]), (8, 2, 1))


if __name__ == "__main__":
    unittest.main()
