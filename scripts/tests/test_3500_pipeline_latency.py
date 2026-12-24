"""#3500: the latency harness reconciles offered against indexed events."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import unittest
from pathlib import Path
from unittest import mock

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

    def test_standard_output_carries_the_events_and_nothing_else(self):
        result = {"offered": 1, "indexed": 1, "missing": 0, "duplicates": 0}

        def one_event(append, *_args):
            append('{"path": "/x"}')
            return result

        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(bench, "refuse_decoy"),
            mock.patch.object(bench, "measure", one_event),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            self.assertEqual(bench.main(["--es", "curl http://es"]), 0)
        self.assertEqual(out.getvalue(), '{"path": "/x"}\n')
        self.assertIn('"indexed": 1', err.getvalue())

    def test_the_decoy_is_refused_and_a_real_cluster_is_not(self):
        def answer(doc):
            return mock.patch.object(
                bench.subprocess, "run", return_value=mock.Mock(stdout=json.dumps(doc))
            )

        with answer({"cluster_name": "nexusai-logging-prod"}), self.assertRaises(SystemExit):
            bench.refuse_decoy(["curl", "http://es"])
        with answer({"version": {"number": "7.17.9"}}), self.assertRaises(SystemExit):
            bench.refuse_decoy(["curl", "http://es"])
        with answer({"cluster_name": "docker-cluster", "version": {"number": "9.6.0"}}):
            bench.refuse_decoy(["curl", "http://es"])


if __name__ == "__main__":
    unittest.main()
