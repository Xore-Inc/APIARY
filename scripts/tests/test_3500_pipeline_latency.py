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

ARGS = ["--es", "curl http://es", "--cluster", "throwaway-test"]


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
            mock.patch.object(bench, "check_cluster"),
            mock.patch.object(bench, "search", return_value=[]),
            mock.patch.object(bench, "measure", one_event),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            self.assertEqual(bench.main(ARGS), 0)
        self.assertEqual(out.getvalue(), '{"path": "/x"}\n')
        self.assertIn('"indexed": 1', err.getvalue())

    def test_events_carry_the_probe_mark_and_cleanup_asks_for_it(self):
        self.assertIs(json.loads(bench.event("r", 0, 0))["internal_probe"], True)
        self.assertIn(
            {"term": {"honeypot.internal_probe": True}}, bench.query("r")["bool"]["filter"]
        )

    def refused(self, banner, search_answer=None):
        """Run main against these answers; it must stop without writing a line."""
        answers = [banner, search_answer or {"hits": {"hits": []}}]
        run = mock.patch.object(
            bench.subprocess,
            "run",
            side_effect=[mock.Mock(stdout=json.dumps(doc)) for doc in answers],
        )
        out = io.StringIO()
        with run, contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as stop:
            bench.main(ARGS)
        self.assertEqual(out.getvalue(), "")
        return str(stop.exception)

    def test_nothing_is_written_to_a_cluster_that_was_not_named(self):
        self.assertIn("decoy", self.refused({"cluster_name": "nexusai-logging-prod"}))
        self.assertIn("decoy", self.refused({"version": {"number": "7.17.9"}}))
        self.assertIn("--cluster", self.refused({"cluster_name": "elasticsearch"}))
        self.assertIn("--cluster", self.refused({"error": {"type": "security_exception"}}))

    def test_nothing_is_written_when_the_search_does_not_work(self):
        message = self.refused(
            {"cluster_name": "throwaway-test"}, {"error": {"type": "security_exception"}}
        )
        self.assertIn("search failed", message)


if __name__ == "__main__":
    unittest.main()
