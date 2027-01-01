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
    def run_with(self, deliver, final=None):
        now = [1000.0]
        lines: list[str] = []

        def sleep(seconds):
            now[0] += seconds

        return bench.measure(
            lines.append,
            lambda: deliver(lines),
            lambda: (final or deliver)(lines),
            "r",
            10,
            10,
            0.5,
            5,
            30,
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

    def test_a_copy_after_the_first_sight_is_counted_and_keeps_the_delay(self):
        def once(lines):
            return [json.loads(x)["path"] for x in lines]

        plain = self.run_with(once)
        replayed = self.run_with(once, lambda lines: once(lines) + once(lines)[1:2])
        self.assertEqual((replayed["missing"], replayed["duplicates"]), (0, 1))
        self.assertEqual(replayed["p99_s"], plain["p99_s"])

    def test_equal_totals_do_not_hide_a_loss_and_a_copy(self):
        def swapped(lines):
            paths = [json.loads(x)["path"] for x in lines]
            return [paths[0], *paths[:-1]]

        out = self.run_with(swapped)
        self.assertEqual((out["indexed"], out["missing"], out["duplicates"]), (9, 1, 1))

    def test_late_and_unexpected_events_are_named(self):
        def polled(lines):
            return [json.loads(x)["path"] for x in lines][:9]

        out = self.run_with(
            polled, lambda lines: [json.loads(x)["path"] for x in lines] + ["/__latency/r/99"]
        )
        self.assertEqual((out["missing"], out["late"], out["unexpected"]), (0, 1, 1))

    def pages(self, *answers):
        """final_view against these answers; the requests it made."""
        asked = []

        def call(_es, path, body=None, method="POST"):
            asked.append((method, path.split("?")[0], json.loads(json.dumps(body))))
            if path.endswith("_pit?keep_alive=2m"):
                return {"id": "pit-1"}
            return {} if method == "DELETE" else answers[len(asked) - 2]

        with mock.patch.object(bench, "call", call):
            try:
                return bench.final_view(["curl"], "r"), asked
            except SystemExit as stop:
                return str(stop), asked

    @staticmethod
    def page(paths, total, **more):
        hits = [{"_source": {"honeypot": {"path": p}}, "sort": [p]} for p in paths]
        return {"hits": {"total": {"value": total}, "hits": hits}, **more}

    def test_the_final_view_reads_every_page_and_closes_it(self):
        paths, asked = self.pages(self.page("ab", 3), self.page("b", 3), self.page("", 3))
        self.assertEqual(paths, ["a", "b", "b"])
        self.assertEqual(
            [body.get("search_after") for _, _, body in asked[1:4]], [None, ["b"], ["b"]]
        )
        self.assertEqual(asked[-1], ("DELETE", "/_pit", {"id": "pit-1"}))

    def test_a_partial_or_short_final_view_is_no_result(self):
        for answers in (
            [self.page("a", 1, _shards={"failed": 1})],
            [self.page("a", 1, timed_out=True)],
            [self.page("a", 2), self.page("", 2)],
        ):
            message, asked = self.pages(*answers)
            self.assertIn("search failed", message)
            self.assertEqual(asked[-1][0], "DELETE")

    def test_standard_output_carries_the_events_and_nothing_else(self):
        result = {"offered": 1, "indexed": 1, "missing": 0, "duplicates": 0, "unexpected": 0}

        def one_event(append, *_args):
            append('{"path": "/x"}')
            return result

        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(bench, "check_cluster"),
            mock.patch.object(bench, "search", return_value=[]),
            mock.patch.object(bench, "final_view", return_value=[]),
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
