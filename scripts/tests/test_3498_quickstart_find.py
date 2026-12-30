"""#3498: `quickstart.py find --wait` passes only on exactly the expected event."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "quickstart.py"
_spec = importlib.util.spec_from_file_location("quickstart", SCRIPT)
quickstart = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(quickstart)


def event(ident="qs-1", sensor="http-honeypot", ip="192.0.2.5"):
    return {"source": {"ip": ip}, "honeypot": {"sensor": sensor, "query": f"id={ident}"}}


def answer(*events, **more):
    hits = [{"_source": e} for e in events]
    return json.dumps({"hits": {"total": {"value": len(hits)}, "hits": hits}, **more})


class FindTests(unittest.TestCase):
    def find(self, *answers, args=("--wait", "10")):
        """Run `find qs-1` against these answers: (exit message or None, searches made)."""
        now = [0.0]

        def sleep(seconds):
            now[0] += seconds

        run = mock.Mock(side_effect=[mock.Mock(stdout=a) for a in answers])
        with (
            mock.patch.object(quickstart.subprocess, "run", run),
            mock.patch.object(quickstart.time, "monotonic", lambda: now[0]),
            mock.patch.object(quickstart.time, "sleep", sleep),
            mock.patch.object(quickstart.sys, "argv", ["quickstart.py", "find", "qs-1", *args]),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            try:
                quickstart.main()
            except SystemExit as stop:
                return stop.code, run.call_count
        return None, run.call_count

    def test_waits_for_the_one_event(self):
        self.assertEqual(self.find(answer(), answer(), answer(event())), (None, 3))
        dotted = {
            "source.ip": "192.0.2.5",
            "honeypot.sensor": "http-honeypot",
            "honeypot.query": "id=qs-1",
        }
        self.assertEqual(self.find(answer(dotted)), (None, 1))

    def test_no_event_until_the_deadline_fails(self):
        message, searches = self.find(*[answer()] * 6)
        self.assertIn("no event", message)
        self.assertEqual(searches, 6)

    def test_another_event_is_not_the_expected_one(self):
        for wrong, name in (
            (event(ident="qs-0"), "honeypot.query"),
            (event(sensor="multipot"), "honeypot.sensor"),
            (event(ip="172.18.0.1"), "source.ip"),
            ({}, "honeypot.query"),
        ):
            message, _ = self.find(answer(wrong))
            self.assertIn(f"{name} is", message)
        self.assertIn("2 events", self.find(answer(event(), event()))[0])

    def test_a_failed_or_partial_search_is_not_retried_as_no_event(self):
        for bad in (
            "<html>",
            json.dumps({"error": {"type": "security_exception"}, "status": 401}),
            answer(event(), timed_out=True),
            answer(event(), _shards={"failed": 1}),
        ):
            message, searches = self.find(bad)
            self.assertIn("the search", message)
            self.assertEqual(searches, 1)

    def test_without_wait_it_only_shows_the_answer(self):
        self.assertEqual(self.find(answer(), args=()), (None, 1))


if __name__ == "__main__":
    unittest.main()
