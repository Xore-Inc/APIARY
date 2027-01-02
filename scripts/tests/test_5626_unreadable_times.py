#!/usr/bin/env python3
"""A stored time that cannot be read is reported for its own entry, and the
check goes on with the rest (#5626)."""

from __future__ import annotations

import importlib.util
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "sensor-freshness-watch.py"
spec = importlib.util.spec_from_file_location("sensor_freshness_watch_5626", SCRIPT)
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


class SnapshotTimes(unittest.TestCase):
    def test_one_bad_value_does_not_stop_the_others(self) -> None:
        got = watch.stale_snapshots(
            {
                "a-zoneless": "2026-12-02T11:59:00",
                "b-null": None,
                "c-old": "2026-12-02T01:00:00Z",
                "d-current": "2026-12-02T13:59:00+02:00",
                "sources": (NOW - timedelta(minutes=1)).isoformat(),
            },
            NOW,
        )
        self.assertEqual(len(got), 3, got)
        self.assertEqual(got[0], "page snapshot a-zoneless: no readable time")
        self.assertEqual(got[1], "page snapshot b-null: no readable time")
        self.assertIn("page snapshot c-old: last renewed", got[2])

    def test_only_text_with_an_offset_is_a_time(self) -> None:
        for bad in (None, 5, "", "soon", "2026-12-02T11:59:00"):
            with self.subTest(bad=bad):
                got = watch.stale_snapshots({"p": bad, "sources": NOW.isoformat()}, NOW)
                self.assertEqual(got, ["page snapshot p: no readable time"])


class SensorTimes(unittest.TestCase):
    def run_main(self, newest: dict, snapshots: dict) -> tuple[int, str]:
        lines: list[str] = []
        with (
            mock.patch.object(watch, "refuse_es_decoy"),
            mock.patch.object(watch, "STEADY_SENSORS", tuple(newest)),
            mock.patch.object(watch, "newest_per_sensor", return_value=newest),
            mock.patch.object(watch, "page_snapshots", return_value=snapshots),
            mock.patch.object(watch, "KIND_SOURCES", ()),
            mock.patch.object(watch, "zeek_errors", return_value=[]),
            mock.patch.object(watch, "decoy_findings", return_value=[]),
            mock.patch(
                "builtins.print", side_effect=lambda *a: lines.append(" ".join(map(str, a)))
            ),
        ):
            return watch.main(), "\n".join(lines)

    def test_a_sensor_time_without_a_zone_is_a_finding_not_a_crash(self) -> None:
        now = datetime.now(UTC)
        rc, out = self.run_main(
            {"one": "2026-12-02T11:59:00", "two": now.isoformat()},
            {"sources": now.isoformat()},
        )
        self.assertEqual(rc, 1)
        self.assertIn("one: no readable time", out)
        self.assertNotIn("two:", out)

    def test_a_recent_time_with_an_offset_alone_passes(self) -> None:
        now = datetime.now(UTC).isoformat()
        rc, out = self.run_main({"one": now}, {"sources": now})
        self.assertEqual(rc, 0, out)


if __name__ == "__main__":
    unittest.main()
