"""#5000: a dashboard page snapshot that stops being renewed fails the watch."""

import importlib.util
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "sensor-freshness-watch.py"
_spec = importlib.util.spec_from_file_location("sensor_freshness_watch", SCRIPT)
watch = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(watch)

NOW = datetime(2026, 12, 22, 2, 0, tzinfo=UTC)


def test_only_a_snapshot_past_the_limit_is_a_finding():
    made = {
        "sources": "2026-12-19T14:20:39.513Z",
        "filter-values": "2026-12-22T01:31:00Z",
        "broken": "",
    }
    found = watch.stale_snapshots(made, NOW)
    assert [line.split(":")[0] for line in found] == [
        "page snapshot broken",
        "page snapshot sources",
    ]
    assert "(3579 min ago)" in found[1]


def test_an_empty_index_is_a_finding():
    assert watch.stale_snapshots({}, NOW)


def test_the_watch_fails_on_an_old_snapshot_alone():
    fresh = datetime.now(UTC).isoformat()
    with (
        mock.patch.object(watch, "refuse_es_decoy"),
        mock.patch.object(
            watch, "newest_per_sensor", return_value=dict.fromkeys(watch.STEADY_SENSORS, fresh)
        ),
        mock.patch.object(watch, "page_snapshots", return_value={"sources": fresh}) as pages,
        mock.patch.object(watch, "kind_hours", return_value={("zeek", "conn"): [0]}),
        mock.patch.object(watch, "zeek_errors", return_value=[]),
    ):
        assert watch.main() == 0
        pages.return_value = {"sources": "2026-12-19T14:20:39Z"}
        assert watch.main() == 1
