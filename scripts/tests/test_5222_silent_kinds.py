"""#5222: a log that stops while its sensor keeps writing fails the watch."""

import importlib.util
import json
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "sensor_freshness_watch", REPO / "scripts/sensor-freshness-watch.py"
)
watch = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(watch)


def hour(*when) -> int:
    return int(datetime(*when, tzinfo=UTC).timestamp()) // 3600


# The gap of #5222: the last events came with the rotation of 2026-12-20 22:00 UTC.
STOPPED = hour(2026, 12, 20, 22)
HOURLY = list(range(STOPPED - 20 * 24, STOPPED + 1))


def test_an_hourly_log_is_missed_within_hours():
    hours = {("zeek", "dns"): HOURLY}
    assert watch.silent_kinds(hours, datetime(2026, 12, 21, 2, 30, tzinfo=UTC)) == ([], 1)
    found, _ = watch.silent_kinds(hours, datetime(2026, 12, 21, 3, 0, tzinfo=UTC))
    assert found == [
        "zeek dns: no event for 4 h, its limit is 4 h (last in the hour of 2026-12-20 22:00Z)"
    ]


def test_a_log_with_natural_pauses_gets_their_length_as_its_limit():
    # one hour of events every six hours: five quiet hours are normal
    assert watch.kind_limit(HOURLY[::6]) == watch.KIND_GAP_FACTOR * 6


def test_a_rare_log_is_not_judged():
    assert watch.kind_limit(HOURLY[::24]) is None


def test_an_outage_that_is_over_does_not_raise_the_limit():
    after = list(range(STOPPED + 76, STOPPED + 100))
    assert watch.kind_limit(HOURLY + after) == watch.KIND_MIN_SILENCE_H


def test_zeek_s_own_writer_messages_are_findings():
    def doc(stamp, message):
        return {"@timestamp": stamp, "event": {"sensor": "zeek"}, "zeek": {"message": message}}

    found = watch.dead_writers(
        [
            doc("2026-12-20T22:00:23Z", "dns/Log::WRITER_ASCII: terminating thread"),
            doc("2026-12-20T21:00:00Z", "dns/Log::WRITER_ASCII: terminating thread"),
            doc("2026-12-20T22:00:23Z", "ssh/Log::WRITER_ASCII: failed to rename ssh.log to x"),
            doc("2026-12-20T22:00:23Z", "received termination signal"),
        ]
    )
    assert [line.split(": ", 1)[1] for line in found] == [
        "dns/Log::WRITER_ASCII: terminating thread",
        "ssh/Log::WRITER_ASCII: failed to rename ssh.log to x",
    ]


def test_every_page_of_the_history_is_read():
    def page(hours_ms, after):
        buckets = [{"key": {"sensor": "zeek", "kind": "dns", "hour": h}} for h in hours_ms]
        return {
            "aggregations": {"k": {"buckets": buckets} | ({"after_key": after} if after else {})}
        }

    answers = [page([7_200_000], {"hour": 1}), page([3_600_000], None)]
    with mock.patch.object(watch, "es_search", side_effect=answers) as search:
        assert watch.kind_hours("zeek-v1-*", "event.category") == {("zeek", "dns"): [1, 2]}
    assert search.call_count == 2


def test_the_watch_fails_on_a_stopped_log_alone(capsys):
    now = datetime.now(UTC)
    fresh = now.isoformat()
    end = int(now.timestamp()) // 3600 - 9
    with (
        mock.patch.object(watch, "refuse_es_decoy"),
        mock.patch.object(
            watch, "newest_per_sensor", return_value=dict.fromkeys(watch.STEADY_SENSORS, fresh)
        ),
        mock.patch.object(watch, "page_snapshots", return_value={"sources": fresh}),
        mock.patch.object(watch, "zeek_errors", return_value=[]),
        mock.patch.object(
            watch, "kind_hours", return_value={("zeek", "dns"): list(range(end - 100, end))}
        ),
    ):
        assert watch.main() == 1
    assert "zeek dns: no event for" in capsys.readouterr().out


def test_the_watch_s_user_may_read_every_index_it_judges():
    role = json.loads((REPO / "ops/elasticsearch/security.json").read_text())["roles"][
        "apiary_freshness"
    ]
    granted = {name for entry in role["indices"] for name in entry["names"]}
    for patterns, _ in watch.KIND_SOURCES:
        assert set(patterns.split(",")) <= granted
