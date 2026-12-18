"""Tests for the recorded replay (#4338 addendum 2): a finished run's feed read
to the end of its files, ordered by time and bounded; every kept connection's
stream as its own file; the stats log; and the MaxMind DB reader. Real files,
no mocks."""

import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_workspace import (  # noqa: E402
    GUEST,
    SERVER,
    Pcap,
    dns_query,
    eth,
    http_exchange,
    ipv4,
    live_feed,
    load,
    udp,
)

geo_mmdb = load("geo_mmdb")


def finished_run(tmp: Path) -> dict:
    pcap = Pcap(tmp / "guest.pcap")
    pcap.add(eth(ipv4(GUEST, SERVER, 17, udp(5353, 53, dns_query("evil.example")))))
    pcap.add(
        eth(
            ipv4(
                SERVER,
                GUEST,
                17,
                udp(53, 5353, dns_query("evil.example", response=True, answer="198.18.0.1")),
            )
        )
    )
    http_exchange(pcap)
    pcap.close()
    (tmp / "actions.jsonl").write_text(
        json.dumps(
            {
                "seq": 1,
                "t": 1_700_000_000.5,
                "actor": "alice",
                "by": "analyst",
                "action": "take",
                "detail": {},
            }
        )
        + "\n"
    )
    (tmp / "stats.jsonl").write_text(
        "\n".join(
            json.dumps(
                {"t": 1_700_000_000 + i, "cpu_pct": 10.0 * i, "rss_kib": 1000 + i, "evil": "x"}
            )
            for i in range(3)
        )
        + "\nnot json\n"
    )
    return {
        "version": 1,
        "route": "windows-sandbox",
        "run_id": "run_" + "a" * 16,
        "job": "windows-x",
        "published_at": 1_700_000_000,
        "feeds": {
            "pcap": str(tmp / "guest.pcap"),
            "actions": str(tmp / "actions.jsonl"),
            "stats_log": str(tmp / "stats.jsonl"),
            "guest_net": GUEST,
            "stats_domain": "never-read",
        },
    }


class RecordedFeed(unittest.TestCase):
    def test_feed_is_ordered_complete_and_ends(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            facts = live_feed.record_feed(finished_run(tmp), tmp / "feed.jsonl")
            lines = [json.loads(line) for line in (tmp / "feed.jsonl").read_text().splitlines()]
            self.assertEqual(lines[0]["k"], "hello")
            self.assertTrue(lines[0]["recorded"])
            self.assertTrue(lines[0]["sources"]["stats"]["live"])
            self.assertEqual(lines[-1]["k"], "end")
            kinds = {line["k"] for line in lines}
            self.assertTrue({"dns", "conn", "http", "http_response", "action", "stats"} <= kinds)
            times = [live_feed._event_time(e) for e in lines[1:-1]]
            self.assertEqual(times, sorted(times))
            stats = [e for e in lines if e["k"] == "stats"]
            self.assertEqual([s["cpu_pct"] for s in stats], [0.0, 10.0, 20.0])
            self.assertNotIn("evil", stats[0])
            self.assertFalse(facts["capped"])
            self.assertEqual(facts["events"], len(lines) - 2)

    def test_sysmon_events_are_merged_by_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            extra = [
                {
                    "k": "proc",
                    "t": 1_700_000_000.02,
                    "pid": 7,
                    "name": "cmd.exe",
                    "source": "sysmon",
                },
                {"k": "bogus", "t": 1},
            ]
            live_feed.record_feed(finished_run(tmp), tmp / "feed.jsonl", extra=extra)
            lines = [json.loads(line) for line in (tmp / "feed.jsonl").read_text().splitlines()]
            self.assertTrue(lines[0]["sources"]["processes"]["live"])
            self.assertEqual([e["pid"] for e in lines if e["k"] == "proc"], [7])
            self.assertFalse(any(e["k"] == "bogus" for e in lines))

    def test_feed_is_cut_at_its_cap_and_says_so(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            facts = live_feed.record_feed(finished_run(tmp), tmp / "feed.jsonl", cap_bytes=4096)
            self.assertTrue(facts["capped"])
            text = (tmp / "feed.jsonl").read_text()
            self.assertLessEqual(len(text), 4096)
            self.assertIn("cut at 4096 bytes", text.splitlines()[-1])

    def test_symlinked_output_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "feed.jsonl").symlink_to(tmp / "elsewhere")
            with self.assertRaises(OSError):
                live_feed.record_feed(finished_run(tmp), tmp / "feed.jsonl")

    def test_streams_one_file_per_connection_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            state = finished_run(tmp)
            out = tmp / "out"
            out.mkdir()
            facts = live_feed.dump_streams(Path(state["feeds"]["pcap"]), out, "windows-x", GUEST)
            files = sorted(out.glob("windows-x.stream-tcp-*.jsonl"))
            self.assertEqual((facts["files"], len(files)), (1, 1))
            stream = json.loads(files[0].read_text())
            self.assertEqual([m["dir"] for m in stream["messages"]], ["out", "in"])
            none = live_feed.dump_streams(
                Path(state["feeds"]["pcap"]), out, "windows-y", GUEST, max_conns=0
            )
            self.assertEqual(none["files"], 0)
            self.assertEqual(
                live_feed.dump_streams(Path(state["feeds"]["pcap"]), out, "../x", GUEST)["files"], 0
            )

    def test_stats_logger_writes_until_stopped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "stats.jsonl"
            stop = threading.Event()
            calls = []

            def reader(domain):
                calls.append(domain)
                if len(calls) >= 3:
                    stop.set()
                return {
                    "cpu.time": str(len(calls) * 10**9),
                    "vcpu.current": "1",
                    "balloon.rss": "2048",
                }

            live_feed.stats_logger("dom", path, stop, every=0.01, reader=reader)
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual(len(rows), 3)
            self.assertEqual(rows[0]["rss_kib"], 2048)
            self.assertNotIn("k", rows[0])


def mmdb(path: Path) -> None:
    """A one-network MaxMind DB (record size 24, IPv4 tree): 1.2.3.0/24 -> {"country": {"iso_code": "DE"}}."""
    depth = 24
    node_count = depth
    nodes = b""
    prefix = (1 << 16) | (2 << 8) | 3
    data_ptr = node_count + 16  # the first data record
    for i in range(depth):
        bit = (prefix >> (depth - 1 - i)) & 1
        nxt = data_ptr if i == depth - 1 else i + 1
        left, right = (nxt, node_count) if bit == 0 else (node_count, nxt)
        nodes += left.to_bytes(3, "big") + right.to_bytes(3, "big")

    def s(text):
        raw = text.encode()
        return bytes([0x40 | len(raw)]) + raw

    def m(n):
        return bytes([0xE0 | n])

    data = m(1) + s("country") + m(1) + s("iso_code") + s("DE")
    meta = (
        m(4)
        + s("node_count")
        + bytes([0xC1])
        + bytes([node_count])
        + s("record_size")
        + bytes([0xC1, 24])
        + s("ip_version")
        + bytes([0xA1, 4])
        + s("database_type")
        + s("Test")
    )
    path.write_bytes(nodes + b"\0" * 16 + data + geo_mmdb.META_MARKER + meta)


class MaxMind(unittest.TestCase):
    def test_country_of_an_address(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "c.mmdb"
            mmdb(path)
            reader = geo_mmdb.Reader(path)
            self.assertEqual(reader.country("1.2.3.4"), "DE")
            self.assertEqual(reader.country("1.2.4.4"), "")
            self.assertEqual(reader.country("not an ip"), "")
            self.assertEqual(reader.country("::1"), "")

    def test_a_file_that_is_not_a_database_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.mmdb"
            path.write_bytes(b"\0" * 1024)
            with self.assertRaises(ValueError):
                geo_mmdb.Reader(path)
            self.assertIsNone(geo_mmdb.open_default([str(path), str(Path(tmp) / "missing")]))


if __name__ == "__main__":
    unittest.main()
