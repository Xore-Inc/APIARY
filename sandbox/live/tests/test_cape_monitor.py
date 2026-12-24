"""Tests for the CAPE task's live behaviour feed (#4370): the bounded BSON
reader, capemon messages to feed events, files.json, the clock offset, and the
feed and control wiring. The BSON is written by a small encoder here in the
shape capemon writes (an info message per API, then the calls), with the
argument names of a real CAPE task's logs."""

import json
import os
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import cape_monitor  # noqa: E402
import live_control  # noqa: E402
import live_feed  # noqa: E402

# The host's country database is a live path: these tests run without one (#4172).
live_feed._GEO[:] = [None]


def _element(name: str, value) -> bytes:
    key = name.encode() + b"\0"
    if isinstance(value, bool):
        return b"\x08" + key + (b"\x01" if value else b"\x00")
    if isinstance(value, int):
        return (
            b"\x10" + key + struct.pack("<i", value)
            if -(2**31) <= value < 2**31
            else b"\x12" + key + struct.pack("<q", value)
        )
    if isinstance(value, str):
        raw = value.encode() + b"\0"
        return b"\x02" + key + struct.pack("<i", len(raw)) + raw
    if isinstance(value, bytes):
        return b"\x05" + key + struct.pack("<i", len(value)) + b"\x00" + value
    if isinstance(value, list):
        return b"\x04" + key + doc({str(i): v for i, v in enumerate(value)})
    if isinstance(value, dict):
        return b"\x03" + key + doc(value)
    raise TypeError(value)


def doc(fields: dict) -> bytes:
    body = b"".join(_element(k, v) for k, v in fields.items()) + b"\0"
    return struct.pack("<i", len(body) + 4) + body


START = 1796540000.0  # the guest's clock, five hours ahead of this host's in the real task
FILETIME = int((START + 11644473600) * 1e7)


class Log:
    """One process's capemon stream."""

    def __init__(self, pid: int, ppid: int, exe: str, cmd: str):
        self.pid, self.index, self.parts = pid, {}, []
        self.call(
            "__process__",
            "__notification__",
            [
                "is_success",
                "retval",
                "TimeLow",
                "TimeHigh",
                "ProcessIdentifier",
                "ParentProcessIdentifier",
                "ModulePath",
            ],
            [
                1,
                0,
                FILETIME & 0xFFFFFFFF
                if FILETIME & 0xFFFFFFFF < 2**31
                else (FILETIME & 0xFFFFFFFF) - 2**32,
                FILETIME >> 32,
                pid,
                ppid,
                exe.encode(),
            ],
            0,
        )
        self.call(
            "__environ__",
            "__notification__",
            ["is_success", "retval", "UserName", "CommandLine"],
            [1, 0, b"analyst", cmd.encode()],
            1,
        )

    def call(self, api: str, category: str, names: list, args: list, t_ms: int, **extra):
        if api not in self.index:
            self.index[api] = len(self.index)
            self.parts.append(
                doc(
                    {
                        "I": self.index[api],
                        "name": api,
                        "type": "info",
                        "category": category,
                        "args": names,
                    }
                )
            )
        self.parts.append(doc({"I": self.index[api], "T": 4242, "t": t_ms, "args": args, **extra}))

    def bytes(self) -> bytes:
        return b"".join(self.parts)


def sample_log() -> Log:
    log = Log(
        4404,
        9392,
        "C:\\Windows\\SysWOW64\\curl.exe",
        "curl.exe -s http://apiary-ids-selftest.example.com/",
    )
    ok = [1, 0]
    log.call(
        "getaddrinfo",
        "network",
        ["is_success", "retval", "NodeName", "ServiceName"],
        ok + [b"apiary-ids-selftest.example.com", b"80"],
        100,
    )
    log.call(
        "connect",
        "network",
        ["is_success", "retval", "socket", "ip", "port"],
        [0, -1, 812, b"10.40.50.2", 80],
        120,
    )
    for t in (130, 131):  # the same file twice: one event
        log.call(
            "NtCreateFile",
            "filesystem",
            [
                "is_success",
                "retval",
                "FileHandle",
                "DesiredAccess",
                "FileName",
                "CreateDisposition",
                "ExistedBefore",
            ],
            ok + [872, 1074790528, b"C:\\Users\\analyst\\AppData\\Local\\Temp\\run.bat", 5, b"no"],
            t,
        )
    log.call(
        "NtCreateFile",
        "filesystem",
        [
            "is_success",
            "retval",
            "FileHandle",
            "DesiredAccess",
            "FileName",
            "CreateDisposition",
            "ExistedBefore",
        ],
        ok + [873, 1, b"C:\\Windows\\System32\\kernel32.dll", 1, b"yes"],
        132,
    )  # an open of an existing file: no event
    log.call(
        "NtWriteFile",
        "filesystem",
        ["is_success", "retval", "FileHandle", "HandleName", "Buffer", "Length"],
        ok + [872, b"C:\\Users\\analyst\\AppData\\Local\\Temp\\run.bat", b"@echo off\r\n", 11],
        140,
    )
    log.call(
        "NtWriteFile",
        "filesystem",
        ["is_success", "retval", "FileHandle", "HandleName", "Buffer", "Length"],
        ok + [160, b"\\Device\\ConDrv", b"x", 1],
        141,
    )  # the console: no event
    log.call(
        "NtSetValueKey",
        "registry",
        ["is_success", "retval", "KeyHandle", "ValueName", "Type", "Buffer", "FullName"],
        ok
        + [
            648,
            b"Updater",
            1,
            "C:\\run.bat".encode("utf-16-le") + b"\0\0",
            b"HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
        ],
        150,
    )
    log.call(
        "NtQueryValueKey",
        "registry",
        ["is_success", "retval", "KeyHandle", "ValueName", "FullName"],
        ok + [648, b"x", b"HKLM\\x"],
        151,
    )
    log.call(
        "CreateProcessW",
        "process",
        ["is_success", "retval", "ApplicationName", "CommandLine", "ProcessId"],
        [1, 1, b"C:\\Windows\\system32\\cmd.exe", b"cmd.exe /c run.bat", 5000],
        160,
    )
    log.call(
        "NtWriteVirtualMemory",
        "process",
        ["is_success", "retval", "ProcessHandle", "BaseAddress", "Buffer", "ProcessId"],
        ok + [720, 4096, b"\x90\x90", 5000],
        170,
    )
    log.call(
        "NtTerminateProcess",
        "process",
        ["is_success", "retval", "ProcessHandle", "ExitCode"],
        ok + [-1, 0],
        200,
    )
    return log


class Bson(unittest.TestCase):
    def test_round_trip_of_the_types_capemon_writes(self):
        raw = doc(
            {
                "i": 7,
                "q": 2**40,
                "s": "text",
                "b": b"\x00\x01",
                "t": True,
                "a": [1, b"x"],
                "d": {"k": "v"},
            }
        )
        self.assertEqual(
            cape_monitor.decode_doc(raw),
            {
                "i": 7,
                "q": 2**40,
                "s": "text",
                "b": b"\x00\x01",
                "t": True,
                "a": [1, b"x"],
                "d": {"k": "v"},
            },
        )

    def test_malformed_documents_are_refused(self):
        good = doc({"s": "text"})
        for bad in (
            good[:-1],
            struct.pack("<i", 3) + good[4:],
            good[:4] + b"\x07s\0" + b"\0" * 12 + b"\0",
            doc({"s": "x"}).replace(struct.pack("<i", 2), struct.pack("<i", 999)),
        ):
            with self.assertRaises(cape_monitor.BsonError):
                cape_monitor.decode_doc(bad)

    def test_nesting_is_bounded(self):
        nested = {"x": 1}
        for _ in range(10):
            nested = {"n": nested}
        with self.assertRaises(cape_monitor.BsonError):
            cape_monitor.decode_doc(doc(nested))


class Monitor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.logs = self.root / "logs"
        self.logs.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def drain(self, monitor, now=None):
        self.addCleanup(monitor.close)
        out = []
        for _ in range(20):
            batch = monitor.poll(now or time.time())
            if not batch:
                break
            out += batch
        return out

    def test_a_process_log_becomes_feed_events(self):
        path = self.logs / "4404.bson"
        path.write_bytes(sample_log().bytes())
        host_arrival = 1796522000.0  # this host's clock when the last message (t=200 ms) arrived
        os.utime(path, (host_arrival, host_arrival))
        monitor = cape_monitor.CapeMonitor(self.logs, None)
        events = self.drain(monitor, now=1796529999.0)
        kinds = [(e["k"], e.get("op", e.get("what", ""))) for e in events]
        self.assertEqual(
            kinds,
            [
                ("proc", ""),
                ("gdns", ""),
                ("gnet", ""),
                ("file", "create"),
                ("file", "write"),
                ("reg", "set"),
                ("proc", ""),
                ("gsys", "Writes another process's memory"),
                ("proc_exit", ""),
            ],
        )
        proc = events[0]
        self.assertEqual(
            (proc["pid"], proc["ppid"], proc["name"], proc["user"], proc["source"], proc["origin"]),
            (4404, 9392, "curl.exe", "analyst", "cape", "sample"),
        )
        self.assertIn("apiary-ids-selftest.example.com", proc["cmd"])
        reg = events[5]
        self.assertEqual(reg["details"], "C:\\run.bat")
        self.assertTrue(reg["key"].endswith("\\Run\\Updater"))
        self.assertEqual(reg["data"]["Api"], "NtSetValueKey")
        child = events[6]
        self.assertEqual(
            (child["pid"], child["ppid"], child["cmd"]), (5000, 4404, "cmd.exe /c run.bat")
        )
        self.assertEqual(events[7]["target_pid"], 5000)
        write = events[4]
        self.assertEqual(
            write["data"]["Buffer"], "@echo off  "
        )  # text stays text, control characters out
        # Times: the guest's clock moved onto this host's by the file's last write.
        offset = host_arrival - (START + 0.2)
        self.assertAlmostEqual(monitor.offset, offset, places=2)
        self.assertAlmostEqual(events[1]["t"], START + 0.1 + offset, places=2)
        self.assertEqual(events[1]["data"]["GuestTime"], f"{START + 0.1:.3f}")
        self.assertEqual(monitor.stats()["processes"], 1)

    def test_a_message_split_across_reads_waits_for_its_end(self):
        raw = sample_log().bytes()
        path = self.logs / "4404.bson"
        path.write_bytes(raw[:200])
        monitor = cape_monitor.CapeMonitor(self.logs, None)
        first = self.drain(monitor)
        with path.open("ab") as handle:
            handle.write(raw[200:])
        rest = self.drain(monitor)
        self.assertEqual(len(first + rest), 9)
        self.assertEqual(monitor.stats()["bad"], 0)

    def test_broken_framing_gives_the_file_up_and_says_so(self):
        good = Log(1, 0, "a.exe", "a").bytes()
        (self.logs / "1.bson").write_bytes(good + struct.pack("<i", -5) + b"junk")
        (self.logs / "2.bson").write_bytes(Log(2, 1, "b.exe", "b").bytes())
        monitor = cape_monitor.CapeMonitor(self.logs, None)
        events = self.drain(monitor)
        self.assertEqual(sorted(e["pid"] for e in events if e["k"] == "proc"), [1, 2])
        notes = [e for e in events if e["k"] == "note"]
        self.assertEqual(len(notes), 1)
        self.assertIn("pid 1", notes[0]["msg"])

    def test_oversized_messages_are_skipped_unread(self):
        log = Log(3, 0, "c.exe", "c")
        big = doc({"I": 0, "args": [b"x" * (cape_monitor.MAX_DOC + 10)]})
        (self.logs / "3.bson").write_bytes(log.bytes() + big + Log(3, 0, "c.exe", "c").parts[-1])
        monitor = cape_monitor.CapeMonitor(self.logs, None)
        self.drain(monitor)
        self.assertEqual(monitor.stats()["oversized"], 1)
        self.assertEqual(monitor.stats()["given_up"], 0)

    def test_symlinks_and_other_names_are_not_followed(self):
        target = self.root / "secret"
        target.write_bytes(Log(9, 0, "x.exe", "x").bytes())
        os.symlink(target, self.logs / "9.bson")
        (self.logs / "notes.txt").write_text("x")
        monitor = cape_monitor.CapeMonitor(self.logs, None)
        self.assertEqual(self.drain(monitor), [])

    def test_files_json_lines_become_file_events(self):
        files = self.root / "files.json"
        sha = "ea8bc7dca2ede81e72de33c398d1d47b60d1e1c90040ef56e8acdc4182ef0253"
        files.write_text(
            json.dumps(
                {
                    "path": f"files/{sha}",
                    "filepath": "C:\\Windows\\mssecsvc.exe",
                    "pids": [8056],
                    "ppids": [],
                    "metadata": "",
                    "category": "files",
                }
            )
            + "\n"
            + '{"path": "files/x", "filepath": "C:\\\\y", "pids": [1], "categ'
        )
        monitor = cape_monitor.CapeMonitor(None, files)
        events = self.drain(monitor)
        self.assertEqual(len(events), 1)
        self.assertEqual(
            (events[0]["sha256"], events[0]["path"], events[0]["pid"], events[0]["op"]),
            (sha, "C:\\Windows\\mssecsvc.exe", 8056, "uploaded (files)"),
        )
        with files.open("a") as handle:
            handle.write('ory": "procdump"}\n')
        later = self.drain(monitor)
        self.assertEqual((later[0]["op"], later[0]["sha256"]), ("uploaded (procdump)", ""))

    def test_files_json_entries_take_the_upload_time(self):
        """#4429: an entry is placed at its uploaded copy's mtime, not the read time,
        for files/ and CAPE/ copies alike, and also under a recording's run-relative
        clock (seen live: every entry landed at t=2.0)."""
        files = self.root / "files.json"
        lines = []
        for n, folder in enumerate(("files", "CAPE")):
            sha = f"{n:02x}" * 32
            (self.root / folder).mkdir()
            copy = self.root / folder / sha
            copy.write_bytes(b"MZ")
            os.utime(copy, (1_700_000_000 + n, 1_700_000_000 + n))
            lines.append(
                json.dumps({"path": f"{folder}/{sha}", "filepath": "C:\\a.exe", "pids": [1]})
            )
        lines.append(json.dumps({"path": "../" + "cd" * 32, "filepath": "C:\\b.exe", "pids": [1]}))
        files.write_text("\n".join(lines) + "\n")
        events = self.drain(cape_monitor.CapeMonitor(None, files), now=2.0)
        self.assertEqual([e["t"] for e in events], [1_700_000_000, 1_700_000_001, 2.0])


class FeedWiring(unittest.TestCase):
    def test_a_cape_task_with_its_logs_is_live_in_every_behaviour_tab(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp) / "logs"
            logs.mkdir()
            (logs / "4404.bson").write_bytes(sample_log().bytes())
            state = {
                "route": "cape",
                "run_id": "run_0123abcd",
                "feeds": {"cape_logs": str(logs), "cape_files": str(Path(tmp) / "files.json")},
            }
            sources = live_feed.sources_of(state)
            for tab in ("processes", "files", "registry", "guest_network"):
                self.assertTrue(sources[tab]["live"], tab)
                self.assertIn("CAPE", sources[tab]["note"])
            feed = live_feed.Feed(state, control_reader=None, stats_reader=None)
            events = feed.poll(time.time())
            feed.close()
            self.assertIn("reg", {e["k"] for e in events})
            idle = live_feed.sources_of({"route": "cape", "run_id": "run_0123abcd"})
            self.assertFalse(idle["processes"]["live"])
            self.assertIn("CAPE", idle["processes"]["reason"])


class FixedEnd(unittest.TestCase):
    def test_cape_refuses_added_time_and_stop_but_hands_control_over(self):
        with tempfile.TemporaryDirectory() as tmp:
            sent = []
            ctl = live_control.Control(
                route="cape",
                run_id="run_0123abcd",
                domain="win11-cape",
                control_mode="hybrid",
                duration=120,
                extend_max=300,
                idle_fallback=60,
                boot_allowance=0,
                actions=Path(tmp) / "a.jsonl",
                now=1000.0,
                sender=lambda d, k: sent.append(k) or True,
                directory=Path(tmp),
                fixed_end=True,
            )
            for action in (
                {"action": "extend", "seconds": 60},
                {"action": "stop"},
                {"action": "take"},
                {"action": "release"},
            ):
                ctl.apply({"run_id": "run_0123abcd", "actor": "rachel", **action}, 1001.0)
            ctl.tick(5000.0)  # long past the end: nothing is sent, CAPE ends the task itself
            log = [json.loads(line) for line in (Path(tmp) / "a.jsonl").read_text().splitlines()]
            self.assertEqual(
                [e["action"] for e in log],
                ["session", "refused", "refused", "take-control", "hand-back"],
            )
            self.assertTrue(log[0]["detail"]["fixed_end"])
            self.assertEqual(sent, ["KEY_F13", "KEY_F14"])
            self.assertEqual(ctl.cap_ends_by, ctl.ends_by)
            self.assertFalse(ctl.stopping)


if __name__ == "__main__":
    unittest.main()


class CapeReplay(unittest.TestCase):
    def test_the_live_session_records_the_task_replay(self):
        """#4429: the CAPE task's feed and streams beside the recording, by job."""
        os.environ.setdefault("SANDBOX_RECORDING_WORK", tempfile.mkdtemp(prefix="rec-work-"))
        import argparse

        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from test_workspace import Pcap, http_exchange, load

        live_session = load("live_session")
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pcap = Pcap(tmp / "dump.pcap")
            http_exchange(pcap)
            pcap.close()
            stats = tmp / "stats.jsonl"
            stats.write_text(json.dumps({"t": 1_700_000_000.2, "cpu_pct": 5.0}) + "\n")
            args = argparse.Namespace(
                out=str(tmp / "abc.screen.webm"),
                route="cape",
                run_id="run_" + "a" * 16,
                job="cape-20261213T000000Z-abc",
                interactive="0",
                control_mode="",
            )
            feeds = {"pcap": str(tmp / "dump.pcap"), "guest_net": "198.18.0.", "stats_domain": "x"}
            facts = live_session.record_replay(args, feeds, stats, 1_700_000_000.0)
            self.assertTrue(facts["recorded"], facts)
            self.assertEqual(facts["streams"]["files"], 1)
            feed = (tmp / f"{args.job}.feed.jsonl").read_text().splitlines()
            kinds = {json.loads(line)["k"] for line in feed}
            self.assertTrue({"hello", "conn", "http", "stats", "end"} <= kinds)
            meta = json.loads((tmp / f"{args.job}.replay.meta").read_text())
            self.assertEqual(meta["events"], facts["events"])
