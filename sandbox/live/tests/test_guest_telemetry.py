"""Tests for the Windows guest's live telemetry channel, host side (#4370):
the frame check, the bounds (line length, inflated size, rates, output cap),
the Sysmon mapping, the pump over a real unix socket, the feed and the
end-of-run cross-check. Real sockets and real deflate; no mocks of either."""

import base64
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


gt = load("guest_telemetry")
live_feed = load("live_feed")
# The host's country database is a live path: these tests run without one (#4172).
live_feed._GEO[:] = [None]

# A frame the collector itself produced (guest-telemetry.cs compiled as C# 5,
# its EventJson, Crc and DeflateStream), so the two sides agree on the format.
CSHARP_FRAME = (
    b"APIARYZ 746b32b2 TYzBCsIwDIZfRf5zGd06mew6LwMPXrzlUl2QoWuhrToZezNvvpjpzRCSkI//W3BDC35CIYwD2kYhr1IhyWyMM"
    b"TstVWy1VhCwoJ/slSXTtUSnyCESSe/9y929HeS0G8KZUPDMYu38NFk3HEaXQzOlNz1EWH4/Ao/BXzjGXsSoq7rKLxvYpX9Qao11/QE="
)


def frame(msg, crc=None) -> bytes:
    raw = json.dumps(msg).encode()
    deflater = zlib.compressobj(6, zlib.DEFLATED, -15)
    packed = deflater.compress(raw) + deflater.flush()
    return b"\nAPIARYZ %08x %s\n" % (
        crc if crc is not None else zlib.crc32(raw) & 0xFFFFFFFF,
        base64.b64encode(packed),
    )


def ev(rid, eid, data, t=1733380000.0):
    return {"k": "ev", "rid": rid, "id": eid, "t": t, "d": data}


PROC = {
    "ProcessId": "4242",
    "ParentProcessId": "100",
    "Image": "C:\\Users\\s\\Downloads\\a.exe",
    "CommandLine": "a.exe -x",
    "User": "DESKTOP\\s",
    "IntegrityLevel": "Medium",
    "ParentImage": "C:\\Windows\\explorer.exe",
    "Hashes": "SHA256=AB",
}


class Frames(unittest.TestCase):
    def test_the_collectors_own_frame(self):
        msg, why = gt.parse_frame(CSHARP_FRAME)
        self.assertIsNone(why)
        self.assertEqual(
            (msg["k"], msg["rid"], msg["id"], msg["d"]["ProcessId"]), ("ev", 7, 1, "4242")
        )
        out = gt.normalize(msg, 1733380001.0, 1)
        self.assertEqual(
            (out["k"], out["pid"], out["ppid"], out["boot"], out["ht"]),
            ("proc", 4242, 100, 1, 1733380001.0),
        )
        self.assertNotIn("\x01", out["cmd"])  # control characters are stripped

    def test_every_bad_frame_has_a_reason(self):
        good = frame(ev(1, 1, PROC)).strip()
        self.assertEqual(gt.parse_frame(b"Windows Boot Manager")[1], "noise")
        self.assertEqual(gt.parse_frame(good.replace(b"APIARYZ ", b"APIARYZ  "))[1], "bad_frame")
        self.assertEqual(gt.parse_frame(frame(ev(1, 1, PROC), crc=1).strip())[1], "bad_crc")
        self.assertEqual(gt.parse_frame(b"APIARYZ 00000000 !!!!")[1], "bad_frame")
        self.assertEqual(gt.parse_frame(frame({"k": "exec", "cmd": "x"}).strip())[1], "unknown")
        self.assertEqual(gt.parse_frame(frame([1, 2]).strip())[1], "unknown")

    def test_a_deflate_bomb_stops_at_the_inflated_bound(self):
        raw = b'{"k":"note","msg":"' + b"A" * (gt.MAX_JSON * 4) + b'"}'
        deflater = zlib.compressobj(9, zlib.DEFLATED, -15)
        packed = deflater.compress(raw) + deflater.flush()
        self.assertLess(len(packed), gt.MAX_FRAME)
        line = b"APIARYZ %08x %s" % (zlib.crc32(raw) & 0xFFFFFFFF, base64.b64encode(packed))
        self.assertEqual(gt.parse_frame(line)[1], "too_long")


class Mapping(unittest.TestCase):
    def test_sysmon_kinds(self):
        p = gt.sysmon_to_feed(1, PROC, 10.0, 5)
        self.assertEqual(
            (p["k"], p["name"], p["integrity"], p["parent_exe"], p["tooling"]),
            ("proc", "a.exe", "Medium", "C:\\Windows\\explorer.exe", False),
        )
        self.assertEqual(p["data"]["Hashes"], "SHA256=AB")  # every field kept for the raw view
        f = gt.sysmon_to_feed(
            11,
            {
                "Image": "C:\\x.exe",
                "TargetFilename": "C:\\Users\\s\\AppData\\evil.dll",
                "ProcessId": "7",
            },
            10.0,
        )
        self.assertEqual((f["k"], f["op"], f["pid"]), ("file", "create", 7))
        self.assertEqual(gt.sysmon_to_feed(26, {"TargetFilename": "C:\\a"}, 1.0)["op"], "delete")
        r = gt.sysmon_to_feed(
            13,
            {
                "EventType": "SetValue",
                "TargetObject": "HKU\\S\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x",
                "Details": "C:\\x.exe",
                "Image": "C:\\x.exe",
                "ProcessId": "7",
            },
            1.0,
        )
        self.assertEqual((r["k"], r["op"], r["details"]), ("reg", "set", "C:\\x.exe"))
        n = gt.sysmon_to_feed(
            3,
            {
                "Protocol": "tcp",
                "Initiated": "true",
                "SourceIp": "10.10.10.2",
                "SourcePort": "50000",
                "DestinationIp": "93.184.216.34",
                "DestinationPort": "443",
                "Image": "C:\\x.exe",
            },
            1.0,
        )
        self.assertEqual(
            (n["k"], n["initiated"], n["sport"], n["dport"]), ("gnet", True, 50000, 443)
        )
        d = gt.sysmon_to_feed(
            22,
            {
                "QueryName": "example.org",
                "QueryStatus": "0",
                "QueryResults": "::ffff:1.2.3.4;",
                "Image": "C:\\x.exe",
            },
            1.0,
        )
        self.assertEqual((d["k"], d["qname"], d["status"]), ("gdns", "example.org", 0))
        a = gt.sysmon_to_feed(
            10,
            {
                "SourceProcessId": "7",
                "SourceImage": "C:\\x.exe",
                "TargetImage": "C:\\Windows\\System32\\lsass.exe",
                "TargetProcessId": "600",
                "GrantedAccess": "0x1010",
            },
            1.0,
        )
        self.assertEqual(
            (a["k"], a["what"], a["pid"], a["target_pid"]), ("gsys", "process accessed", 7, 600)
        )

    def test_orchestration_is_marked_tooling(self):
        for image, cmd in (
            (
                "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "powershell -File C:\\Analysis\\orchestrator.ps1",
            ),
            ("C:\\ProgramData\\Microsoft\\DeviceSync\\devsyncsvc.exe", ""),
            ("C:\\Windows\\System32\\wevtutil.exe", "wevtutil epl"),
        ):
            self.assertTrue(
                gt.sysmon_to_feed(1, {"Image": image, "CommandLine": cmd, "ProcessId": "9"}, 1.0)[
                    "tooling"
                ],
                image,
            )

    def test_the_orchestrators_launch_task_is_tooling(self):
        f = gt.sysmon_to_feed(
            11,
            {
                "Image": "C:\\Windows\\System32\\svchost.exe",
                "TargetFilename": "C:\\Windows\\System32\\Tasks\\OneDrive Standalone Update Task-S-1-5-21",
            },
            1.0,
        )
        r = gt.sysmon_to_feed(
            13,
            {
                "Image": "C:\\Windows\\System32\\svchost.exe",
                "EventType": "SetValue",
                "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\OneDrive Standalone Update Task-S-1-5-21\\Id",
            },
            1.0,
        )
        other = gt.sysmon_to_feed(
            11,
            {
                "Image": "C:\\Windows\\System32\\svchost.exe",
                "TargetFilename": "C:\\Windows\\System32\\Tasks\\Updater",
            },
            1.0,
        )
        self.assertEqual((f["tooling"], r["tooling"], other["tooling"]), (True, True, False))
        compiled = gt.sysmon_to_feed(
            11,
            {
                "Image": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe",
                "TargetFilename": "C:\\ProgramData\\Microsoft\\DeviceSync\\devsyncsvc.exe",
            },
            1.0,
        )
        logs = gt.sysmon_to_feed(
            11,
            {
                "Image": "C:\\Windows\\System32\\svchost.exe",
                "TargetFilename": "C:\\Analysis\\Logs\\orchestrator.log",
            },
            1.0,
        )
        self.assertEqual((compiled["tooling"], logs["tooling"]), (True, True))

    def test_untrusted_shapes(self):
        data = {f"K{i}": "v" for i in range(200)}
        data.update({"bad key!": "x", "Nested": {"a": 1}, "Long": "x" * 100_000})
        out = gt.bounded_data(data)
        self.assertLessEqual(len(out), gt.MAX_DATA_KEYS)
        self.assertNotIn("bad key!", out)
        self.assertNotIn("Nested", out)
        self.assertIsNone(gt.normalize({"k": "ev", "rid": -1, "id": 1, "d": {}}, 1.0, 1))
        self.assertIsNone(gt.normalize({"k": "ev", "rid": 1, "id": 99999, "d": {}}, 1.0, 1))
        self.assertEqual(gt.num("12345678901234567890"), None)
        self.assertEqual(
            gt.sysmon_time("2026-12-05 06:01:02.3456789"),
            gt.sysmon_time("2026-12-05T06:01:02.345678Z"),
        )


class PumpBounds(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "telemetry.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def lines(self):
        return [json.loads(x) for x in self.out.read_text().splitlines()]

    def test_split_chunks_boots_and_garbage(self):
        p = gt.Pump(self.out)
        stream = (
            b"\x00\x00garbage from the BIOS\r\n"
            + frame({"k": "hello", "boot": 1, "pid": 9, "since": 0, "port": "COM1"})
            + frame(ev(1, 1, PROC))
            + frame(ev(2, 5, {"ProcessId": "4242", "Image": PROC["Image"]}))
            + frame({"k": "hello", "boot": 2, "pid": 11, "since": 2})
            + frame(ev(3, 13, {"EventType": "SetValue", "TargetObject": "HKLM\\x"}))
        )
        for i in range(0, len(stream), 7):
            p.data(stream[i : i + 7])
        p.flush()
        p.close()
        got = self.lines()
        self.assertEqual([e["k"] for e in got], ["boot", "proc", "proc_exit", "boot", "reg"])
        self.assertEqual([e.get("boot") for e in got], [1, 1, 1, 2, 2])
        self.assertEqual(p.dropped["noise"], 1)
        self.assertEqual([b["boot"] for b in p.boots], [1, 2])
        for line in self.out.read_bytes().splitlines():
            self.assertIsNotNone(gt.from_feed_line(line))

    def test_the_orchestrators_own_activity_is_tooling(self):
        p = gt.Pump(self.out)
        p.data(
            frame({"k": "hello", "boot": 1, "pid": 9, "since": 0, "tooling": [777]})
            + frame(
                ev(
                    1,
                    13,
                    {
                        "EventType": "SetValue",
                        "TargetObject": "HKLM\\SOFTWARE\\x",
                        "Image": "C:\\Windows\\powershell.exe",
                        "ProcessId": "777",
                    },
                )
            )
            + frame(
                ev(
                    2,
                    1,
                    {
                        "ProcessId": "800",
                        "Image": "C:\\Windows\\powershell.exe",
                        "CommandLine": "powershell -File C:\\Analysis\\human.ps1",
                    },
                )
            )
            + frame(
                ev(
                    3,
                    11,
                    {
                        "TargetFilename": "C:\\Analysis\\Logs\\interaction.log",
                        "Image": "C:\\Windows\\powershell.exe",
                        "ProcessId": "800",
                    },
                )
            )
            + frame(
                ev(
                    4,
                    13,
                    {
                        "EventType": "SetValue",
                        "TargetObject": "HKCU\\x",
                        "Image": PROC["Image"],
                        "ProcessId": "4242",
                    },
                )
            )
        )
        p.flush()
        p.close()
        got = [e for e in self.lines() if e["k"] != "boot"]
        self.assertEqual([e["tooling"] for e in got], [True, True, True, False])

    def test_the_instrumentations_helpers_are_tooling_but_its_sample_is_not(self):
        p = gt.Pump(self.out)
        p.data(
            frame({"k": "hello", "boot": 1, "pid": 9, "since": 0, "tooling": [777]})
            + frame(
                ev(
                    1,
                    1,
                    {
                        "ProcessId": "801",
                        "ParentProcessId": "777",
                        "Image": "C:\\Windows\\Microsoft.NET\\csc.exe",
                        "CommandLine": "csc /noconfig @x.cmdline",
                    },
                )
            )
            + frame(
                ev(
                    2,
                    1,
                    {
                        "ProcessId": "802",
                        "ParentProcessId": "777",
                        "Image": PROC["Image"],
                        "CommandLine": "a.exe",
                    },
                )
            )
        )
        p.flush()
        p.close()
        got = [e for e in self.lines() if e["k"] == "proc"]
        self.assertEqual([e["tooling"] for e in got], [True, False])

    def test_overlong_line_is_dropped_and_the_stream_resyncs(self):
        p = gt.Pump(self.out)
        p.data(b"APIARYZ 00000000 " + b"A" * (gt.MAX_FRAME + 10))
        p.data(b"still the same line\n" + frame(ev(1, 1, PROC)))
        p.flush()
        p.close()
        self.assertEqual(p.dropped["too_long"], 1)
        self.assertEqual([e["k"] for e in self.lines()], ["proc"])

    def test_line_rate_and_output_cap(self):
        p = gt.Pump(self.out, max_output=4000)
        one = frame(ev(1, 1, PROC))
        p.data(one * (gt.LINES_BURST + 500))
        self.assertGreater(p.dropped["rate"] + p.dropped["cap"], 0)
        p.flush()
        p.close()
        self.assertLessEqual(self.out.stat().st_size, 4000)
        self.assertGreater(p.dropped["cap"], 0)

    def test_refuses_a_symlinked_output(self):
        os.symlink("/dev/null", self.out)
        with self.assertRaises(OSError):
            gt.Pump(self.out)


class PumpSocket(unittest.TestCase):
    def test_reads_reconnects_and_never_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            sock_path, out, stats = (
                Path(tmp) / "s.sock",
                Path(tmp) / "t.jsonl",
                Path(tmp) / "st.json",
            )
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(2)
            heard = []
            stop = threading.Event()

            def guest():
                # Two connections: the second is what a reconnect sees.
                for boot in (1, 2):
                    conn, _ = srv.accept()
                    conn.sendall(
                        frame({"k": "hello", "boot": boot, "pid": 5, "since": 0})
                        + frame(ev(boot, 1, PROC))
                    )
                    conn.settimeout(1.0)
                    try:
                        heard.append(conn.recv(10))
                    except TimeoutError:
                        heard.append(None)  # the pump never writes
                    conn.close()
                time.sleep(0.5)
                stop.set()

            t = threading.Thread(target=guest)
            t.start()
            final = gt.pump(sock_path, out, stats, time.time() + 20, stop=stop)
            t.join()
            srv.close()
            kinds = [json.loads(x)["k"] for x in out.read_text().splitlines()]
            self.assertEqual(
                [k for k in kinds if k != "telemetry_host"], ["boot", "proc", "boot", "proc"]
            )
            self.assertEqual(heard, [None, None])
            self.assertGreaterEqual(final["connects"], 2)
            self.assertEqual(json.loads(stats.read_text())["received"], 4)


class FeedAndCrosscheck(unittest.TestCase):
    def test_feed_reads_the_pump_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "telemetry.jsonl"
            p = gt.Pump(out)
            p.data(
                frame(ev(1, 1, PROC))
                + frame(
                    ev(
                        2,
                        11,
                        {
                            "TargetFilename": "C:\\Users\\s\\x.dll",
                            "Image": PROC["Image"],
                            "ProcessId": "4242",
                        },
                    )
                )
            )
            p.flush()
            p.close()
            with out.open("a") as handle:
                handle.write(
                    '{"k":"exec","cmd":"rm -rf /"}\n{"k":"proc","pid":"not a number","exe":"'
                    + "x" * 9000
                    + '"}\n'
                )
            feed = live_feed.Feed(
                {"route": "windows-sandbox", "run_id": "run_x", "feeds": {"telemetry": str(out)}}
            )
            got = feed.poll(time.time())
            self.assertEqual([e["k"] for e in got], ["proc", "file", "proc"])
            self.assertNotIn("pid", got[2])
            self.assertEqual(len(got[2]["exe"]), 4096)
            self.assertEqual(got[1]["process"], PROC["Image"])

    def test_crosscheck_and_gap_fill(self):
        live = [gt.normalize(ev(r, 1, PROC, t=100.0 + r), 101.0 + r, 1) for r in (1, 2, 4)]
        live.append(gt.normalize(ev(9, 1, PROC), 120.0, 2))
        sysmon = [
            {"id": 1, "rid": r, "time": "2024-12-05T06:00:00Z", "data": PROC}
            for r in (1, 2, 3, 4, 5)
        ]
        live.append(gt.normalize({"k": "hello", "boot": 1, "pid": 4444, "since": 0}, 100.0, 1))
        sysmon.append(
            {
                "id": 1,
                "rid": 6,
                "time": "2024-12-05T06:00:00Z",
                "data": {"ProcessId": "4444", "Image": "C:\\x\\devsyncsvc.exe"},
            }
        )
        check = gt.crosscheck(live, sysmon, {"dropped": {"rate": 0}})
        self.assertEqual(check["collector_own_not_sent"], 1)
        # rid 9 came after the export's last record (6): the export's tail, not an injected frame.
        self.assertEqual(
            (
                check["matched"],
                check["missing_live"],
                check["live_not_in_export"],
                check["live_after_export"],
            ),
            (3, 2, 0, 1),
        )
        injected = gt.crosscheck(
            live + [gt.normalize(ev(5, 1, PROC), 103.0, 1)],
            [e for e in sysmon if e["rid"] != 5],
            {},
        )
        self.assertEqual(injected["live_not_in_export"], 1)
        self.assertEqual(check["missing_by_kind"], {"process created": 2})
        self.assertEqual(check["latency_seconds"]["p50"], 1.0)
        self.assertEqual(set(check["boots"]), {"1", "2"})
        # Boot 2's collector started at 119; an event Sysmon logged at 110 is logon backfill, not lag.
        live2 = live + [
            gt.normalize({"k": "hello", "boot": 2, "pid": 5, "since": 9}, 119.0, 2),
            gt.normalize(ev(10, 1, PROC, t=110.0), 121.0, 2),
        ]
        check2 = gt.crosscheck(live2, sysmon, {})
        self.assertEqual(check2["boots"]["2"]["backfilled_at_start"], 1)
        self.assertEqual(check2["live_latency_seconds"]["max"], 1.0)
        gaps = gt.gap_events(sysmon[:-1], live)
        self.assertEqual(sorted(e["rid"] for e in gaps), [3, 5])
        self.assertTrue(all(e["source"] == "sysmon" for e in gaps))


def sysmon(eid, data, rid=0, time_="2026-12-05T06:00:00Z"):
    return {"id": eid, "rid": rid, "time": time_, "data": data}


EDGE = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"
PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


class Origin(unittest.TestCase):
    """#4400: each event's origin (the sample's tree, the tooling, the image's baseline, the rest)."""

    def origins(self, events, name="", launcher=False, baseline=None):
        scope = gt.Scope(name, launcher, gt.Baseline(baseline) if baseline else None)
        return [
            (e["k"], e.get("name") or e.get("key") or e.get("path") or "", e["origin"])
            for e in gt.export_feed(events, scope)
        ], scope

    def test_a_url_run_the_launcher_is_tooling_its_browser_is_the_sample(self):
        events = [
            sysmon(
                1,
                {
                    "ProcessGuid": "{a}",
                    "ProcessId": "9020",
                    "ParentProcessId": "1536",
                    "Image": PS,
                    "CommandLine": '"powershell.exe" -ExecutionPolicy Bypass -File C:\\Users\\s\\Downloads\\open-link.ps1',
                },
            ),
            sysmon(
                1,
                {
                    "ProcessGuid": "{b}",
                    "ParentProcessGuid": "{a}",
                    "ProcessId": "332",
                    "ParentProcessId": "9020",
                    "Image": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe",
                    "CommandLine": "csc.exe /noconfig",
                },
            ),
            # the browser's command line names C:\\Analysis (its net log): still the sample's tree
            sysmon(
                1,
                {
                    "ProcessGuid": "{c}",
                    "ParentProcessGuid": "{a}",
                    "ProcessId": "2840",
                    "ParentProcessId": "9020",
                    "Image": EDGE,
                    "CommandLine": f'"{EDGE}" --log-net-log=C:\\Analysis\\Logs\\browser\\netlog.json --new-window https://dashboard.example.org/',
                    "ParentCommandLine": "powershell.exe -File C:\\Analysis\\x",
                },
            ),
            sysmon(
                1,
                {
                    "ProcessGuid": "{d}",
                    "ParentProcessGuid": "{c}",
                    "ProcessId": "672",
                    "ParentProcessId": "2840",
                    "Image": EDGE,
                    "CommandLine": f'"{EDGE}" --type=utility --log-net-log=C:\\Analysis\\Logs\\browser\\netlog.json',
                },
            ),
            sysmon(
                11,
                {
                    "ProcessGuid": "{c}",
                    "ProcessId": "2840",
                    "Image": EDGE,
                    "TargetFilename": "C:\\Analysis\\Logs\\browser\\netlog.json",
                },
            ),
            sysmon(
                13,
                {
                    "ProcessGuid": "{d}",
                    "ProcessId": "672",
                    "Image": EDGE,
                    "EventType": "SetValue",
                    "TargetObject": "HKU\\S-1\\Software\\Microsoft\\Edge\\x",
                },
            ),
            sysmon(
                1,
                {
                    "ProcessGuid": "{e}",
                    "ParentProcessGuid": "{a}",
                    "ProcessId": "4732",
                    "ParentProcessId": "9020",
                    "Image": "C:\\Windows\\System32\\taskkill.exe",
                    "CommandLine": "taskkill.exe /im msedge.exe /t",
                },
            ),
            sysmon(
                1,
                {
                    "ProcessGuid": "{f}",
                    "ProcessId": "4004",
                    "ParentProcessId": "1536",
                    "Image": "C:\\Windows\\System32\\taskhostw.exe",
                    "CommandLine": "taskhostw.exe SyncFromCloud",
                },
            ),
        ]
        got, scope = self.origins(
            events,
            "open-link.ps1",
            launcher=True,
            baseline={
                "processes": [
                    {
                        "image": "C:\\Windows\\System32\\taskhostw.exe",
                        "cmd": "taskhostw.exe SyncFromCloud",
                    }
                ]
            },
        )
        self.assertEqual(
            [o for _, _, o in got],
            ["tooling", "tooling", "sample", "sample", "tooling", "sample", "tooling", "baseline"],
        )
        self.assertTrue(scope.found)

    def test_a_reused_pid_never_inherits_an_origin(self):
        events = [
            sysmon(
                1,
                {
                    "ProcessGuid": "{1}",
                    "ProcessId": "100",
                    "Image": "C:\\Users\\s\\Downloads\\a.exe",
                    "CommandLine": "a.exe",
                },
            ),
            sysmon(
                1,
                {
                    "ProcessGuid": "{2}",
                    "ParentProcessGuid": "{1}",
                    "ProcessId": "4004",
                    "ParentProcessId": "100",
                    "Image": "C:\\Windows\\System32\\cmd.exe",
                    "CommandLine": "cmd /c x",
                },
            ),
            sysmon(
                5,
                {
                    "ProcessGuid": "{2}",
                    "ProcessId": "4004",
                    "Image": "C:\\Windows\\System32\\cmd.exe",
                },
            ),
            sysmon(
                1,
                {
                    "ProcessGuid": "{3}",
                    "ProcessId": "4004",
                    "ParentProcessId": "1536",
                    "Image": "C:\\Windows\\System32\\taskhostw.exe",
                    "CommandLine": "taskhostw.exe SyncFromCloud",
                },
            ),
            sysmon(
                13,
                {
                    "ProcessGuid": "{3}",
                    "ProcessId": "4004",
                    "Image": "C:\\Windows\\System32\\taskhostw.exe",
                    "EventType": "SetValue",
                    "TargetObject": "HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x",
                },
            ),
        ]
        got, _ = self.origins(events, "a.exe")
        self.assertEqual([o for _, _, o in got], ["sample", "sample", "sample", "system", "system"])

    def test_a_run_key_command_at_the_next_boot_is_the_samples(self):
        bat = "C:\\Users\\s\\AppData\\Roaming\\ApiaryRebootProof\\after-boot.bat"
        events = [
            sysmon(
                1,
                {
                    "ProcessGuid": "{1}",
                    "ProcessId": "9116",
                    "Image": "C:\\Users\\s\\Downloads\\83fbc9b1d450bdf9.exe",
                    "CommandLine": "x",
                },
            ),
            sysmon(
                11,
                {
                    "ProcessGuid": "{1}",
                    "ProcessId": "9116",
                    "Image": "C:\\Users\\s\\Downloads\\83fbc9b1d450bdf9.exe",
                    "TargetFilename": bat,
                },
            ),
            sysmon(
                13,
                {
                    "ProcessGuid": "{1}",
                    "ProcessId": "9116",
                    "Image": "C:\\Users\\s\\Downloads\\83fbc9b1d450bdf9.exe",
                    "EventType": "SetValue",
                    "TargetObject": "HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\ApiaryRebootProof",
                    "Details": f'cmd.exe /c "{bat}"',
                },
            ),
            sysmon(4, {"State": "Started"}),
            sysmon(
                1,
                {
                    "ProcessGuid": "{9}",
                    "ProcessId": "9168",
                    "ParentProcessId": "6000",
                    "Image": "C:\\Windows\\System32\\cmd.exe",
                    "CommandLine": f'"C:\\Windows\\System32\\cmd.exe" /c "{bat}"',
                },
            ),
            sysmon(
                1,
                {
                    "ProcessGuid": "{8}",
                    "ProcessId": "9116",
                    "ParentProcessId": "6000",
                    "Image": "C:\\Windows\\System32\\svchost.exe",
                    "CommandLine": "svchost -k x",
                },
            ),
        ]
        scope = gt.Scope("83fbc9b1d450bdf9.exe")
        feed = gt.export_feed(events, scope)
        self.assertEqual(
            [(e["k"], e["boot"], e["origin"]) for e in feed if e["k"] in ("proc", "reg", "file")],
            [
                ("proc", 1, "sample"),
                ("file", 1, "sample"),
                ("reg", 1, "sample"),
                ("proc", 2, "sample"),
                ("proc", 2, "system"),
            ],
        )

    def test_the_pump_marks_origins_live(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "telemetry.jsonl"
            p = gt.Pump(out, scope=gt.Scope("a.exe"))
            p.data(
                frame({"k": "hello", "boot": 1, "pid": 9, "since": 0, "tooling": [777]})
                + frame(ev(1, 1, dict(PROC, ProcessGuid="{s}")))
                + frame(
                    ev(
                        2,
                        13,
                        {
                            "EventType": "SetValue",
                            "TargetObject": "HKCU\\x",
                            "Image": PROC["Image"],
                            "ProcessId": "4242",
                            "ProcessGuid": "{s}",
                        },
                    )
                )
                + frame(
                    ev(
                        3,
                        13,
                        {
                            "EventType": "SetValue",
                            "TargetObject": "HKCU\\y",
                            "Image": "C:\\Windows\\x.exe",
                            "ProcessId": "777",
                        },
                    )
                )
            )
            p.flush()
            p.close()
            got = [gt.from_feed_line(line) for line in out.read_bytes().splitlines()]
            self.assertEqual(
                [e.get("origin") for e in got if e["k"] in ("proc", "reg")],
                ["sample", "sample", "tooling"],
            )
            self.assertEqual(p.origins["sample"], 2)
            self.assertIsNone(
                gt.from_feed_line(b'{"k":"proc","pid":1,"origin":"evil"}').get("origin")
            )

    def test_a_batch_frame_carries_many_events_each_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "telemetry.jsonl"
            p = gt.Pump(out)
            p.data(
                frame(
                    {
                        "k": "evs",
                        "e": [ev(1, 1, PROC), {"k": "hello", "boot": 5}, ev(2, 5, PROC), "junk"],
                    }
                )
                + frame(
                    {"k": "evs", "e": [ev(i, 13, {"Image": "x"}) for i in range(gt.MAX_BATCH + 1)]}
                )
            )
            p.flush()
            p.close()
            got = [gt.from_feed_line(line) for line in out.read_bytes().splitlines()]
            self.assertEqual([e["k"] for e in got], ["proc", "proc_exit"])
            self.assertEqual((p.dropped["unknown"], p.dropped["too_long"], p.boot), (2, 1, 0))

    def test_baseline_normalizes_what_changes_between_runs(self):
        b = gt.Baseline(
            {
                "processes": [
                    {
                        "image": "C:\\Windows\\System32\\dllhost.exe",
                        "cmd": "C:\\WINDOWS\\system32\\DllHost.exe /Processid:{3EB3C877-1F16-487C-9050-104DBCD66683}",
                    },
                    {"image": "C:\\Windows\\System32\\svchost.exe", "cmd": "*"},
                ]
            }
        )
        self.assertTrue(
            b.process(
                "C:\\Windows\\System32\\DLLHOST.EXE",
                "C:\\Windows\\System32\\dllhost.exe /Processid:{11111111-2222-3333-4444-555555555555}",
            )
        )
        self.assertTrue(b.process("C:\\Windows\\System32\\svchost.exe", "anything"))
        self.assertFalse(b.process("C:\\Windows\\System32\\cmd.exe", "cmd /c whoami"))
        self.assertEqual(
            gt.norm_baseline("C:\\Users\\s.iverson\\AppData\\Local\\Temp\\RES54E1.tmp 1234"),
            "c:\\users\\*\\appdata\\local\\temp\\res#.tmp #",
        )


if __name__ == "__main__":
    unittest.main()
