"""Tests for the Linux route's recorded replay (#4568): the feed and streams
linux_replay.py writes from a finished run's result and export, for the Linux
guests (strace tree) and the Android guest (process lists, logcat); the
analyst's input log; the CPU/RAM samples of a host process tree; and the
recorder's command-fed frames. Real files, no mocks."""

import json
import os
import sys
import tempfile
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
    live_common,
    live_feed,
    load,
    udp,
)

bridge = load("live_bridge")
linux_replay = load("linux_replay")
# The host's country database is a live path: these tests run without one (#4172).
linux_replay.live_feed._GEO[:] = [None]
# The recorder's work directory, outside the host's /var/lib.
os.environ.setdefault("SANDBOX_RECORDING_WORK", tempfile.mkdtemp(prefix="rec-work-"))
recorder = load("recorder")

RUN = "run_" + "c" * 16
JOB = "linux-20261213T010101Z-0123456789ab"


def result_dir(tmp: Path) -> Path:
    result = tmp / "results" / JOB
    result.mkdir(parents=True)
    pcap = Pcap(result / "network.pcap")
    pcap.add(eth(ipv4(GUEST, SERVER, 17, udp(5353, 53, dns_query("evil.example")))))
    http_exchange(pcap)
    pcap.close()
    (result / "stats.jsonl").write_text(json.dumps({"t": 1_700_000_000.5, "cpu_pct": 12.5}) + "\n")
    (result / "input.jsonl").write_text(
        json.dumps(
            {
                "t": 1_700_000_001.0,
                "run_id": RUN,
                "actor": "alice",
                "kind": "click",
                "button": "left",
                "x": 10,
                "y": 20,
            }
        )
        + "\n"
        + json.dumps(
            {"t": 1_700_000_002.0, "run_id": RUN, "actor": "alice", "kind": "keys", "count": 5}
        )
        + "\nnot json\n"
    )
    (result / "replay-state.json").write_text(
        json.dumps(
            {
                "version": 1,
                "route": "linux-sandbox",
                "run_id": RUN,
                "job": JOB,
                "interactive": True,
                "control": {"control_mode": "manual"},
                "feeds": {
                    "pcap": str(result / "network.pcap"),
                    "stats_log": str(result / "stats.jsonl"),
                    # Outside the result directory: never read.
                    "eve": "/etc/passwd",
                },
            }
        )
    )
    return result


def read_feed(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


class LinuxReplay(unittest.TestCase):
    def test_desktop_run_replays_its_strace_tree_files_and_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            result = result_dir(tmp)
            out = tmp / "export"
            out.mkdir()
            export = {
                "run_id": RUN,
                "guest_image": "ubuntu-desktop",
                "payload_started_at": "2023-11-14T22:13:20.010Z",
                "process_tree": [
                    {
                        "pid": 100,
                        "ppid": 0,
                        "image": "/opt/honeypot/input/sample",
                        "command_line": "sample --x",
                        "user": "anna",
                        "started_at": "2023-11-14T22:13:20.020000Z",
                        "ended_at": "2023-11-14T22:13:21.500000Z",
                        "origin": "sample",
                    },
                    {"pid": 101, "image": "/bin/sh", "started_at": ""},
                ],
                "files_written": [
                    {
                        "path": "/home/anna/marker.txt",
                        "at": "2023-11-14T22:13:20Z",
                        "op": "written",
                    },
                    # A file the run touched whose mtime is months old: not in the replay.
                    {"path": "/home/anna/.bashrc", "at": "2023-02-01T00:00:00Z", "op": "written"},
                ],
            }
            (out / f"{JOB}.json.new").write_text(json.dumps(export))
            (result / "host-started-at.txt").write_text("2023-11-14T22:13:10Z\n")
            (result / "finished-at.txt").write_text("2023-11-14T22:13:40Z\n")
            facts = linux_replay.record(result, out / f"{JOB}.json.new", out, JOB)
            self.assertTrue(facts["recorded"], facts)
            self.assertNotIn("eve", facts["sources"])
            feed = read_feed(out / f"{JOB}.feed.jsonl")
            hello = feed[0]
            self.assertEqual(hello["route"], "linux-sandbox")
            self.assertEqual(hello["run"], RUN)
            self.assertIn("strace", hello["sources"]["processes"]["note"])
            kinds = [e["k"] for e in feed]
            for kind in ("proc", "proc_exit", "file", "action", "stats", "dns", "http"):
                self.assertIn(kind, kinds)
            proc = next(e for e in feed if e["k"] == "proc")
            self.assertEqual((proc["pid"], proc["name"], proc["origin"]), (100, "sample", "sample"))
            actions = [e["action"] for e in feed if e["k"] == "action"]
            self.assertEqual(actions, ["payload start", "input click", "input keys"])
            paths = [e["path"] for e in feed if e["k"] == "file"]
            self.assertEqual(paths, ["/home/anna/marker.txt"])
            times = [live_feed._event_time(e) for e in feed[1:-1]]
            self.assertEqual(times, sorted(times))
            self.assertEqual(feed[-1]["k"], "end")
            streams = list(out.glob(f"{JOB}.stream-tcp-*.jsonl"))
            self.assertEqual(len(streams), 1)
            self.assertEqual(facts["streams"]["files"], 1)

    def test_android_run_replays_ps_logcat_and_app_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            result = result_dir(tmp)
            (result / "android").mkdir()
            (result / "android" / "package.txt").write_text("org.example.app\n")
            (result / "android" / "logcat.txt").write_text(
                "--------- beginning of main\n"
                "2023-11-14 22:13:20.100 +0000  500  520 I ActivityManager: Start proc 900:org.example.app/u0a190 for activity\n"
                "2023-11-14 23:13:20.200 +0100  900  900 W Example : started\n"
                "2023-11-14 22:13:20.300  777  777 I Other   : unrelated line\n"
                "2023-11-14 22:13:20.400  901  901 I Probe   : APIARY-TEST token=abc\n"
            )
            out = tmp / "export"
            out.mkdir()
            export = {
                "run_id": RUN,
                "guest_image": "android14",
                "process_tree": [
                    {
                        "pid": 900,
                        "ppid": 300,
                        "image": "org.example.app",
                        "user": "u0_a190",
                        "started_at": "2023-11-14T22:13:20.150000Z",
                        "ended_at": "",
                        "origin": "sample",
                    }
                ],
                "files_written": [
                    {
                        "path": "/data/data/org.example.app/files/marker.txt",
                        "at": "2023-11-14T22:13:21Z",
                        "process": "org.example.app",
                    }
                ],
            }
            (out / "e.json").write_text(json.dumps(export))
            facts = linux_replay.record(result, out / "e.json", out, JOB)
            self.assertTrue(facts["recorded"], facts)
            feed = read_feed(out / f"{JOB}.feed.jsonl")
            gsys = [e for e in feed if e["k"] == "gsys"]
            self.assertEqual([e["pid"] for e in gsys], [500, 900, 901])
            self.assertEqual(gsys[1]["origin"], "sample")
            self.assertEqual(gsys[0]["origin"], "system")
            self.assertIn("logcat", feed[0]["sources"]["processes"]["note"])
            files = [e for e in feed if e["k"] == "file"]
            self.assertEqual(files[0]["origin"], "sample")

    def test_bad_job_and_missing_export_record_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            self.assertFalse(linux_replay.record(tmp, tmp / "none.json", tmp, "../x")["recorded"])
            self.assertFalse(linux_replay.record(tmp, tmp / "none.json", tmp, JOB)["recorded"])

    def test_old_results_without_a_state_file_use_their_own_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            result = result_dir(tmp)
            (result / "replay-state.json").unlink()
            state = linux_replay.state_for(result, {"run_id": RUN}, JOB)
            self.assertEqual(set(state["feeds"]), {"pcap", "stats_log", "guest_net"})
            self.assertEqual(state["run_id"], RUN)


class InputLog(unittest.TestCase):
    def test_bridge_logs_clicks_and_key_counts_never_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            gate = bridge.InputGate(
                True, route="linux-sandbox", run_id=RUN, control_dir=d, actor="alice"
            )
            gate.record_pointer(1, 50, 60)
            gate.record_pointer(1, 51, 61)  # held, not a new click
            gate.record_pointer(0, 51, 61)
            for _ in range(3):
                gate.record_key(True)
                gate.record_key(False)
            gate.flush_keys()
            log = live_common.control_path("linux-sandbox", "input.jsonl", d)
            entries = [json.loads(line) for line in log.read_text().splitlines()]
            self.assertEqual([e["kind"] for e in entries], ["click", "keys"])
            self.assertEqual(
                (entries[0]["x"], entries[0]["y"], entries[0]["button"]), (50, 60, "left")
            )
            self.assertEqual(entries[1]["count"], 3)
            self.assertNotIn("keysym", log.read_text())

    def test_runner_takes_only_its_own_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            other = "run_" + "e" * 16
            live_common.append_input("linux-sandbox", {"t": 1, "run_id": RUN, "kind": "click"}, d)
            live_common.append_input("linux-sandbox", {"t": 2, "run_id": other, "kind": "click"}, d)
            out = d / "input.jsonl"
            self.assertEqual(live_common.take_inputs("linux-sandbox", RUN, out, d), 1)
            self.assertEqual(json.loads(out.read_text())["run_id"], RUN)
            left = live_common.control_path("linux-sandbox", "input.jsonl", d).read_text()
            self.assertIn(other, left)
            self.assertNotIn(RUN, left)
            self.assertEqual(live_common.take_inputs("linux-sandbox", other, d / "o.jsonl", d), 1)
            self.assertFalse(live_common.control_path("linux-sandbox", "input.jsonl", d).exists())


class HostSamples(unittest.TestCase):
    def test_process_tree_stats_read_this_process(self):
        values = live_feed.proc_tree_stats(f"{os.getpid()}:4")
        self.assertEqual(values["vcpu.current"], "4")
        self.assertGreater(int(values["balloon.rss"]), 0)
        self.assertGreaterEqual(int(values["cpu.time"]), 0)
        stats = live_feed.Stats(f"{os.getpid()}:4", live_feed.proc_tree_stats)
        self.assertEqual(stats.sample(1.0)["vcpus"], 4)
        self.assertEqual(live_feed.proc_tree_stats("999999999"), {})
        self.assertEqual(live_feed.proc_tree_stats("x"), {})


class CommandFrames(unittest.TestCase):
    def test_a_command_feeds_png_frames_and_anything_else_is_refused(self):
        png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
        rec = recorder.Recorder(
            "android14",
            Path("/nonexistent/x.webm"),
            frame_argv=[sys.executable, "-c", f"import sys; sys.stdout.buffer.write({png!r})"],
        )
        try:
            self.assertEqual(rec._screenshot(), png)
            self.assertTrue(rec._domain_running())
            rec.frame_argv = [sys.executable, "-c", "print('not a png')"]
            self.assertIsNone(rec._screenshot())
            self.assertEqual(rec.last_shot_error, "no PNG")
        finally:
            import shutil

            shutil.rmtree(rec._work, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
