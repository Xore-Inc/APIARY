#!/usr/bin/env python3
"""Tests for sbx_ids.py (#4369): the container it runs Suricata in (no network,
no capabilities), the live stream of a growing capture (every byte reaches
Suricata, including what is written after the stop request), the offline
fallback, the run's ids record, and ruleset activation. A fake `docker` stands in
for the container runtime: it records its argv and copies stdin into eve.json."""

import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import sbx_ids  # noqa: E402

FAKE_DOCKER = r"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
log = Path(os.environ["FAKE_DOCKER_LOG"])
with log.open("a") as h:
    h.write(json.dumps(sys.argv[1:]) + "\n")
args = sys.argv[1:]
if args[:1] != ["run"]:
    sys.exit(0)
out = next((a.split(":")[0] for a in args if a.endswith(":/out")), None)
source = args[-1]
if os.environ.get("FAKE_DOCKER_FAIL") == "1" and "--name" in args and not args[args.index("--name") + 1].startswith("sbx-ids-offline-"):
    sys.exit(1)
data = sys.stdin.buffer.read()
Path(out, "fed.bin").write_bytes(data)
Path(out, "suricata.log").write_text("Notice: threads: Threads created -> W: 1   Engine started.\n")
alert = {"event_type": "alert", "timestamp": "2026-12-06T04:00:00.000000+0000", "src_ip": "10.10.10.2", "src_port": 40001,
         "dest_ip": "10.10.10.1", "dest_port": 53, "proto": "UDP", "app_proto": "dns",
         "dns": {"queries": [{"rrname": "apiary-ids-selftest.example.com", "rrtype": "A"}]},
         "alert": {"action": "allowed", "gid": 1, "signature_id": 9436901, "rev": 1, "signature": "APIARY sandbox IDS self-test",
                   "category": "Misc activity", "severity": 3, "metadata": {"apiary_issue": ["4369"]}},
         "payload": "AAAA", "payload_printable": "...."}
with Path(out, "eve.json").open("w") as h:
    h.write(json.dumps({"event_type": "stats"}) + "\n")
    h.write(json.dumps(alert) + "\n")
    h.write(json.dumps(dict(alert, src_port=40002)) + "\n")
"""


def write_pcap_header(path: Path) -> bytes:
    data = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
    path.write_bytes(data)
    return data


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        fake = self.tmp / "docker"
        fake.write_text(FAKE_DOCKER)
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        self.log = self.tmp / "docker.log"
        os.environ["FAKE_DOCKER_LOG"] = str(self.log)
        os.environ.pop("FAKE_DOCKER_FAIL", None)
        self.old_docker, sbx_ids.DOCKER = sbx_ids.DOCKER, str(fake)
        self.old_chown, sbx_ids.os.chown = os.chown, lambda *a, **k: None
        self.root = self.tmp / "rules"
        release = self.root / "releases" / "20261206T000000Z-abcdefabcdef"
        release.mkdir(parents=True)
        (release / "suricata.rules").write_text('alert dns any any -> any any (msg:"x"; sid:1;)\n')
        (release / "release.json").write_text(
            json.dumps(
                {
                    "version": release.name,
                    "sha256": "ab" * 32,
                    "rules": 1,
                    "built_at": "2026-12-06T00:00:00Z",
                }
            )
        )
        (self.root / "current").symlink_to(f"releases/{release.name}")

    def tearDown(self):
        sbx_ids.DOCKER = self.old_docker
        sbx_ids.os.chown = self.old_chown

    def calls(self):
        return (
            [json.loads(line) for line in self.log.read_text().splitlines()]
            if self.log.exists()
            else []
        )

    def args(self, cmd, pcap, out, **extra):
        argv = [
            cmd,
            "--pcap",
            str(pcap),
            "--out",
            str(out),
            "--home-net",
            "10.10.10.2",
            "--name",
            "job-1",
            "--root",
            str(self.root),
        ]
        for key, value in extra.items():
            argv += [f"--{key.replace('_', '-')}", str(value)]
        return argv


class ContainerTests(Base):
    def test_detection_container_has_no_network_and_no_capabilities(self):
        release = sbx_ids.active_release(self.root)
        argv = sbx_ids.detect_argv(release, self.tmp / "out", "10.10.10.2", "sbx-ids-x")
        joined = " ".join(argv)
        self.assertIn("--network none", joined)
        self.assertIn("--cap-drop ALL", joined)
        self.assertIn("--security-opt no-new-privileges", joined)
        self.assertIn("--read-only", argv)
        self.assertIn(f"--user {sbx_ids.UID}:{sbx_ids.UID}", joined)
        self.assertNotIn("--cap-add", argv)
        self.assertNotIn("--privileged", argv)
        self.assertNotIn("host", [a.split("=")[-1] for a in argv if a.startswith("--net")])
        self.assertIn(f"{release['dir']}:/rules:ro", argv)
        self.assertIn(f"{sbx_ids.CONFIG}:/cfg/suricata.yaml:ro", argv)
        # Suricata reads a capture; it is never given an interface.
        self.assertEqual(argv[-2:], ["-r", "/dev/stdin"])
        self.assertNotIn("-i", argv[argv.index(sbx_ids.IMAGE) :])
        # The capture itself is never mounted: the host streams it in.
        self.assertFalse(any(a.endswith(":/capture:ro") for a in argv))
        self.assertNotIn("--af-packet", joined)
        self.assertIn("vars.address-groups.HOME_NET=[10.10.10.2]", argv)

    def test_image_is_digest_pinned(self):
        self.assertRegex(
            sbx_ids.IMAGE, r"^ghcr\.io/xore-inc/base-suricata:\d+\.\d+\.\d+@sha256:[0-9a-f]{64}$"
        )
        self.assertEqual(sbx_ids.ENGINE_VERSION, sbx_ids.IMAGE.split(":")[1].split("@")[0])

    def test_config_reads_a_capture_and_never_acts(self):
        text = sbx_ids.CONFIG.read_text()
        for absent in ("af-packet", "nfq", "copy-mode", "ips"):
            self.assertNotIn(f"\n{absent}:", text)
        self.assertIn("checksum-checks: no", text)
        self.assertIn("filename: eve.json", text)

    def test_local_rules_have_unique_sids_in_our_range(self):
        sids = [
            int(line.split("sid:")[1].split(";")[0])
            for line in sbx_ids.LOCAL_RULES.read_text().splitlines()
            if line.startswith("alert ")
        ]
        self.assertEqual(len(sids), len(set(sids)))
        self.assertTrue(all(9436900 <= sid <= 9436999 for sid in sids))
        self.assertIn("apiary-ids-selftest.example.com", sbx_ids.LOCAL_RULES.read_text())


class FollowTests(Base):
    def test_live_stream_reaches_suricata_including_bytes_written_after_the_stop(self):
        pcap = self.tmp / "guest.pcap"
        out = self.tmp / "ids"
        result = {}

        def writer():
            time.sleep(0.5)
            header = write_pcap_header(pcap)
            with pcap.open("ab") as h:
                h.write(b"P1" * 50)
            result["expected"] = header + b"P1" * 50

        threading.Thread(target=writer).start()
        stop_after = threading.Timer(2.0, lambda: os.kill(os.getpid(), 15))
        import signal

        old = signal.getsignal(signal.SIGTERM)
        try:
            stop_after.start()

            # Bytes appended right before the stop must still arrive.
            def late():
                with pcap.open("ab") as h:
                    h.write(b"LATE")

            threading.Timer(1.8, late).start()
            rc = sbx_ids.main(self.args("follow", pcap, out))
        finally:
            signal.signal(signal.SIGTERM, old)
        self.assertEqual(rc, 0)
        fed = (out / "fed.bin").read_bytes()
        self.assertEqual(fed, result["expected"] + b"LATE")
        record = json.loads((out / "summary.json").read_text())
        self.assertEqual((record["status"], record["mode"]), ("ok", "live"))
        self.assertEqual(record["alerts_total"], 2)
        self.assertEqual(record["ruleset"]["version"], "20261206T000000Z-abcdefabcdef")
        self.assertEqual(record["signatures"][0]["count"], 2)
        self.assertEqual(
            record["alerts"][0]["dns"]["queries"][0]["rrname"], "apiary-ids-selftest.example.com"
        )
        self.assertEqual(record["capture"]["bytes"], len(fed))
        self.assertIn("ready_seconds", record)
        self.assertEqual(sum(1 for c in self.calls() if c[0] == "run"), 1)

    def test_failed_live_pass_falls_back_to_offline(self):
        pcap = self.tmp / "network.pcap"
        write_pcap_header(pcap)
        with pcap.open("ab") as h:
            h.write(b"X" * 100)
        out = self.tmp / "ids"
        os.environ["FAKE_DOCKER_FAIL"] = "1"
        import signal

        old = signal.getsignal(signal.SIGTERM)
        try:
            threading.Timer(1.0, lambda: os.kill(os.getpid(), 15)).start()
            sbx_ids.main(self.args("follow", pcap, out))
        finally:
            signal.signal(signal.SIGTERM, old)
        record = json.loads((out / "summary.json").read_text())
        self.assertEqual((record["status"], record["mode"]), ("ok", "offline-after-live"))
        self.assertIn("live pass rc 1", record["live_error"])
        runs = [c for c in self.calls() if c[0] == "run"]
        self.assertTrue(runs[-1][runs[-1].index("--name") + 1].startswith("sbx-ids-offline-"))
        self.assertEqual((out / "fed.bin").read_bytes()[-100:], b"X" * 100)

    def test_offline_on_an_empty_capture_says_so(self):
        out = self.tmp / "ids"
        sbx_ids.main(self.args("offline", self.tmp / "missing.pcap", out))
        record = json.loads((out / "summary.json").read_text())
        self.assertEqual(record["status"], "no-capture")

    def test_no_ruleset_is_recorded_not_raised(self):
        (self.root / "current").unlink()
        out = self.tmp / "ids"
        self.assertEqual(sbx_ids.main(self.args("offline", self.tmp / "x.pcap", out)), 0)
        self.assertEqual(json.loads((out / "facts.json").read_text())["status"], "no-ruleset")

    def test_bad_name_is_refused(self):
        self.assertEqual(
            sbx_ids.main(
                [
                    "offline",
                    "--pcap",
                    "/x",
                    "--out",
                    str(self.tmp / "o"),
                    "--home-net",
                    "10.10.10.2",
                    "--name",
                    "a b",
                ]
            ),
            2,
        )


class SummaryTests(Base):
    def test_oversized_records_lose_bulk_fields_and_the_count_is_kept(self):
        out = self.tmp / "ids"
        out.mkdir()
        (out / "facts.json").write_text(json.dumps({"status": "ok", "mode": "offline"}))
        big = {
            "event_type": "alert",
            "alert": {"signature_id": 5, "signature": "big", "severity": 1},
            "packet": "P" * 10,
            "payload": "A" * (sbx_ids.MAX_RECORD_BYTES + 10),
            "http": {"hostname": "h", "http_response_body": "B"},
        }
        small = {
            "event_type": "alert",
            "alert": {"signature_id": 6, "signature": "small", "severity": 2},
        }
        with (out / "eve.json").open("w") as h:
            h.write(
                json.dumps(big)
                + "\n"
                + "not json\n"
                + json.dumps(small)
                + "\n"
                + json.dumps({"event_type": "anomaly"})
                + "\n"
            )
        record = sbx_ids.summary(out)
        self.assertEqual(record["alerts_total"], 2)
        self.assertEqual(
            record["alerts"][0]["_dropped"], ["packet", "payload", "http.http_response_body"]
        )
        self.assertEqual(record["alerts"][0]["http"], {"hostname": "h"})
        self.assertNotIn("_dropped", record["alerts"][1])
        self.assertEqual(record["by_severity"], {"1": 1, "2": 1})

    def test_alert_count_cap(self):
        out = self.tmp / "ids"
        out.mkdir()
        (out / "facts.json").write_text("{}")
        with (out / "eve.json").open("w") as h:
            for _i in range(sbx_ids.MAX_ALERTS + 5):
                h.write(
                    json.dumps(
                        {"event_type": "alert", "alert": {"signature_id": 1, "signature": "s"}}
                    )
                    + "\n"
                )
        record = sbx_ids.summary(out)
        self.assertEqual(
            (record["alerts_total"], len(record["alerts"]), record["alerts_truncated"]),
            (sbx_ids.MAX_ALERTS + 5, sbx_ids.MAX_ALERTS, True),
        )


class ContainerFolderTests(Base):
    """The container owns its output folder: whatever name it leaves there, the
    host side (root) neither writes through it nor reads what it points at."""

    def setUp(self):
        super().setUp()
        self.out = self.tmp / "ids"
        self.out.mkdir()
        self.outside = self.tmp / "outside.txt"
        self.outside.write_text("untouched")
        self.pcap = self.tmp / "network.pcap"
        write_pcap_header(self.pcap)

    def test_the_offline_log_replaces_a_link(self):
        (self.out / "docker-offline.log").symlink_to(self.outside)
        release = sbx_ids.active_release(self.root)
        code, _ = sbx_ids.offline(self.pcap, self.out, "10.10.10.2", "job-1", release)
        self.assertEqual(code, 0)
        self.assertEqual(self.outside.read_text(), "untouched")
        self.assertFalse((self.out / "docker-offline.log").is_symlink())

    def test_the_live_log_replaces_a_link(self):
        (self.out / "docker.log").symlink_to(self.outside)
        release = sbx_ids.active_release(self.root)
        follower = sbx_ids.Follower(self.pcap, self.out, "10.10.10.2", "job-1", release)
        follower.start()
        self.assertEqual(follower.stop(timeout=20), 0)
        self.assertEqual(self.outside.read_text(), "untouched")

    def test_linked_records_are_not_read(self):
        alert = {"event_type": "alert", "alert": {"signature_id": 1, "signature": "s"}}
        self.outside.write_text(json.dumps(alert) + "\n")
        (self.out / "eve.json").symlink_to(self.outside)
        (self.out / "facts.json").symlink_to(self.outside)
        record = sbx_ids.summary(self.out)
        self.assertEqual((record["alerts_total"], record["eve_file"]), (0, ""))
        self.assertEqual(record["status"], "failed")

    def test_a_pipe_does_not_block(self):
        os.mkfifo(self.out / "suricata.log")
        os.mkfifo(self.out / "eve.json")
        release = sbx_ids.active_release(self.root)
        follower = sbx_ids.Follower(self.pcap, self.out, "10.10.10.2", "job-1", release)
        done = threading.Thread(
            target=lambda: (follower.poll_ready(), sbx_ids.summary(self.out)), daemon=True
        )
        done.start()
        done.join(5)
        self.assertFalse(done.is_alive())
        self.assertEqual(follower.ready_at, 0.0)


class RulesTests(Base):
    def test_update_activates_a_tested_release_and_records_its_version(self):
        fake = Path(sbx_ids.DOCKER)
        # suricata-update in the fake: write the release into the staging mount.
        fake.write_text(
            FAKE_DOCKER.replace(
                'if args[:1] != ["run"]:',
                """if args[-1:] == ["suricata"] and "id" in args:
    print("998"); sys.exit(0)
if "-u" in args and "id" in args:
    print("998"); sys.exit(0)
if "sh" in args and "-c" in args:
    staging = next(a.split(":")[0] for a in args if a.endswith(":/var/lib/suricata"))
    rules = Path(staging, "rules"); rules.mkdir()
    (rules / "suricata.rules").write_text("alert ip any any -> any any (msg:\\"a\\"; sid:1;)\\n# alert ip any any -> any any (msg:\\"b\\"; sid:2;)\\n")
    (rules / "classification.config").write_text("config classification: misc-activity,Misc activity,3\\n")
    cache = Path(staging, "update", "cache"); cache.mkdir(parents=True)
    (cache / "x-emerging.rules.tar.gz").write_bytes(b"tar")
    sys.exit(0)
if "-T" in args:
    sys.exit(0)
if args[:1] != ["run"]:""",
            )
        )
        status = self.tmp / "status" / "suricata-sandbox.json"
        (self.root / "current").unlink()
        result = sbx_ids.update_rules(self.root, status)
        self.assertEqual(result["result"], "activated")
        release = sbx_ids.active_release(self.root)
        self.assertEqual(release["version"], result["version"])
        self.assertEqual(release["rules"], 1)
        self.assertTrue((Path(release["dir"]) / "sandbox.rules").is_file())
        self.assertTrue((Path(release["dir"]) / "threshold.config").is_file())
        self.assertIn("x-emerging.rules.tar.gz", release["source_files"])
        row = json.loads(status.read_text())
        self.assertEqual(
            (row["status"], row["version"], row["counts"]["rules"]), ("ok", result["version"], 1)
        )
        # Unchanged rules keep the release.
        again = sbx_ids.update_rules(self.root, status)
        self.assertEqual((again["result"], again["version"]), ("unchanged", result["version"]))
        # The fetch is the only container with a network; the test runs without one.
        runs = [c for c in self.calls() if c[0] == "run"]
        test_runs = [c for c in runs if "-T" in c]
        self.assertTrue(test_runs and all("none" == c[c.index("--network") + 1] for c in test_runs))

    def test_failed_update_keeps_the_active_release(self):
        fake = Path(sbx_ids.DOCKER)
        fake.write_text('#!/bin/sh\n[ "$2" = --rm ] && echo 998 && exit 0\nexit 3\n')
        status = self.tmp / "status.json"
        before = sbx_ids.active_release(self.root)
        result = sbx_ids.update_rules(self.root, status)
        self.assertEqual(result["result"], "error")
        self.assertEqual(sbx_ids.active_release(self.root)["version"], before["version"])
        row = json.loads(status.read_text())
        self.assertEqual((row["status"], row["version"]), ("failed", before["version"]))


if __name__ == "__main__":
    unittest.main()
