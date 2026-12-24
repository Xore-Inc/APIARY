#!/usr/bin/env python3
"""#4369: the Windows runner's handle on sbx_ids.py follow (winsbx.Ids): one
process spawn at the start, the `eve` feed path, and the run's ids record at the
end; a missing IDS is recorded, never raised."""

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import winsbx  # noqa: E402

FAKE_FOLLOW = r"""#!/usr/bin/env python3
import json, signal, sys, time
from pathlib import Path
args = sys.argv[1:]
out = Path(args[args.index("--out") + 1])
out.mkdir(parents=True, exist_ok=True)
Path(out.parent, "argv.json").write_text(json.dumps(args))
stop = []
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
while not stop:
    time.sleep(0.05)
(out / "summary.json").write_text(json.dumps({"status": "ok", "mode": "live", "alerts_total": 1, "alerts": [{"event_type": "alert"}]}))
"""


class IdsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.old = winsbx.IDS_PY

    def tearDown(self):
        winsbx.IDS_PY = self.old

    def test_missing_ids_is_recorded(self):
        winsbx.IDS_PY = self.tmp / "absent.py"
        ids = winsbx.Ids(self.tmp, self.tmp / "guest.pcap", "job")
        self.assertIsNone(ids.proc)
        self.assertEqual(ids.eve, "")
        record = ids.stop()
        self.assertEqual(record["status"], "off")
        self.assertIn("not installed", record["error"])

    def test_follow_is_started_with_the_guest_address_and_stopped_into_a_record(self):
        fake = self.tmp / "sbx_ids.py"
        fake.write_text(FAKE_FOLLOW)
        winsbx.IDS_PY = fake
        ids = winsbx.Ids(self.tmp, self.tmp / "guest.pcap", "windows job/1")
        self.assertIsNotNone(ids.proc)
        self.assertEqual(ids.eve, str(self.tmp / "ids" / "eve.json"))
        self.assertLess(ids.spawn_ms, 2000)
        for _ in range(100):
            if (self.tmp / "argv.json").exists():
                break
            time.sleep(0.05)
        argv = json.loads((self.tmp / "argv.json").read_text())
        self.assertEqual(argv[0], "follow")
        self.assertEqual(argv[argv.index("--home-net") + 1], winsbx.GUEST_IP)
        self.assertEqual(argv[argv.index("--name") + 1], "windows-job-1")
        self.assertEqual(argv[argv.index("--pcap") + 1], str(self.tmp / "guest.pcap"))
        record = ids.stop(timeout=20)
        self.assertEqual((record["status"], record["alerts_total"]), ("ok", 1))
        self.assertIn("start_overhead_ms", record)
        self.assertEqual(
            json.loads((self.tmp / "ids" / "summary.json").read_text())["start_overhead_ms"],
            record["start_overhead_ms"],
        )

    def test_the_record_is_not_written_through_a_link(self):
        fake = self.tmp / "sbx_ids.py"
        fake.write_text("")  # ends without a summary, like a killed follow
        winsbx.IDS_PY = fake
        outside = self.tmp / "outside.txt"
        outside.write_text("untouched")
        (self.tmp / "ids").mkdir()
        (self.tmp / "ids" / "summary.json").symlink_to(outside)
        ids = winsbx.Ids(self.tmp, self.tmp / "guest.pcap", "job")
        self.assertEqual(ids.stop(timeout=20)["status"], "failed")
        self.assertEqual(outside.read_text(), "untouched")
        self.assertEqual(
            json.loads((self.tmp / "ids" / "summary.json").read_text())["status"], "failed"
        )


if __name__ == "__main__":
    unittest.main()
