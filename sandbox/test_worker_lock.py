"""#4443: a queued job is never stranded when the worker finds its lock busy.

The worker used `flock -n` and exited at once when another holder (the netgw
gate, grow-desktop-disk.sh, an operator's maintenance flock) had the lock, and
the path unit (PathChanged on the directory) never fired again, so the job sat
in inbox/queued/ until someone started the worker by hand.
"""

import configparser
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKER = HERE / "worker.sh"
PATH_UNIT = HERE / "honeypot-sandbox-worker.path"
JOB = "a" * 64 + ".json"


class WorkerLockTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "root"
        (self.root / "inbox" / "queued").mkdir(parents=True)
        (self.root / "inbox" / "queued" / JOB).write_text("{}")
        self.lock = self.base / "worker.lock"

    def tearDown(self):
        self.tmp.cleanup()

    def run_worker(self, wait):
        env = dict(
            os.environ,
            SANDBOX_ROOT=str(self.root),
            WORKER_LOCK=str(self.lock),
            WORKER_LOCK_WAIT_SECS=str(wait),
        )
        return subprocess.run(
            ["bash", str(WORKER)], env=env, capture_output=True, text=True, timeout=30
        )

    def test_busy_lock_waits_then_leaves_the_job_queued(self):
        holder = subprocess.Popen(["flock", str(self.lock), "sleep", "10"])
        try:
            deadline = time.time() + 5
            while time.time() < deadline:  # wait until the holder really has it
                if subprocess.run(["flock", "-n", str(self.lock), "true"]).returncode != 0:
                    break
                time.sleep(0.05)
            started = time.monotonic()
            res = self.run_worker(1)
            waited = time.monotonic() - started
        finally:
            holder.kill()
            holder.wait()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertGreaterEqual(
            waited, 0.9, "the worker must wait for the lock, not give up at once"
        )
        self.assertIn("worker lock busy", res.stderr)
        self.assertTrue(
            (self.root / "inbox" / "queued" / JOB).exists(),
            "the job must stay queued for the next trigger",
        )
        self.assertFalse(
            (self.root / "inbox" / "running").exists(), "nothing may run without the lock"
        )

    def test_lock_released_during_the_wait_is_taken(self):
        holder = subprocess.Popen(["flock", str(self.lock), "sleep", "0.5"])
        try:
            time.sleep(0.2)
            env = dict(
                os.environ,
                SANDBOX_ROOT=str(self.root),
                WORKER_LOCK=str(self.lock),
                WORKER_LOCK_WAIT_SECS="5",
            )
            # Stop the script right after it takes the lock: it would go on to
            # create its directories, which is what this checks.
            res = subprocess.run(
                [
                    "bash",
                    "-c",
                    f'set -e; mkdir() {{ command mkdir "$@"; exit 7; }}; source {WORKER}',
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
        finally:
            holder.wait()
        self.assertEqual(res.returncode, 7, res.stderr)
        self.assertNotIn("worker lock busy", res.stderr)

    def test_path_unit_rearms_while_a_job_is_queued(self):
        cfg = configparser.ConfigParser(strict=False, interpolation=None)
        cfg.optionxform = str
        cfg.read(PATH_UNIT)
        path = dict(cfg["Path"])
        self.assertEqual(
            path.get("PathExistsGlob"), "/var/lib/honeypot-sandbox/inbox/queued/*.json"
        )
        self.assertNotIn("PathChanged", path, "PathChanged on the directory loses wake-ups (#4443)")
        self.assertEqual(path.get("Unit"), "honeypot-sandbox-worker.service")

    def test_writers_publish_jobs_by_rename(self):
        # PathExistsGlob matches *.json only, so a job must appear complete.
        for writer in ("submit-capture.sh", "process-web-requests.sh"):
            text = (HERE / writer).read_text()
            self.assertRegex(
                text,
                r'mv -f "\$[^"]*\.json\.new" "\$[^"]*\.json"|mv -f "\$request\.new" "\$request"',
                writer,
            )


if __name__ == "__main__":
    unittest.main()
