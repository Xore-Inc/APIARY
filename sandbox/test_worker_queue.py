"""APIARY#4582: runs of one sample queued together each execute.

Four runs of one ELF were queued within 90 s. The second was queued under the
sample's hash and then failed as an "invalid request", because the first run's
completion removed the shared sample; the third and fourth found that job name
taken and were dropped as "already queued". A job is now named by its run, and
the shared sample stays until no queued or running job needs it.
"""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKER = HERE / "worker.sh"
SHA = "b" * 64

RUNNER = """#!/usr/bin/env bash
# Stand-in for run-linux-sample.sh: records which job ran and whether its
# sample was there, then reports a result directory with a report.
set -euo pipefail
sample=$2
options=${4:-}
run=$(jq -r '.options.run_id // ""' "$options" 2>/dev/null || true)
printf '%s %s\\n' "$run" "$([[ -f $sample ]] && echo present || echo missing)" >>"$RUN_LOG"
result="$SANDBOX_ROOT/results/linux-$run"
mkdir -p "$result"
echo '{}' >"$result/report.json"
echo "RESULT_DIR=$result"
"""

EXPORT = """#!/usr/bin/env bash
# Stand-in for export-result.py: --request R --result D --output O.
set -euo pipefail
jq --arg job "$(basename "$4")" '{job: $job, sha256: .sha256, run_id: .run_options.run_id}' "$2" >"$6"
"""


class WorkerQueueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.root = base / "root"
        self.libexec = base / "libexec"
        self.libexec.mkdir()
        for name, body in (
            ("run-linux-sample.sh", RUNNER),
            ("export-result.py", EXPORT),
            ("status-export.py", "#!/bin/sh\nexit 0\n"),
        ):
            path = self.libexec / name
            # nosemgrep: AIK_py_LFI -- test fixture: tmpdir path, hardcoded name
            path.write_text(body)
            path.chmod(0o755)
        inbox = self.root / "inbox"
        for name in ("queued", "samples"):
            (inbox / name).mkdir(parents=True)
        (inbox / "samples" / SHA).write_bytes(b"\x7fELF")
        self.run_log = base / "runs.log"
        self.env = dict(
            os.environ,
            SANDBOX_ROOT=str(self.root),
            SANDBOX_LIBEXEC=str(self.libexec),
            WORKER_LOCK=str(base / "worker.lock"),
            RUN_LOG=str(self.run_log),
        )

    def tearDown(self):
        self.tmp.cleanup()

    def queue(self, name, run_id):
        job = {"version": 1, "sha256": SHA, "requested_at": "2026-12-12T22:55:00Z"}
        if run_id:
            job["run_options"] = {"run_id": run_id, "network_mode": "fakenet"}
        # nosemgrep: AIK_py_LFI -- test fixture: tmpdir path, literal job name
        (self.root / "inbox" / "queued" / name).write_text(json.dumps(job))

    def run_worker(self):
        return subprocess.run(
            ["bash", str(WORKER)], env=self.env, capture_output=True, text=True, timeout=60
        )

    def test_every_queued_run_of_one_sample_executes_with_its_sample(self):
        for run in ("run_a", "run_b", "run_c"):
            self.queue(f"{SHA}-{run}.json", run)
        res = self.run_worker()
        self.assertEqual(res.returncode, 0, res.stderr)
        runs = sorted(self.run_log.read_text().splitlines())
        self.assertEqual(runs, ["run_a present", "run_b present", "run_c present"])
        completed = sorted(p.name for p in (self.root / "inbox" / "completed").iterdir())
        self.assertEqual(completed, [f"{SHA}-run_a.json", f"{SHA}-run_b.json", f"{SHA}-run_c.json"])
        self.assertEqual(list((self.root / "inbox" / "failed").iterdir()), [])
        self.assertFalse(
            (self.root / "inbox" / "samples" / SHA).exists(), "sample removed after the last run"
        )
        exports = sorted(
            json.loads(p.read_text())["run_id"] for p in (self.root / "export").glob("linux-*.json")
        )
        self.assertEqual(exports, ["run_a", "run_b", "run_c"], "one result per run")

    def test_a_plain_capture_job_keeps_its_name(self):
        self.queue(f"{SHA}.json", "")
        res = self.run_worker()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.root / "inbox" / "completed" / f"{SHA}.json").exists())

    def test_a_job_named_for_another_sample_is_refused(self):
        self.queue(f"{'c' * 64}-run_a.json", "run_a")
        res = self.run_worker()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.root / "inbox" / "failed" / f"{'c' * 64}-run_a.json").exists())
        self.assertFalse(self.run_log.exists(), "nothing ran")


if __name__ == "__main__":
    unittest.main()
