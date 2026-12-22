"""APIARY#4582: runs of one sample queued together each execute.

Four runs of one ELF were queued within 90 s. The second was queued under the
sample's hash and then failed as an "invalid request", because the first run's
completion removed the shared sample; the third and fourth found that job name
taken and were dropped as "already queued". A job is now named by its run, and
the shared sample stays until no queued or running job needs it.
"""

import json
import os
import shutil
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

    def stand_in_netgw(self, busy_answers):
        """A netgw.py stand-in whose egress-holder answers "windows" busy_answers
        times, then nothing (#4641)."""
        counter = Path(self.tmp.name) / "holder-calls"
        # nosemgrep: AIK_py_LFI -- test fixture: tmpdir path, hardcoded name
        (self.libexec / "netgw.py").write_text(
            "import os, sys\n"
            f"counter = {str(counter)!r}\n"
            "n = int(open(counter).read()) if os.path.exists(counter) else 0\n"
            "open(counter, 'w').write(str(n + 1))\n"
            f"if sys.argv[1:] == ['egress-holder', 'linux'] and n < {busy_answers}:\n"
            "    print('windows')\n"
        )
        self.env.update(WORKER_EGRESS_POLL_SECS="0")
        return counter

    def queue_mode(self, run_id, mode):
        job = {
            "version": 1,
            "sha256": SHA,
            "requested_at": "2026-12-14T05:19:00Z",
            "run_options": {"run_id": run_id, "network_mode": mode},
        }
        # nosemgrep: AIK_py_LFI -- test fixture: tmpdir path, literal job name
        (self.root / "inbox" / "queued" / f"{SHA}-{run_id}.json").write_text(json.dumps(job))

    def test_a_guarded_job_waits_while_the_other_route_holds_the_egress_gateway(self):
        self.stand_in_netgw(busy_answers=3)
        self.queue_mode("run_g", "guarded")
        self.queue_mode("run_i", "isolated")
        res = self.run_worker()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(
            self.run_log.read_text().splitlines(),
            ["run_i present", "run_g present"],
            "the isolated job does not wait; the guarded one runs once the gateway is free",
        )
        self.assertEqual(list((self.root / "inbox" / "failed").iterdir()), [])
        self.assertEqual(res.stderr.count("leaving"), 1, "announced once, not every poll")
        self.assertIn("in use by the windows sandbox", res.stderr)

    def test_a_waiting_job_stays_queued_when_the_pass_ends(self):
        self.stand_in_netgw(busy_answers=10**6)
        self.env.update(WORKER_EGRESS_PASS_SECS="0")
        self.queue_mode("run_g", "tor")
        res = self.run_worker()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.root / "inbox" / "queued" / f"{SHA}-run_g.json").exists())
        self.assertFalse(self.run_log.exists(), "nothing ran")

    def test_past_the_wait_cap_a_job_is_no_longer_held_back(self):
        self.stand_in_netgw(busy_answers=10**6)
        self.env.update(WORKER_EGRESS_WAIT_SECS="0")
        self.queue_mode("run_g", "guarded")
        res = self.run_worker()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.run_log.read_text().splitlines(), ["run_g present"])

    def import_pcap(self, docker_ps):
        """worker.sh's import_pcap with a docker stand-in; returns (result, exec argv)."""
        shutil.copy(HERE.parent / "scripts" / "lib" / "task-container.sh", self.libexec)
        log = Path(self.tmp.name) / "docker.log"
        docker = Path(self.tmp.name) / "docker"
        # nosemgrep: AIK_py_LFI -- test fixture: tmpdir path, hardcoded name
        docker.write_text(
            "#!/bin/sh\n"
            f'if [ "$1" = ps ]; then case "$*" in {docker_ps} esac; exit 0; fi\n'
            f"printf '%s\\n' \"$@\" >>'{log}'\n"
        )
        docker.chmod(0o755)
        source = WORKER.read_text()
        function = source[source.index("import_pcap() {") :]
        function = function[: function.index("\n}\n") + 3]
        result = subprocess.run(
            ["bash", "-c", f"libexec=$1\n{function}\nimport_pcap job1 {SHA}", "-", self.libexec],
            env=dict(self.env, PATH=f"{self.tmp.name}:{os.environ['PATH']}"),
            capture_output=True,
            text=True,
            timeout=30,
        )
        return result, log.read_text().splitlines() if log.exists() else []

    def test_the_pcap_goes_to_the_running_arkime_task(self):
        """#5002: the import exec'd into the stopped Compose container."""
        result, argv = self.import_pcap(
            "*service.name=elk_arkime-capture*) echo elk_arkime-capture.1.abc;;"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(argv[:2], ["exec", "elk_arkime-capture.1.abc"])
        self.assertEqual(argv[-2:], ["job1", SHA])
        self.assertIn("arkime_es_basic_auth", "\n".join(argv), "exec has no start-command env")

    def test_no_running_arkime_is_a_reported_failure(self):
        result, argv = self.import_pcap("*) ;;")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(argv, [])
        self.assertIn("elk_arkime-capture", result.stderr)

    def test_the_helper_is_installed_with_the_worker(self):
        for name in ("install-worker.sh", "install-run-targets.sh"):
            self.assertIn("scripts/lib/task-container.sh", (HERE / name).read_text())
        self.assertNotIn("docker exec hp-", WORKER.read_text())


if __name__ == "__main__":
    unittest.main()
