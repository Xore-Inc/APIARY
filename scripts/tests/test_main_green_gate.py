"""#4308 main-green-gate: the required "Main is green" check and its re-sync, against a fake gh."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "main-green-gate.py"
_spec = importlib.util.spec_from_file_location("main_green_gate", SCRIPT)
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)
mhw = gate.mhw

GREEN, RED = "a" * 40, "b" * 40


def run(sha, conclusion, rid, event="push", created="2026-12-02T10:00:00Z"):
    return {
        "databaseId": rid,
        "headSha": sha,
        "conclusion": conclusion,
        "url": f"u/{rid}",
        "createdAt": created,
        "event": event,
    }


def ago(minutes):
    return (datetime.now(UTC) - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def job(minutes, status="queued", label="self-hosted"):
    return {
        "name": "Go",
        "status": status,
        "labels": [label],
        "created_at": ago(minutes),
        "html_url": "u",
    }


class FakeGh:
    """runs: workflow file -> list of run dicts (newest first). prs: open PRs."""

    def __init__(self, runs, prs=(), labels=(), gate_runs=None, waiting=()):
        self.runs, self.prs, self.labels = runs, list(prs), list(labels)
        self.gate_runs, self.calls = gate_runs or {}, []
        self.waiting = list(waiting)  # jobs of one unfinished quality.yml run of main

    def __call__(self, *args):
        a = list(args)
        if a[:2] == ["run", "list"]:
            wf = a[a.index("--workflow") + 1]
            if wf == gate.GATE_WORKFLOW:
                return json.dumps(self.gate_runs.get(a[a.index("--commit") + 1], []))
            status = a[a.index("--status") + 1]
            if status != "completed":
                hit = self.waiting and wf == "quality.yml" and status == "in_progress"
                return json.dumps([{"databaseId": 900, "startedAt": ago(300)}] if hit else [])
            return json.dumps(self.runs.get(wf, []))
        if a[0] == "api" and "/runs/900/jobs?" in a[1]:
            return json.dumps([{"jobs": self.waiting}])
        if a[0] == "api" and "/jobs?" in a[1]:
            assert "--paginate" in a and "--slurp" in a
            return json.dumps([{"jobs": [{"name": "Scan base images", "conclusion": "failure"}]}])
        if a[:2] == ["pr", "view"]:
            return json.dumps({"labels": [{"name": n} for n in self.labels]})
        if a[:2] == ["pr", "list"]:
            return json.dumps(self.prs)
        if a[0] == "api" and "/compare/" in a[1]:
            return json.dumps({"commits": []})
        self.calls.append(a)
        return ""


def all_green():
    return {wf: [run(GREEN, "success", i + 1)] for i, wf in enumerate(mhw.WORKFLOWS)}


def quality_red():
    runs = all_green()
    runs["quality.yml"] = [
        run(RED, "failure", 50, created="2026-12-02T11:00:00Z"),
        run(GREEN, "success", 49, created="2026-12-02T09:00:00Z"),
    ]
    return runs


def scan_red():
    runs = all_green()
    runs["image-security-scan.yml"] = [
        run(RED, "failure", 50, event="schedule", created="2026-12-02T11:00:00Z"),
        run(GREEN, "success", 49, created="2026-11-01T11:00:00Z"),
    ]
    return runs


class GateTests(unittest.TestCase):
    def go(self, fake, *argv):
        with (
            mock.patch.object(mhw, "gh", fake),
            mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "o/r"}),
        ):
            return gate.main(list(argv))

    def test_green_main_passes(self):
        self.assertEqual(self.go(FakeGh(all_green()), "check", "--pr", "7"), 0)

    def test_red_main_blocks_an_ordinary_pr(self):
        self.assertEqual(self.go(FakeGh(quality_red()), "check", "--pr", "7"), 1)

    def test_a_scheduled_red_run_counts(self):
        runs = all_green()
        runs["security.yml"] = [run(RED, "failure", 50, event="schedule")]
        self.assertEqual(self.go(FakeGh(runs), "check", "--pr", "7"), 1)

    def test_cancelled_run_does_not_decide(self):
        runs = quality_red()
        runs["quality.yml"].insert(0, run("c" * 40, "cancelled", 51))
        runs["quality.yml"].insert(0, run("d" * 40, "success", 52, created="2026-12-02T12:00:00Z"))
        self.assertEqual(self.go(FakeGh(runs), "check", "--pr", "7"), 0)

    def test_every_gated_workflow_can_block(self):
        for wf in gate.GATE_WORKFLOWS:
            runs = all_green()
            runs[wf] = [run(RED, "failure", 99)]
            self.assertEqual(self.go(FakeGh(runs), "check", "--pr", "7"), 1, wf)

    def test_the_base_image_scan_is_alarmed_but_not_gated_until_3923_closes(self):
        # Pinned on purpose: widen GATE_WORKFLOWS when #3923 is closed (and
        # make this test assert it), not before -- see GATE_WORKFLOWS.
        self.assertNotIn("image-security-scan.yml", gate.GATE_WORKFLOWS)
        self.assertIn("image-security-scan.yml", mhw.WORKFLOWS)
        self.assertEqual(self.go(FakeGh(scan_red()), "check", "--pr", "7"), 0)

    def test_fixes_main_label_lets_the_repair_merge(self):
        self.assertEqual(
            self.go(FakeGh(quality_red(), labels=["fixes-main"]), "check", "--pr", "7"), 0
        )

    def test_main_waiting_for_our_runners_blocks(self):
        for waiting, code in (
            (job(50), 1),
            (job(40), 0),
            (job(50, status="in_progress"), 0),
            (job(50, label="ubuntu-latest"), 0),
        ):
            with self.subTest(waiting=waiting):
                fake = FakeGh(all_green(), waiting=[waiting])
                self.assertEqual(self.go(fake, "check", "--pr", "7"), code)

    def test_the_message_says_what_to_do_when_main_waits(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.go(FakeGh(all_green(), waiting=[job(50)]), "check", "--pr", "7")
        for part in ("::error::", "actions/runners", "CI_OWN_RUNNERS", "docs/CI-CD.md"):
            self.assertIn(part, out.getvalue())

    def test_the_repair_may_merge_while_main_waits(self):
        fake = FakeGh(all_green(), labels=["fixes-main"], waiting=[job(50)])
        self.assertEqual(self.go(fake, "check", "--pr", "7"), 0)

    def test_other_labels_do_not(self):
        self.assertEqual(
            self.go(FakeGh(quality_red(), labels=["ops", "bug"]), "check", "--pr", "7"), 1
        )


class RerunTests(unittest.TestCase):
    def go(self, fake):
        with (
            mock.patch.object(mhw, "gh", fake),
            mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "o/r"}),
        ):
            return gate.main(["rerun"])

    def prs(self):
        return [
            {"number": 1, "headRefOid": "1" * 40, "labels": []},
            {"number": 2, "headRefOid": "2" * 40, "labels": [{"name": "fixes-main"}]},
            {"number": 3, "headRefOid": "3" * 40, "labels": []},
        ]

    def test_main_turned_red_flips_green_gates_except_the_repair(self):
        gate_runs = {
            "1" * 40: [{"databaseId": 11, "conclusion": "success", "status": "completed"}],
            "2" * 40: [{"databaseId": 12, "conclusion": "success", "status": "completed"}],
            "3" * 40: [{"databaseId": 13, "conclusion": "failure", "status": "completed"}],
        }
        fake = FakeGh(quality_red(), self.prs(), gate_runs=gate_runs)
        self.assertEqual(self.go(fake), 0)
        self.assertEqual([c[2] for c in fake.calls if c[:2] == ["run", "rerun"]], ["11"])

    def test_main_recovered_flips_red_gates(self):
        gate_runs = {
            "1" * 40: [{"databaseId": 11, "conclusion": "failure", "status": "completed"}],
            "3" * 40: [{"databaseId": 13, "conclusion": "success", "status": "completed"}],
        }
        fake = FakeGh(all_green(), self.prs(), gate_runs=gate_runs)
        self.go(fake)
        self.assertEqual([c[2] for c in fake.calls if c[:2] == ["run", "rerun"]], ["11"])

    def test_running_and_missing_gates_are_left_alone(self):
        gate_runs = {"1" * 40: [{"databaseId": 11, "conclusion": None, "status": "in_progress"}]}
        fake = FakeGh(quality_red(), self.prs(), gate_runs=gate_runs)
        self.go(fake)
        self.assertEqual([c for c in fake.calls if c[:2] == ["run", "rerun"]], [])


if __name__ == "__main__":
    unittest.main()
