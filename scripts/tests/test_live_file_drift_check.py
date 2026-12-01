#!/usr/bin/env python3
"""Pin scripts/live-file-drift-check.py (#4264): which files it watches, what
counts as drift (and what only as a deploy that has not happened yet), that a
file it cannot read never reads as a healthy one, and that the report carries
no file content."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "live-file-drift-check.py"

_spec = importlib.util.spec_from_file_location("live_file_drift_check", SCRIPT)
ldc = importlib.util.module_from_spec(_spec)
sys.modules["live_file_drift_check"] = ldc  # dataclasses resolve annotations through it
_spec.loader.exec_module(ldc)

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
REPO_BYTES = b"services:\n  a:\n    image: x:1\n"
SECRET_LIVE = "services:\n  a:\n    image: x:1\n    environment:\n      TOKEN: hunter2-not-for-an-issue\n"


def watch(**kw) -> "ldc.Watch":
    base = dict(host="vps", name="docker-compose.yml", live_path="/root/vps/docker-compose.yml",
                repo="Xore-Inc/APIARY", repo_path="vps/docker-compose.yml")
    base.update(kw)
    return ldc.Watch(**base)


def live_of(data: bytes) -> tuple[str, int]:
    return ldc.sha256(data), len(data)


class WatchListTest(unittest.TestCase):
    def test_the_vps_compose_is_always_watched_and_required(self) -> None:
        (w,) = ldc.static_watches("Xore-Inc/APIARY")
        self.assertEqual((w.host, w.live_path, w.repo_path), ("vps", "/root/vps/docker-compose.yml", "vps/docker-compose.yml"))
        self.assertTrue(w.required)

    def test_syncs_become_watches_and_swarm_stacks_do_not(self) -> None:
        syncs = [
            {"targetType": "project", "projectName": "honeypot-http", "composePath": "arcane/home/honeypot-http/compose.yml",
             "branch": "main", "repository": {"url": "https://github.com/Xore/APIARY.git"}},
            {"targetType": "project", "projectName": "ml-worker", "composePath": "ml-worker/docker-compose.yml",
             "branch": "main", "repository": {"url": "https://github.com/Xore/APIARY.git"}},
            {"targetType": "swarm_stack", "name": "kibana", "composePath": "swarm/stacks/kibana/stack.yml",
             "repository": {"url": "https://github.com/Xore/APIARY.git"}},
            {"targetType": "project", "projectName": "apiary-dashboard", "composePath": "arcane/home/apiary-dashboard/compose.yml",
             "branch": "main", "repository": {"url": "https://github.com/Xore/apiary-dashboard.git"}},
        ]
        watches = ldc.watches_from_syncs(syncs, "Xore-Inc/APIARY")
        self.assertEqual([w.name for w in watches], ["apiary-dashboard", "honeypot-http", "ml-worker"])
        by_name = {w.name: w for w in watches}
        self.assertEqual(by_name["honeypot-http"].live_path, "/var/dockge/stacks/honeypot-http/compose.yml")
        self.assertEqual(by_name["ml-worker"].live_path, "/var/dockge/stacks/ml-worker/docker-compose.yml")
        self.assertIn("/var/dockge/stacks/ml-worker/compose.yml", by_name["ml-worker"].alt_live_paths)
        self.assertEqual(by_name["apiary-dashboard"].repo, "Xore/apiary-dashboard")
        self.assertFalse(any(w.required for w in watches))

    def test_two_syncs_of_one_project_are_one_watch(self) -> None:
        sync = {"targetType": "project", "projectName": "unsloth", "composePath": "arcane/home/unsloth/compose.yml",
                "branch": "main", "repository": {"url": "https://github.com/Xore/APIARY.git"}}
        self.assertEqual(len(ldc.watches_from_syncs([sync, dict(sync), dict(sync)], "x/y")), 1)

    def test_repo_slug(self) -> None:
        self.assertEqual(ldc.repo_slug("https://github.com/Xore-Inc/APIARY.git", "f/f"), "Xore-Inc/APIARY")
        self.assertEqual(ldc.repo_slug("git@github.com:Xore/APIARY.git", "f/f"), "Xore/APIARY")
        self.assertEqual(ldc.repo_slug("https://gitlab.example/x/y.git", "f/f"), "f/f")
        self.assertEqual(ldc.repo_slug("", "f/f"), "f/f")


class ClassifyTest(unittest.TestCase):
    old = NOW - timedelta(days=3)
    recent = NOW - timedelta(hours=2)

    def test_identical_is_same(self) -> None:
        r = ldc.classify(watch(), live_of(REPO_BYTES), REPO_BYTES, self.old, NOW, 24)
        self.assertEqual(r.state, "same")

    def test_a_difference_in_a_long_settled_repo_file_is_drift(self) -> None:
        r = ldc.classify(watch(), live_of(b"other"), REPO_BYTES, self.old, NOW, 24)
        self.assertEqual(r.state, "drift")

    def test_a_difference_right_after_a_merge_is_only_pending(self) -> None:
        r = ldc.classify(watch(), live_of(b"other"), REPO_BYTES, self.recent, NOW, 24)
        self.assertEqual(r.state, "pending")

    def test_the_grace_is_adjustable(self) -> None:
        self.assertEqual(ldc.classify(watch(), live_of(b"o"), REPO_BYTES, self.recent, NOW, 1).state, "drift")

    def test_a_missing_required_live_file_is_unreadable_not_healthy(self) -> None:
        self.assertEqual(ldc.classify(watch(required=True), None, REPO_BYTES, self.old, NOW, 24).state, "unreadable")

    def test_a_missing_optional_live_file_is_absent_not_drift(self) -> None:
        self.assertEqual(ldc.classify(watch(), None, REPO_BYTES, self.old, NOW, 24).state, "absent")

    def test_an_unreadable_repo_file_is_unreadable(self) -> None:
        self.assertEqual(ldc.classify(watch(), live_of(b"x"), None, None, NOW, 24).state, "unreadable")

    def test_an_unknown_commit_date_is_not_a_reason_to_stay_quiet(self) -> None:
        self.assertEqual(ldc.classify(watch(), live_of(b"x"), REPO_BYTES, None, NOW, 24).state, "drift")


class ReportTest(unittest.TestCase):
    def results(self):
        drift = ldc.classify(watch(), live_of(SECRET_LIVE.encode()), REPO_BYTES, NOW - timedelta(days=3), NOW, 24)
        drift.changed_lines = ldc.changed_line_count(REPO_BYTES.decode(), SECRET_LIVE)
        same = ldc.classify(watch(name="b", live_path="/b"), live_of(REPO_BYTES), REPO_BYTES, None, NOW, 24)
        return [drift, same]

    def test_the_report_names_the_drift_and_carries_no_content(self) -> None:
        body = ldc.render(self.results(), 24, "hermes")
        self.assertIn("### Drifted", body)
        self.assertIn("docker-compose.yml", body)
        self.assertNotIn("hunter2", body)
        self.assertNotIn("TOKEN", body)
        self.assertNotIn("image: x:1", body)
        self.assertIn("2", body)  # the differing-line count is there
        self.assertIn(f"live-file-drift-set:{ldc.drift_set(self.results())}", body)

    def test_changed_lines_counts_only_changes(self) -> None:
        self.assertEqual(ldc.changed_line_count("a\nb\n", "a\nb\n"), 0)
        self.assertEqual(ldc.changed_line_count("a\nb\n", "a\nc\nd\n"), 3)

    def test_the_set_marker_changes_with_the_drift_and_not_with_noise(self) -> None:
        one = self.results()
        again = self.results()
        self.assertEqual(ldc.drift_set(one), ldc.drift_set(again))
        again[0].live_sha = "f" * 64
        self.assertNotEqual(ldc.drift_set(one), ldc.drift_set(again))
        pending = ldc.classify(watch(), live_of(b"z"), REPO_BYTES, NOW - timedelta(hours=1), NOW, 24)
        self.assertEqual(ldc.drift_set([pending]), ldc.drift_set([]))


class MainTest(unittest.TestCase):
    def run_main(self, states: list[str], argv=("--vps-only", "--dry-run"), syncs_error=False):
        results = [ldc.Result(watch(name=f"w{i}"), state) for i, state in enumerate(states)]
        patches = [mock.patch.object(ldc, "sweep", return_value=results)]
        if syncs_error:
            patches.append(mock.patch.object(ldc, "fetch_syncs", side_effect=RuntimeError("no key")))
        with patches[0], mock.patch("builtins.print"):
            if syncs_error:
                with patches[1]:
                    return ldc.main(list(argv))
            return ldc.main(list(argv))

    def test_clean_run_exits_zero(self) -> None:
        self.assertEqual(self.run_main(["same", "pending", "absent"]), 0)

    def test_drift_exits_one(self) -> None:
        self.assertEqual(self.run_main(["same", "drift"]), 1)

    def test_an_unreadable_file_exits_one(self) -> None:
        self.assertEqual(self.run_main(["unreadable"]), 1)

    def test_a_run_that_could_not_list_the_homeserver_stacks_is_not_clean(self) -> None:
        self.assertEqual(self.run_main(["same"], argv=("--dry-run",), syncs_error=True), 2)


if __name__ == "__main__":
    unittest.main()
