#!/usr/bin/env python3
"""Pin scripts/live-file-drift-check.py (#4264): which files it watches, what
counts as drift (and what only as a deploy that has not happened yet), that a
file it cannot read never reads as a healthy one, and that the report carries
no file content."""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "live-file-drift-check.py"

_spec = importlib.util.spec_from_file_location("live_file_drift_check", SCRIPT)
ldc = importlib.util.module_from_spec(_spec)
sys.modules["live_file_drift_check"] = ldc  # dataclasses resolve annotations through it
_spec.loader.exec_module(ldc)

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
REPO_BYTES = b"services:\n  a:\n    image: x:1\n"
SECRET_LIVE = (
    "services:\n  a:\n    image: x:1\n    environment:\n      TOKEN: hunter2-not-for-an-issue\n"
)


def watch(**kw) -> ldc.Watch:
    base = {
        "host": "vps",
        "name": "docker-compose.yml",
        "live_path": "/root/vps/docker-compose.yml",
        "repo": "Xore-Inc/APIARY",
        "repo_path": "vps/docker-compose.yml",
    }
    base.update(kw)
    return ldc.Watch(**base)


def live_of(data: bytes) -> tuple[str, int]:
    return ldc.sha256(data), len(data)


class WatchListTest(unittest.TestCase):
    def test_the_vps_compose_is_always_watched_and_required(self) -> None:
        (w,) = ldc.static_watches("Xore-Inc/APIARY")
        self.assertEqual(
            (w.host, w.live_path, w.repo_path),
            ("vps", "/root/vps/docker-compose.yml", "vps/docker-compose.yml"),
        )
        self.assertTrue(w.required)

    def test_syncs_become_watches_and_swarm_stacks_do_not(self) -> None:
        syncs = [
            {
                "targetType": "project",
                "projectName": "honeypot-http",
                "composePath": "arcane/home/honeypot-http/compose.yml",
                "branch": "main",
                "repository": {"url": "https://github.com/Xore/APIARY.git"},
            },
            {
                "targetType": "project",
                "projectName": "ml-worker",
                "composePath": "ml-worker/docker-compose.yml",
                "branch": "main",
                "repository": {"url": "https://github.com/Xore/APIARY.git"},
            },
            {
                "targetType": "swarm_stack",
                "name": "kibana",
                "composePath": "swarm/stacks/kibana/stack.yml",
                "repository": {"url": "https://github.com/Xore/APIARY.git"},
            },
            {
                "targetType": "project",
                "projectName": "apiary-dashboard",
                "composePath": "arcane/home/apiary-dashboard/compose.yml",
                "branch": "main",
                "repository": {"url": "https://github.com/Xore/apiary-dashboard.git"},
            },
        ]
        watches = ldc.watches_from_syncs(syncs, "Xore-Inc/APIARY")
        self.assertEqual(
            [w.name for w in watches], ["apiary-dashboard", "honeypot-http", "ml-worker"]
        )
        by_name = {w.name: w for w in watches}
        self.assertEqual(
            by_name["honeypot-http"].live_path, "/var/dockge/stacks/honeypot-http/compose.yml"
        )
        self.assertEqual(
            by_name["ml-worker"].live_path, "/var/dockge/stacks/ml-worker/docker-compose.yml"
        )
        self.assertIn(
            "/var/dockge/stacks/ml-worker/compose.yml", by_name["ml-worker"].alt_live_paths
        )
        self.assertEqual(by_name["apiary-dashboard"].repo, "Xore/apiary-dashboard")
        self.assertFalse(any(w.required for w in watches))

    def test_two_syncs_of_one_project_are_one_watch(self) -> None:
        sync = {
            "targetType": "project",
            "projectName": "technitium",
            "composePath": "technitium/compose.yml",
            "branch": "main",
            "repository": {"url": "https://github.com/Xore/APIARY.git"},
        }
        self.assertEqual(len(ldc.watches_from_syncs([sync, dict(sync), dict(sync)], "x/y")), 1)

    def test_repo_slug(self) -> None:
        self.assertEqual(
            ldc.repo_slug("https://github.com/Xore-Inc/APIARY.git", "f/f"), "Xore-Inc/APIARY"
        )
        self.assertEqual(ldc.repo_slug("git@github.com:Xore/APIARY.git", "f/f"), "Xore/APIARY")
        self.assertEqual(ldc.repo_slug("https://gitlab.example/x/y.git", "f/f"), "f/f")
        self.assertEqual(ldc.repo_slug("", "f/f"), "f/f")


class HostFileManifestTest(unittest.TestCase):
    """#4418: the installed host files are watched from scripts/host-files.manifest."""

    def test_rows_become_required_watches_on_their_host(self) -> None:
        got = ldc.parse_manifest(
            "# c\n\nhomeserver\t/opt/x/a.py\tanalysis/a.py\nvps\t/etc/b.service\tvps/b.service\n",
            "Xore-Inc/APIARY",
            {},
        )
        self.assertEqual({w.repo for w in got}, {"Xore-Inc/APIARY"})
        self.assertEqual(
            [(w.host, w.name, w.repo_path, w.required) for w in got],
            [
                (ldc.HOMESERVER_HOST, "/opt/x/a.py", "analysis/a.py", True),
                (ldc.VPS_HOST, "/etc/b.service", "vps/b.service", True),
            ],
        )

    def test_a_module_row_is_read_at_the_pinned_commit(self) -> None:
        row = "homeserver\t/opt/a.py\to/n:feeds/a.py\n"
        (w,) = ldc.parse_manifest(row, "Xore-Inc/APIARY", {"n": {"commit": "a" * 40}})
        self.assertEqual((w.repo, w.repo_path, w.branch), ("o/n", "feeds/a.py", "a" * 40))
        self.assertEqual(w.pinned_in, "Xore-Inc/APIARY")

    def test_a_module_row_without_a_full_pin_is_refused(self) -> None:
        row = "homeserver\t/opt/a.py\to/n:feeds/a.py\n"
        for lock in ({}, {"n": {}}, {"n": {"commit": "main"}}, {"n": {"commit": "a" * 40 + "\n"}}):
            with self.subTest(lock=lock), self.assertRaisesRegex(ValueError, "does not pin o/n"):
                ldc.parse_manifest(row, "Xore-Inc/APIARY", lock)

    def test_a_malformed_row_is_refused_not_skipped(self) -> None:
        for bad in (
            "homeserver\t/opt/a.py",
            "elsewhere\t/opt/a.py\ta.py",
            "homeserver\topt/a.py\ta.py",
            "homeserver\t/opt/a.py\t../a.py",
        ):
            with self.assertRaises(ValueError):
                ldc.parse_manifest(bad, "Xore-Inc/APIARY", {})

    def test_the_shipped_manifest_names_files_that_exist_and_no_duplicates(self) -> None:
        text = (ROOT / "scripts" / "host-files.manifest").read_text()
        lock = json.loads((ROOT / "modules/lock.json").read_text())
        rows = ldc.parse_manifest(text, "Xore-Inc/APIARY", lock)
        self.assertGreater(len(rows), 100)
        self.assertEqual(len({(w.host, w.live_path) for w in rows}), len(rows))
        for w in rows:
            if w.repo == "Xore-Inc/APIARY":
                self.assertTrue((ROOT / w.repo_path).is_file(), w.repo_path)


class PinnedFileAgeTest(unittest.TestCase):
    """The grace of a module's file starts when the pin brought its content."""

    OLD, NEW = "a" * 40, "b" * 40
    MERGED = NOW - timedelta(days=9)  # in the module, long before the pin moved
    MOVED = NOW - timedelta(hours=2)

    def changed(self, files: dict, pin_before: dict, moved: bool = True) -> datetime | None:
        def last_commit(repo, path, ref, until=None):
            if path != ldc.LOCK_PATH:
                return "f" * 40, self.MERGED
            before = ("1" * 40, NOW - timedelta(days=5))
            return before if until or not moved else ("2" * 40, self.MOVED)

        def github_file(repo, path, ref):
            return json.dumps(pin_before).encode() if path == ldc.LOCK_PATH else files.get(ref)

        watch = ldc.Watch(
            "h", "/opt/a", "/opt/a", "o/n", "a", branch=self.NEW, pinned_in="Xore-Inc/APIARY"
        )
        with (
            mock.patch.object(ldc, "last_commit", side_effect=last_commit),
            mock.patch.object(ldc, "github_file", side_effect=github_file),
        ):
            return ldc.repo_last_change(watch, NOW - timedelta(hours=24))

    def test_new_content_counts_from_the_pin(self) -> None:
        pin = {"n": {"commit": self.OLD}}
        self.assertEqual(self.changed({self.OLD: b"1", self.NEW: b"2"}, pin), self.MOVED)

    def test_a_pin_that_moves_without_changing_the_file_gives_no_new_grace(self) -> None:
        pin = {"n": {"commit": self.OLD}}
        self.assertEqual(self.changed({self.OLD: b"2", self.NEW: b"2"}, pin), self.MERGED)

    def test_an_old_pin_gives_no_grace(self) -> None:
        pin = {"n": {"commit": self.OLD}}
        got = self.changed({self.OLD: b"1", self.NEW: b"2"}, pin, moved=False)
        self.assertEqual(got, self.MERGED)

    def test_a_module_pinned_for_the_first_time_counts_from_its_pin(self) -> None:
        self.assertEqual(self.changed({self.NEW: b"2"}, {}), self.MOVED)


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
        self.assertEqual(
            ldc.classify(watch(), live_of(b"o"), REPO_BYTES, self.recent, NOW, 1).state, "drift"
        )

    def test_a_missing_required_live_file_is_unreadable_not_healthy(self) -> None:
        self.assertEqual(
            ldc.classify(watch(required=True), None, REPO_BYTES, self.old, NOW, 24).state,
            "unreadable",
        )

    def test_a_missing_optional_live_file_is_absent_not_drift(self) -> None:
        self.assertEqual(ldc.classify(watch(), None, REPO_BYTES, self.old, NOW, 24).state, "absent")

    def test_an_unreadable_repo_file_is_unreadable(self) -> None:
        self.assertEqual(
            ldc.classify(watch(), live_of(b"x"), None, None, NOW, 24).state, "unreadable"
        )

    def test_an_unknown_commit_date_is_not_a_reason_to_stay_quiet(self) -> None:
        self.assertEqual(
            ldc.classify(watch(), live_of(b"x"), REPO_BYTES, None, NOW, 24).state, "drift"
        )


class LiveSideTest(unittest.TestCase):
    """#5657: which side of a difference is behind."""

    PIN, HEAD = "a" * 40, "b" * 40

    def side(self, live: bytes, history: dict, pinned: bool = False, expected: str = "c3") -> str:
        """`history`: commit -> content on the branch, newest first."""

        def github_file(repo, path, ref):
            return history.get(ref)

        target = watch(
            repo="o/n", branch=self.PIN if pinned else "main", pinned_in="o/r" if pinned else ""
        )
        with (
            mock.patch.object(ldc, "github_file", side_effect=github_file),
            mock.patch.object(ldc, "history", return_value=list(history)),
            mock.patch.object(ldc, "last_commit", return_value=(expected, NOW)),
        ):
            return ldc.live_side(target, ldc.sha256(live))

    HISTORY = {"c3": b"three", "c2": b"two", "c1": b"one"}

    def test_an_earlier_version_on_the_branch(self) -> None:
        self.assertEqual(self.side(b"two", self.HISTORY), "an earlier version (`c2`)")

    def test_newer_than_the_pin(self) -> None:
        got = self.side(b"three", self.HISTORY, pinned=True, expected="c2")
        self.assertEqual(got, "newer than the pin (`c3`)")

    def test_older_than_the_pin(self) -> None:
        got = self.side(b"one", self.HISTORY, pinned=True, expected="c2")
        self.assertEqual(got, "an earlier version (`c1`)")

    def test_no_version_of_the_branch(self) -> None:
        self.assertEqual(self.side(b"edited", self.HISTORY), "none of the last 3 versions")

    def test_a_history_that_cannot_be_read_says_so(self) -> None:
        self.assertEqual(self.side(b"two", {}), "could not be determined")
        broken = {"c3": b"three", "c2": None}
        self.assertEqual(self.side(b"one", broken), "could not be determined")

    def test_a_slow_history_never_stops_the_run(self) -> None:
        late = ldc.subprocess.TimeoutExpired("gh", 60)
        with mock.patch.object(ldc, "history", side_effect=late):
            self.assertEqual(ldc.live_side(watch(), "0" * 64), "could not be determined")

    def test_the_report_carries_it(self) -> None:
        result = ldc.Result(watch(), "drift", live_side="an earlier version (`c2`)")
        self.assertIn("an earlier version (`c2`) |", ldc.render([result], 24, "host"))


class ReportTest(unittest.TestCase):
    def results(self):
        drift = ldc.classify(
            watch(), live_of(SECRET_LIVE.encode()), REPO_BYTES, NOW - timedelta(days=3), NOW, 24
        )
        drift.changed_lines = ldc.changed_line_count(REPO_BYTES.decode(), SECRET_LIVE)
        same = ldc.classify(
            watch(name="b", live_path="/b"), live_of(REPO_BYTES), REPO_BYTES, None, NOW, 24
        )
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
        pending = ldc.classify(
            watch(), live_of(b"z"), REPO_BYTES, NOW - timedelta(hours=1), NOW, 24
        )
        self.assertEqual(ldc.drift_set([pending]), ldc.drift_set([]))


class FakeGitHub:
    """One alarm issue, as the check sees it through `gh`."""

    def __init__(self, issue: dict | None = None):
        self.issue = issue
        self.comments: list[dict] = list((issue or {}).pop("comments", []))
        self.calls: list[str] = []
        self.fail_writes = False
        self.tick = 0

    def say(self, login: str, body: str) -> None:
        self.tick += 1
        self.comments.append(
            {
                "author": {"login": login},
                "body": body,
                "createdAt": f"2026-12-02T{self.tick // 60:02d}:{self.tick % 60:02d}:00Z",
            }
        )

    def __call__(self, *args: str) -> str:
        if args[0] == "api":
            return "".join(json.dumps(c) + "\n" for c in self.comments)
        verb = args[1]
        if verb == "list":
            return json.dumps([self.issue] if self.issue else [])
        if self.fail_writes:
            raise SystemExit(2)
        self.calls.append(verb)
        if verb == "create":
            body = Path(args[args.index("--body-file") + 1]).read_text()
            self.issue = {
                "number": 9,
                "author": {"login": "Xore"},
                "body": body,
                "createdAt": "2026-12-01T00:00:00Z",
            }
        elif verb == "comment":
            self.say("Xore", Path(args[args.index("--body-file") + 1]).read_text())
        elif verb == "close":
            self.issue, self.comments = None, []
        return ""

    def run(self, results, failed=(), skipped=()) -> list[str]:
        before = len(self.calls)
        body = ldc.render(results, 24, "host", [*failed, *skipped])
        with (
            mock.patch.object(ldc, "gh", self),
            mock.patch.object(ldc, "run"),
            mock.patch("builtins.print"),
        ):
            ldc.publish("o/r", results, body, "host", list(failed), list(skipped))
        return self.calls[before:]


def state(name: str, kind: str = "drift") -> list:
    return [ldc.Result(watch(), kind, live_sha=name * 64)]


LIST_MISSING = "the list of host files could not be read"


class PublishTest(unittest.TestCase):
    def test_an_outsiders_comment_cannot_silence_the_alarm(self) -> None:
        marker = f"<!-- {ldc.MARKER}{ldc.drift_set(state('a'))} -->"
        for login, commented in (("someone", True), ("Xore", False), ("github-actions", False)):
            hub = FakeGitHub({"number": 9, "author": {"login": "Xore"}, "body": ""})
            hub.say(login, marker)
            self.assertEqual("comment" in hub.run(state("a")), commented, login)

    def test_an_outsiders_issue_is_not_the_alarm_issue(self) -> None:
        hub = FakeGitHub({"number": 9, "author": {"login": "someone"}, "body": ""})
        self.assertEqual(hub.run(state("a")), ["create"])

    def test_the_same_state_twice_is_reported_once(self) -> None:
        hub = FakeGitHub()
        self.assertEqual(hub.run(state("a")), ["create"])
        self.assertEqual(hub.run(state("a")), [])

    def test_a_state_that_comes_back_is_reported_again(self) -> None:
        hub = FakeGitHub()
        hub.run(state("a"))
        self.assertEqual(hub.run(state("b")), ["comment"])
        self.assertEqual(hub.run(state("a")), ["comment"])
        self.assertEqual(hub.run(state("a")), [])

    def test_newest_means_by_time_not_by_place_in_the_answer(self) -> None:
        hub = FakeGitHub()
        hub.run(state("a"))
        hub.run(state("b"))
        hub.run(state("a"))
        hub.comments.reverse()
        self.assertEqual(hub.run(state("a")), [])

    def test_a_comment_without_a_report_or_by_somebody_else_changes_nothing(self) -> None:
        hub = FakeGitHub()
        hub.run(state("a"))
        hub.say("Xore", "handled by hand")
        hub.say("someone", f"<!-- {ldc.MARKER}{ldc.drift_set(state('b'))} -->")
        self.assertEqual(hub.run(state("a")), [])

    def test_a_report_that_was_not_accepted_is_sent_again(self) -> None:
        hub = FakeGitHub()
        hub.run(state("a"))
        hub.fail_writes = True
        with self.assertRaises(SystemExit):
            hub.run(state("b"))
        hub.fail_writes = False
        self.assertEqual(hub.run(state("b")), ["comment"])

    def test_an_alarm_stays_open_while_something_is_unchecked(self) -> None:
        for failed, skipped in (([LIST_MISSING], []), ([], ["--vps-only"])):
            hub = FakeGitHub()
            hub.run(state("a"))
            self.assertEqual(hub.run(state("a", "same"), failed, skipped), ["comment"])
            self.assertIn(
                (failed + skipped)[0], hub.comments[-1]["body"], "the report names the gap"
            )
            self.assertEqual(hub.run(state("a", "same"), failed, skipped), [])
            self.assertIsNotNone(hub.issue)

    def test_a_complete_clean_run_closes_once(self) -> None:
        hub = FakeGitHub()
        hub.run(state("a"))
        self.assertEqual(hub.run(state("a", "same")), ["close"])
        self.assertEqual(hub.run(state("a", "same")), [])

    def test_a_source_that_cannot_be_read_is_an_alarm_of_its_own(self) -> None:
        hub = FakeGitHub()
        self.assertEqual(hub.run(state("a", "same"), [LIST_MISSING]), ["create"])
        self.assertEqual(hub.run(state("a", "same"), [LIST_MISSING]), [])

    def test_a_narrowed_run_with_nothing_wrong_opens_nothing(self) -> None:
        hub = FakeGitHub()
        self.assertEqual(hub.run(state("a", "same"), skipped=["--no-host-files"]), [])

    def test_the_same_drift_with_a_gap_is_a_new_state(self) -> None:
        hub = FakeGitHub()
        hub.run(state("a"))
        self.assertEqual(hub.run(state("a"), [LIST_MISSING]), ["comment"])
        self.assertEqual(hub.run(state("a")), ["comment"])


class WholeRunTest(unittest.TestCase):
    """main() against one alarm issue."""

    def main(self, hub: FakeGitHub, kind: str, sha: str = "a", syncs=None) -> None:
        with (
            mock.patch.object(ldc, "fetch_syncs", side_effect=syncs, return_value=[]),
            mock.patch.object(ldc, "host_file_watches", return_value=[]),
            mock.patch.object(ldc, "sweep", return_value=state(sha, kind)),
            mock.patch.object(ldc, "gh", hub),
            mock.patch.object(ldc, "run"),
            mock.patch("builtins.print"),
        ):
            ldc.main([])

    def test_a_missing_list_does_not_close_the_alarm(self) -> None:
        hub = FakeGitHub()
        self.main(hub, "drift")
        self.main(hub, "same", syncs=RuntimeError("no key"))
        self.assertIsNotNone(hub.issue)
        self.main(hub, "same")
        self.assertIsNone(hub.issue)

    def test_a_returning_drift_is_reported(self) -> None:
        hub = FakeGitHub()
        for sha in ("a", "b", "a"):
            self.main(hub, "drift", sha)
        self.assertEqual(hub.calls, ["create", "comment", "comment"])


class CoverageTest(unittest.TestCase):
    """Every way of not looking reaches publish()."""

    def gaps(self, *argv: str, syncs=None, host=None, watches=None) -> tuple[list, list]:
        with (
            mock.patch.object(ldc, "fetch_syncs", side_effect=syncs, return_value=[]),
            mock.patch.object(
                ldc, "host_file_watches", side_effect=host, return_value=watches or []
            ),
            mock.patch.object(
                ldc, "sweep", return_value=[ldc.Result(watch(), "same", live_sha="a" * 64)]
            ),
            mock.patch.object(ldc, "publish") as publish,
            mock.patch("builtins.print"),
        ):
            ldc.main(list(argv))
        return publish.call_args.args[4], publish.call_args.args[5]

    def test_a_full_run_has_no_gap(self) -> None:
        self.assertEqual(self.gaps(), ([], []))

    def test_each_unreadable_list_is_a_failure(self) -> None:
        for kw in ({"syncs": RuntimeError("no key")}, {"host": RuntimeError("no file")}):
            failed, skipped = self.gaps(**kw)
            self.assertEqual((len(failed), skipped), (1, []), kw)

    def test_each_narrowing_option_is_skipped_coverage(self) -> None:
        for argv in (
            ["--vps-only"],
            ["--no-host-files"],
            ["--ignore", "docker-compose.yml"],
        ):
            other = watch(name="other", live_path="/other")
            failed, skipped = self.gaps(*argv, watches=[other])
            self.assertEqual((failed, len(skipped)), ([], 1), argv)

    def test_an_ignored_name_that_matches_nothing_narrows_nothing(self) -> None:
        self.assertEqual(self.gaps("--ignore", "no-such-file"), ([], []))


class MainTest(unittest.TestCase):
    def run_main(self, states: list[str], argv=("--vps-only", "--dry-run"), syncs_error=False):
        results = [ldc.Result(watch(name=f"w{i}"), state) for i, state in enumerate(states)]
        patches = [mock.patch.object(ldc, "sweep", return_value=results)]
        if syncs_error:
            patches.append(
                mock.patch.object(ldc, "fetch_syncs", side_effect=RuntimeError("no key"))
            )
        with (
            patches[0],
            mock.patch("builtins.print"),
            mock.patch.object(ldc, "host_file_watches", return_value=[]),
        ):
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
