"""#4987, #4999: the alarm collector raises after repeated failures, keeps one
issue per problem and closes it; the unit recorder counts and clears."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
ALARMS = ROOT / "ops/alarms"


def load(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


collect = load("alarm_collect", ALARMS / "apiary-alarm-collect.py")
recorder = load("unit_alarm", ALARMS / "apiary-unit-alarm")

OK = {"records": [], "timers_down": []}


class FakeIssues:
    def __init__(self) -> None:
        self.log: list[tuple] = []
        self.open: dict[str, int] = {}

    def open_alarms(self) -> dict[str, int]:
        return dict(self.open)

    def create(self, key: str, title: str, body: str) -> int:
        self.log.append(("open", key))
        self.open[key] = 100 + len(self.log)
        return self.open[key]

    def comment(self, number: int, body: str) -> None:
        self.log.append(("comment", number))

    def close(self, number: int, body: str) -> None:
        self.log.append(("close", number))
        self.open = {k: n for k, n in self.open.items() if n != number}


class CollectorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.state = {"streaks": {}, "issues": {}, "heartbeat": 0}
        self.issues = FakeIssues()
        self.now = 1_000_000

    def round(self, routes=None, **hosts) -> list[tuple]:
        before = len(self.issues.log)
        self.now += 120
        alarms = collect.evaluate(self.state, routes or {}, hosts, self.now)
        collect.sync(self.state, alarms, self.issues, self.now)
        return self.issues.log[before:]

    def test_route_alarms_on_the_third_round_and_clears_on_the_second_good_one(self) -> None:
        bad = {"dashboard": "HTTP 503"}
        self.assertEqual(self.round(bad), [])
        self.assertEqual(self.round(bad), [])
        self.assertEqual(self.round(bad), [("open", "routes")])
        self.assertEqual(self.round(bad), [])
        self.assertEqual(self.round(), [])
        self.assertEqual(self.round(), [("close", 101)])

    def test_a_single_failed_round_is_silent(self) -> None:
        for _ in range(5):
            self.assertEqual(self.round({"dashboard": "HTTP 503"}), [])
            self.assertEqual(self.round(), [])

    def test_an_open_alarm_comments_on_change_but_not_before_30_minutes(self) -> None:
        for _ in range(3):
            self.round({"a": "HTTP 503"})
        self.assertEqual(self.round({"a": "HTTP 503", "b": "HTTP 503"}), [])
        self.now += 1800
        self.assertEqual(self.round({"a": "HTTP 503", "b": "HTTP 503"}), [("comment", 101)])
        self.now += 3600
        self.assertEqual(self.round({"a": "HTTP 503", "b": "HTTP 503"}), [])

    def record(self, failures: int, age: int) -> dict:
        rec = {
            "unit": "x.service",
            "failures": failures,
            "first": self.now + 120 - age,
            "result": "exit-code",
            "exit": "1",
        }
        return {"records": [rec], "timers_down": []}

    def test_unit_needs_three_failures_or_thirty_minutes(self) -> None:
        self.assertEqual(self.round(home=self.record(1, 60)), [])
        self.assertEqual(self.round(home=self.record(2, 600)), [])
        self.assertEqual(self.round(home=self.record(3, 900)), [("open", "unit:home/x.service")])
        self.assertEqual(self.round(home=OK), [("close", 101)])
        self.assertEqual(self.round(home=self.record(1, 1800)), [("open", "unit:home/x.service")])

    def test_a_units_note_reaches_the_alarm_only_when_it_is_plain_words(self) -> None:
        for note, shown in (("file ./state/a.json", True), ("x` @someone", False)):
            report = self.record(3, 900)
            report["records"][0]["note"] = note
            state = {"streaks": {}, "issues": {}, "heartbeat": 0}
            (alarm,) = collect.evaluate(state, {}, {"home": report}, self.now + 120).values()
            self.assertEqual(note in alarm["lines"][0], shown)

    def test_unreachable_host_alarms_and_does_not_close_its_unit_alarms(self) -> None:
        self.round(home=self.record(3, 900))
        logs = [self.round(home=None) for _ in range(5)]
        self.assertEqual(logs, [[], [], [], [], [("open", "host:home")]])

    def test_stopped_timer(self) -> None:
        down = {"records": [], "timers_down": ["x.timer"]}
        self.assertEqual([self.round(home=down) for _ in range(2)], [[], []])
        self.assertEqual(self.round(home=down), [("open", "timer:home/x.timer")])
        self.assertEqual(self.round(home=OK), [("close", 101)])

    def test_lost_state_finds_the_open_issue_instead_of_a_second_one(self) -> None:
        self.issues.open = {"routes": 7}
        for _ in range(3):
            self.round({"a": "HTTP 503"})
        self.assertNotIn(("open", "routes"), self.issues.log)

    def test_route_verdicts(self) -> None:
        route = {"label": "a", "url": "u", "expect": [200]}
        self.assertEqual(collect.route_problem(route, (200, "1.1.1.1")), "")
        self.assertEqual(collect.route_problem(route, (503, "1.1.1.1")), "HTTP 503")
        self.assertIn("no answer", collect.route_problem(route, (0, "")))
        self.assertIn("private address", collect.route_problem(route, (200, "10.8.0.2")))

    def test_own_uplink_down_is_not_a_route_problem(self) -> None:
        config = {"control": "c", "routes": [{"label": "a", "url": "u", "expect": [200]}]}
        self.assertIsNone(collect.check_routes(config, lambda url: (0, "")))
        only_ours = lambda url: (200, "1.1.1.1") if url == "c" else (0, "")  # noqa: E731
        self.assertEqual(list(collect.check_routes(config, only_ours)), ["a"])


class RecorderTest(unittest.TestCase):
    def test_counts_keeps_the_first_time_and_clears_after_a_good_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = {"ActiveState": "failed", "Result": "exit-code", "ExecMainStatus": "1"}
            with (
                mock.patch.object(recorder, "STATE", Path(tmp)),
                mock.patch.object(recorder, "UNITS", Path(tmp) / "none.txt"),
                mock.patch.object(recorder, "show", lambda unit, *props: state),
            ):
                recorder.record("x.service", 10)
                recorder.record("x.service", 20)
                (entry,) = recorder.listing()["records"]
                self.assertEqual((entry["failures"], entry["first"], entry["last"]), (2, 10, 20))
                # A new run resets Result to success before it has succeeded.
                state.update(ActiveState="activating", Result="success")
                self.assertEqual(len(recorder.listing()["records"]), 1)
                state.update(ActiveState="inactive")
                self.assertEqual(recorder.listing()["records"], [])

    def test_a_timer_without_a_next_run_counts_as_down(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "units.txt").write_text("a.service\nb.service\nc.service\n")
            states = {
                "a.timer": ("active", "elapsed"),
                "b.timer": ("active", "waiting"),
                "c.timer": ("active", "running"),
            }

            def show(unit, *props):
                active, sub = states[unit]
                return {"LoadState": "loaded", "ActiveState": active, "SubState": sub}

            with (
                mock.patch.object(recorder, "STATE", Path(tmp)),
                mock.patch.object(recorder, "UNITS", Path(tmp) / "units.txt"),
                mock.patch.object(recorder, "show", show),
            ):
                self.assertEqual(recorder.listing()["timers_down"], ["a.timer"])

    def test_keeps_a_units_note_only_when_it_is_plain_words(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = {"ActiveState": "failed", "Result": "exit-code", "ExecMainStatus": "2"}
            with (
                mock.patch.object(recorder, "STATE", Path(tmp)),
                mock.patch.object(recorder, "UNITS", Path(tmp) / "none.txt"),
                mock.patch.object(recorder, "show", lambda unit, *props: state),
            ):
                note = Path(tmp) / "x.service.note"
                for text, kept in (
                    ("file ./state/a.json\n", "file ./state/a.json"),
                    ("file a` <!-- @someone", None),
                    ("x" * 500, None),
                ):
                    note.write_text(text)
                    recorder.record("x.service", 10)
                    entry = json.loads((Path(tmp) / "x.service.json").read_text())
                    self.assertEqual(entry.get("note"), kept)

    def test_refuses_anything_but_a_service_name(self) -> None:
        with self.assertRaises(SystemExit):
            recorder.record("../../etc/x.service", 0)


class InstallerTest(unittest.TestCase):
    def test_keeps_entries_of_other_installers_and_drops_its_own_old_ones(self) -> None:
        script = (ALARMS / "install-unit-alarm.sh").read_text()
        functions = script[script.index("services() {") : script.index("# systemd may not run")]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for unit in ("ours", "left"):
                (root / f"{unit}.service.d").mkdir()
                (root / f"{unit}.service.d/10-apiary-alarm.conf").touch()
            (root / "wanted").write_text("# list\nours.service\nnew.service  # soon\n")
            (root / "live").write_text(
                "# list\nours.service\nleft.service\nnew.service\nother.service their.timer"
            )
            out = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", functions + '\nothers "$wanted"'],
                env={
                    **os.environ,
                    "systemd": folder,
                    "list": str(root / "live"),
                    "wanted": str(root / "wanted"),
                    "dropin": "10-apiary-alarm.conf",
                },
                capture_output=True,
                text=True,
                check=True,
            ).stdout
        self.assertEqual(out, "other.service their.timer\n")


class WatchTest(unittest.TestCase):
    def rows(self) -> list[list[str]]:
        lines = (ALARMS / "watches.txt").read_text().splitlines()
        return [line.split() for line in lines if line and not line.startswith("#")]

    def test_every_watch_is_known_to_the_runner_and_has_an_alarm(self) -> None:
        runner = (ALARMS / "apiary-watch").read_text()
        for role, name, _ in self.rows():
            self.assertRegex(runner, rf"(?m)^  {re.escape(name)}\)")
            units = (ALARMS / "hosts" / f"{role}.txt").read_text().splitlines()
            self.assertIn(f"apiary-watch@{name}.service", units)

    def test_installer_copies_every_script_the_runner_starts(self) -> None:
        runner = (ALARMS / "apiary-watch").read_text()
        installer = (ALARMS / "install-watches.sh").read_text()
        copied = {
            f"{name}{suffix}"
            for names, suffix in re.findall(r"scripts/\{([^}]+)\}(\S*?)\"? ", installer)
            for name in names.split(",")
        } | set(re.findall(r"scripts/([\w.-]+\.(?:py|sh))\"", installer))
        started = set(re.findall(r"scripts/([\w.-]+\.(?:py|sh))", runner))
        self.assertTrue(started)
        self.assertLessEqual(started, copied)

    def test_memory_watch_covers_the_stacks_of_the_workflow(self) -> None:
        stacks = [
            set(re.findall(r"--stack ([\w-]+)", path.read_text()))
            for path in (
                ALARMS / "apiary-watch",
                ROOT / ".github/workflows/container-memory-watch.yml",
            )
        ]
        self.assertEqual(stacks[0], stacks[1])

    def test_gh_wrapper_drops_a_young_repeat_comment_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "real-gh"
            fake.write_text(
                '#!/bin/bash\n[[ $2 == view ]] && { echo "$LAST"; exit; }\necho "ran $1 $2"\n'
            )
            fake.chmod(0o755)
            shim = Path(tmp) / "gh"
            text = (ALARMS / "bin/gh").read_text()
            self.assertIn("real=/usr/bin/gh\n", text)
            shim.write_text(text.replace("real=/usr/bin/gh", f"real={fake}"))

            def call(*args: str, last: str, hours: str = "6") -> str:
                env = os.environ | {
                    "LAST": last,
                    "GITHUB_REPOSITORY": "o/r",
                    "APIARY_WATCH_COMMENT_HOURS": hours,
                }
                return subprocess.run(
                    ["bash", str(shim), *args], env=env, capture_output=True, text=True, check=True
                ).stdout

            young = subprocess.run(["date", "-u", "+%FT%TZ"], capture_output=True, text=True).stdout
            old = "2020-01-01T00:00:00Z"
            self.assertEqual(call("issue", "comment", "5", last=young), "")
            self.assertEqual(call("issue", "comment", "5", last=old), "ran issue comment\n")
            self.assertEqual(
                call("issue", "comment", "5", last=young, hours="0"), "ran issue comment\n"
            )
            self.assertEqual(call("issue", "close", "5", last=young), "ran issue close\n")

    def test_example_config_loads(self) -> None:
        config = json.loads((ALARMS / "alarm-collect.example.json").read_text())
        for route in config["routes"]:
            self.assertIn("honeypot.example", route["url"])


if __name__ == "__main__":
    unittest.main()
