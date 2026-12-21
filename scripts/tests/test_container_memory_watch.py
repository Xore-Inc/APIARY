#!/usr/bin/env python3
"""scripts/container-memory-watch.py's alarm decision (#4196), on recorded
`docker inspect` / `docker stats` shapes -- no daemon needed."""

from __future__ import annotations

import importlib.util
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "container_memory_watch", ROOT / "scripts" / "container-memory-watch.py"
)
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)

GIB = 1 << 30


def container(name: str, *, oom: bool = False, restarts: int = 0, limit: int = GIB) -> dict:
    return {
        "Name": f"/{name}",
        "Created": "2026-12-01T10:00:37.96Z",
        "RestartCount": restarts,
        "State": {"OOMKilled": oom},
        "HostConfig": {"Memory": limit},
    }


def task(name: str, *, oom: bool = False, finished: str = "0001-01-01T00:00:00Z") -> dict:
    item = container(name, oom=oom)
    item["State"]["FinishedAt"] = finished
    item["Config"] = {
        "Labels": {"com.docker.swarm.task.id": "t", "com.docker.stack.namespace": "s"}
    }
    return item


class Collect(unittest.TestCase):
    """collect() against a fake `docker`: stacks by label, the empty-set guard."""

    def fake_docker(self, running: dict[str, list[str]], stopped: dict[str, list[str]]):
        def run(*args):
            if args[1] == "ps":
                if "--filter" not in args:
                    names = [
                        n for v in (running, stopped) for k in v for n in v[k] if k == "compose"
                    ]
                    return "\n".join(names)
                stack = args[args.index("--filter") + 1].rsplit("=", 1)[1]
                names = running.get(stack, []) + (stopped.get(stack, []) if "-a" in args else [])
                return "\n".join(names)
            if args[1] == "inspect":
                return "[" + ",".join('{"Name": "/%s"}' % n for n in args[2:]) + "]"
            return ""

        return mock.patch.object(watch, "run", side_effect=run)

    def test_stack_tasks_are_swept_when_no_compose_copy_is_left(self):
        with self.fake_docker(
            {"backend-api": ["backend-api_api.1.a"]}, {"backend-api": ["backend-api_api.1.b"]}
        ):
            inspect, _ = watch.collect("hp-apiary-", ["backend-api"])
        self.assertEqual(
            [i["Name"] for i in inspect], ["/backend-api_api.1.a", "/backend-api_api.1.b"]
        )

    def test_a_stack_without_a_running_task_fails(self):
        with (
            self.fake_docker({}, {"backend-api": ["backend-api_api.1.b"]}),
            self.assertRaises(SystemExit),
        ):
            watch.collect("hp-apiary-", ["backend-api"])

    def test_an_empty_set_still_fails(self):
        with self.fake_docker({}, {}), self.assertRaises(SystemExit):
            watch.collect("hp-apiary-", [])


class Findings(unittest.TestCase):
    def test_the_live_shape_of_the_incident_is_an_alarm(self):
        # 2026-12-01 10:35Z: restart count 0, but 995.6 MiB of a 1 GiB limit.
        lines = watch.findings(
            [container("hp-apiary-backend")], {"hp-apiary-backend": "995.6MiB / 1GiB"}, 90
        )
        self.assertEqual(len(lines), 1)
        self.assertIn("995 MiB of 1024 MiB (97%)", lines[0])

    def test_an_oom_kill_and_restarts_are_alarms_even_at_low_memory(self):
        lines = watch.findings(
            [container("hp-apiary-backend", oom=True, restarts=16)],
            {"hp-apiary-backend": "13MiB / 1GiB"},
            90,
        )
        self.assertIn("OOM kill", lines[0])
        self.assertIn("restarted 16 time(s)", lines[0])

    def test_a_healthy_container_and_one_without_a_limit_are_quiet(self):
        lines = watch.findings(
            [container("hp-apiary-backend-mounted"), container("hp-apiary-dashboard", limit=0)],
            {"hp-apiary-backend-mounted": "34.77MiB / 1GiB", "hp-apiary-dashboard": "3GiB / 62GiB"},
            90,
        )
        self.assertEqual(lines, [])

    def test_a_swarm_task_oom_kill_counts_inside_the_window_only(self):
        # #4961: Swarm replaces an OOM-killed task, so the retained task
        # container is the only trace; the new task's RestartCount is 0.
        now = datetime(2026, 12, 21, 18, 0, tzinfo=UTC)
        recent = task("backend-api_api.1.aaa", oom=True, finished="2026-12-21T17:20:01.123456789Z")
        old = task("backend-api_api.1.bbb", oom=True, finished="2026-12-21T09:00:00.5Z")
        live = task("backend-api_api.1.ccc")
        lines = watch.findings([recent, old, live], {}, 90, now=now, task_window_hours=6)
        self.assertEqual(len(lines), 1)
        self.assertIn("backend-api_api.1.aaa", lines[0])
        self.assertIn("task OOM-killed at 2026-12-21T17:20:01Z", lines[0])

    def test_a_compose_oom_kill_still_counts_regardless_of_age(self):
        item = container("hp-apiary-backend", oom=True)
        item["State"]["FinishedAt"] = "2026-01-01T00:00:00Z"
        self.assertEqual(len(watch.findings([item], {}, 90)), 1)

    def test_a_running_task_at_its_limit_is_an_alarm(self):
        lines = watch.findings(
            [task("backend-workers_worker.1.x")],
            {"backend-workers_worker.1.x": "1000MiB / 1GiB"},
            90,
        )
        self.assertIn("(97%)", lines[0])

    def test_times_parse_with_nanoseconds_and_zero_is_none(self):
        self.assertEqual(
            watch.parse_time("2026-12-21T17:20:01.123456789Z"),
            datetime(2026, 12, 21, 17, 20, 1, 123456, tzinfo=UTC),
        )
        self.assertIsNone(watch.parse_time("0001-01-01T00:00:00Z"))

    def test_sizes_parse_in_binary_and_decimal_units(self):
        self.assertEqual(watch.parse_size("995.6MiB"), int(995.6 * (1 << 20)))
        self.assertEqual(watch.parse_size("1GiB"), GIB)
        self.assertEqual(watch.parse_size("12kB"), 12000)
        self.assertEqual(watch.parse_size("0B"), 0)
        with self.assertRaises(ValueError):
            watch.parse_size("3 parsecs")


if __name__ == "__main__":
    unittest.main()
