#!/usr/bin/env python3
"""scripts/container-memory-watch.py's alarm decision (#4196), on recorded
`docker inspect` / `docker stats` shapes -- no daemon needed."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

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

    def test_sizes_parse_in_binary_and_decimal_units(self):
        self.assertEqual(watch.parse_size("995.6MiB"), int(995.6 * (1 << 20)))
        self.assertEqual(watch.parse_size("1GiB"), GIB)
        self.assertEqual(watch.parse_size("12kB"), 12000)
        self.assertEqual(watch.parse_size("0B"), 0)
        with self.assertRaises(ValueError):
            watch.parse_size("3 parsecs")


if __name__ == "__main__":
    unittest.main()
