"""stackctl remove stops the tasks first and leaves no overlay behind (#3884)."""

import argparse
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("stackctl_3884", ROOT / "ops/swarm/stackctl.py")
stackctl = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = stackctl
spec.loader.exec_module(stackctl)


class SlowArcane:
    """Arcane with one stack whose task needs `grace` seconds to exit. Its
    DELETE answers 500 while the task is still there, as v2.15.1 did."""

    def __init__(self, grace: float, leftover: bool = False, mode: str = "replicated"):
        self.now, self.grace, self.mode = 0.0, grace, mode
        self.stopped_at: float | None = None
        self.exists, self.calls = True, []
        self.nets = [{"id": "other", "name": "x", "labels": {"com.docker.stack.namespace": "x"}}]
        self.leftover = leftover

    def sleep(self, seconds):
        self.now += seconds

    def running(self) -> int:
        return int(self.stopped_at is None or self.now < self.stopped_at + self.grace)

    def syncs(self):
        return []

    def stacks(self):
        return [{"name": "s"}] if self.exists else []

    def stack_services(self, _stack):
        want = int(self.stopped_at is None)
        row = {"id": "1", "name": "s_a", "replicas": want, "runningReplicas": self.running()}
        return [{**row, "mode": self.mode}] if self.exists else []

    def paged(self, path):
        return list(self.nets) if path.endswith("/networks") else []

    def call(self, method, path, body=None, timeout=600):
        self.calls.append((method, path))
        if method == "PATCH":
            self.stopped_at = self.now
        elif path.endswith("/swarm/stacks/s"):
            if self.mode == "replicated" and self.running():
                raise stackctl.Abort("DELETE -> HTTP 500")
            self.exists = False
            if self.leftover:
                label = {"com.docker.stack.namespace": "s"}
                self.nets.append({"id": "n1", "name": "s_net", "labels": label})
        elif "/networks/" in path:
            self.nets = [n for n in self.nets if not path.endswith(n["id"])]
        return {"data": []}


def remove(api: SlowArcane) -> int:
    args = argparse.Namespace(stack="s", yes=True, sleep=api.sleep, clock=lambda: api.now)
    return stackctl.cmd_remove(api, args)


class StackRemoveTest(unittest.TestCase):
    def test_a_long_grace_period_is_waited_for(self):
        api = SlowArcane(grace=120)
        self.assertEqual(remove(api), 0)
        self.assertFalse(api.exists)
        self.assertEqual([c[0] for c in api.calls], ["PATCH", "DELETE"])

    def test_a_task_that_never_stops_leaves_the_stack_alone(self):
        api = SlowArcane(grace=10_000)
        with self.assertRaisesRegex(stackctl.Abort, "still running"):
            remove(api)
        self.assertTrue(api.exists)

    def test_a_leftover_overlay_of_this_stack_goes_and_no_other(self):
        api = SlowArcane(grace=5, leftover=True)
        remove(api)
        self.assertEqual([n["id"] for n in api.nets], ["other"])

    def test_a_global_service_is_not_scaled(self):
        api = SlowArcane(grace=0, mode="global")
        remove(api)
        self.assertEqual([c[0] for c in api.calls], ["DELETE"])


if __name__ == "__main__":
    unittest.main()
