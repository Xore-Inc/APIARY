#!/usr/bin/env python3
"""#3685: the workbench-reconcile loop runs in the backend worker and in exactly
one service (#1628). A second consumer would race the same CAS updates on
dashboard-workbench-runs-v1.

The sweep only reads the analyzer spools, so the worker mounts every spool it
reads read-only.
"""

import pathlib

import yaml

STACKS = pathlib.Path(__file__).resolve().parents[2] / "swarm" / "stacks"
LOOP = "workbench-reconcile"
SPOOL_TARGETS = (
    "/sandbox-results",
    "/sandbox-requests",
    "/windows-sandbox-results",
    "/windows-sandbox-requests",
    "/ghosts-sandbox-results",
    "/ghosts-sandbox-requests",
    "/ghidra-results",
    "/ghidra-requests",
    "/revdeck-results",
    "/revdeck-requests",
)
# The one writable spool: the retention sweep writes <job>.purge markers into it
# (#4102, run_purge.rs).
WRITABLE_SPOOL_TARGETS = {"/sandbox-requests"}


def _services():
    for path in sorted(STACKS.glob("*/stack.yml")):
        for name, service in yaml.safe_load(path.read_text(encoding="utf-8"))["services"].items():
            yield f"{path.parent.name}_{name}", service


def _environment(service):
    env = service.get("environment") or {}
    return env if isinstance(env, dict) else dict(item.partition("=")[::2] for item in env)


def _loops(service):
    return _environment(service).get("WORKER_LOOPS", "").split(",")


def _the_worker():
    found = [(name, svc) for name, svc in _services() if LOOP in _loops(svc)]
    assert len(found) == 1, [name for name, _ in found]
    return found[0]


def test_exactly_one_service_runs_the_loop_and_it_is_a_worker():
    name, service = _the_worker()
    assert name.startswith("backend-workers_")
    env = _environment(service)
    for key in (
        "WORKBENCH_RECONCILE_INTERVAL_SECONDS",
        "REVDECK_REQUEST_DIR",
        "REVDECK_RESULTS_DIR",
    ):
        assert key in env


def test_worker_spool_mounts_are_read_only():
    mounts = {v["target"]: v for v in _the_worker()[1]["volumes"]}
    for target in SPOOL_TARGETS:
        assert target in mounts, f"the worker does not mount {target}"
        writable = not mounts[target].get("read_only", False)
        assert writable == (target in WRITABLE_SPOOL_TARGETS), target
