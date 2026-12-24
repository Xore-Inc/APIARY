"""The boot-contract lint (#2320, #4235) reads the swarm stacks."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "boot_contract", ROOT / "scripts/check-backend-boot-contract.py"
)
lint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lint)


def stack(root: Path, env: str) -> Path:
    path = root / "swarm/stacks/x/stack.yml"
    path.parent.mkdir(parents=True)
    path.write_text(f"services:\n  a:\n    environment: {{{env}}}\n")
    return root


def test_the_real_stacks_pass():
    failures, checked = lint.check(ROOT)
    assert failures == []
    assert "backend-api/api" in checked and "backend-workers/worker" in checked


@pytest.mark.parametrize(
    "env, message",
    [
        ("WORKER_LOOPS: a", "without SERVICE_TOKEN_FILE"),
        ("WORKER_LOOPS: a, SERVICE_TOKEN_FILE: /x, APIARY_ALLOW_UNAUTH_DEV: 1", "gate off"),
        ("WORKER_LOOPS: a, BACKEND_ROLE: worker, SERVICE_TOKEN_FILE: /x", "refuses to boot"),
        ("LOG_LEVEL: info", "reads nothing"),
    ],
)
def test_a_service_that_would_not_boot_fails(tmp_path, env, message):
    failures, _ = lint.check(stack(tmp_path, env))
    assert len(failures) == 1 and message in failures[0]


def test_both_good_shapes_pass(tmp_path):
    root = stack(tmp_path, "WORKER_LOOPS: a, SERVICE_TOKEN_FILE: /x")
    assert lint.check(root)[0] == []
