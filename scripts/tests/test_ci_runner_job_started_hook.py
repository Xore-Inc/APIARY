#!/usr/bin/env python3
"""Pin which jobs the runner hosts' job-started hook lets start.

The hook (scripts/github-ci-runner/job-started-hook.sh) applies the router's
rule on the host: only main and release tags. install-ci-runner.sh must wire
it through the systemd unit.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HOOK = ROOT / "scripts" / "github-ci-runner" / "job-started-hook.sh"
INSTALLER = ROOT / "scripts" / "github-ci-runner" / "install-ci-runner.sh"


MAIN = "refs/heads/main"
TAG = "refs/tags/v1.2.3"


def run_hook(event: str | None, ref: str | None, workflow_ref: str | None = None) -> int:
    env = {"PATH": os.environ["PATH"]}
    if event is not None:
        env["GITHUB_EVENT_NAME"] = event
    if ref is not None:
        env["GITHUB_REF"] = ref
        workflow_ref = workflow_ref or ref
    if workflow_ref is not None:
        env["GITHUB_WORKFLOW_REF"] = f"Xore-Inc/APIARY/.github/workflows/quality.yml@{workflow_ref}"
    return subprocess.run(["bash", str(HOOK)], env=env, capture_output=True).returncode


@pytest.mark.parametrize(
    "event", ["push", "workflow_dispatch", "schedule", "workflow_run", "dynamic"]
)
@pytest.mark.parametrize("ref", [MAIN, TAG])
def test_main_and_release_tags_start(event, ref):
    assert run_hook(event, ref) == 0


@pytest.mark.parametrize("event", ["push", "workflow_dispatch", "schedule"])
@pytest.mark.parametrize(
    "ref",
    [
        "refs/heads/feature",
        "refs/heads/main-2",
        "refs/heads/v1.2.3",
        "refs/tags/archive/v1",
        "",
        None,
    ],
)
def test_other_refs_are_refused(event, ref):
    assert run_hook(event, ref) != 0


@pytest.mark.parametrize("event", ["pull_request", "pull_request_target", "pull_request_review"])
@pytest.mark.parametrize("ref", ["refs/pull/7/merge", MAIN])
def test_pull_requests_are_refused(event, ref):
    assert run_hook(event, ref) != 0


def test_a_workflow_file_from_another_ref_is_refused():
    assert run_hook("workflow_dispatch", MAIN, "refs/heads/feature") != 0


def test_a_missing_event_is_refused():
    assert run_hook(None, MAIN) != 0


def test_installer_wires_the_hook_through_the_unit():
    text = INSTALLER.read_text(encoding="utf-8")
    assert "job-started-hook.sh" in text
    assert "ACTIONS_RUNNER_HOOK_JOB_STARTED=" in text
