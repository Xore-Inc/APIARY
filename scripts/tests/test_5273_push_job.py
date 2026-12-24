"""containers.yml pushes images from a job a pull request never runs (#5273)."""

from __future__ import annotations

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[2]
JOBS = yaml.safe_load((ROOT / ".github/workflows/containers.yml").read_text())["jobs"]


def test_the_pull_request_job_cannot_write_packages():
    assert JOBS["build"]["permissions"] == {"contents": "read", "packages": "read"}
    assert "github.event_name == 'pull_request'" in JOBS["build"]["if"]


def test_only_the_publish_job_pushes_and_it_skips_pull_requests():
    assert JOBS["publish"]["permissions"]["packages"] == "write"
    assert "github.event_name != 'pull_request'" in JOBS["publish"]["if"]
    assert JOBS["publish"]["steps"] == JOBS["build"]["steps"]
    for name in ("digest-manifest", "repin", "attest"):
        assert "publish" in JOBS[name]["needs"]
        assert "needs.publish.result" in JOBS[name]["if"]
    assert {"build", "publish"} <= set(JOBS["containers-gate"]["needs"])
