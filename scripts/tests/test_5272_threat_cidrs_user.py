"""init_threat-cidrs-refresh installs nothing at start and runs without root (#5272)."""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[2]
SERVICE = yaml.safe_load((ROOT / "swarm/stacks/init/stack.yml").read_text())["services"][
    "threat-cidrs-refresh"
]
DOCKERFILE = (ROOT / "arcane/home/honeypot-init/threat-cidrs/Dockerfile").read_text()
IMAGE = r"ghcr\.io/xore-inc/honeypot-threat-cidrs-refresh@sha256:[0-9a-f]{64}"


def test_runs_as_the_folder_owner_without_capabilities():
    assert SERVICE["user"] == "980:977"
    assert SERVICE["cap_drop"] == ["ALL"]
    assert "cap_add" not in SERVICE


def test_installs_nothing_at_start_and_pins_a_built_image():
    assert "apk " not in SERVICE["command"][-1]
    assert re.fullmatch(IMAGE, SERVICE["image"])


def test_the_image_has_the_tools():
    assert "apk --no-cache add bash curl jq\n" in DOCKERFILE


@pytest.mark.parametrize(("age", "healthy"), [(3600, True), (100_000, False), (None, False)])
def test_health_follows_the_age_of_the_list(tmp_path, age, healthy):
    command = SERVICE["healthcheck"]["test"][1].replace("$$", "$").replace("/geoip", str(tmp_path))
    if age is not None:
        path = tmp_path / "threat-cidrs.csv"
        path.touch()
        os.utime(path, (time.time() - age,) * 2)
    done = subprocess.run(["sh", "-c", command], capture_output=True, timeout=30)
    assert (done.returncode == 0) is healthy


@pytest.mark.parametrize(("status", "variable"), [(0, "REFRESH"), (1, "RETRY")])
def test_a_failed_run_is_retried_sooner(tmp_path, status, variable):
    (tmp_path / "refresh-threat-cidrs.sh").write_text(f"exit {status}\n")
    script = SERVICE["command"][-1].replace("$$", "$").replace("/geoip", str(tmp_path))
    # The first sleep is the start delay; the second one ends the test and names its length.
    stub = 'n=0; sleep() { n=$((n + 1)); [ $n -lt 2 ] || { echo "$1"; exit 0; }; }\n'
    env = SERVICE["environment"]
    done = subprocess.run(
        ["sh", "-c", stub + script],
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert done.stdout.strip() == env[f"THREAT_INTEL_{variable}_INTERVAL"]
    assert int(env["THREAT_INTEL_RETRY_INTERVAL"]) <= 3600
