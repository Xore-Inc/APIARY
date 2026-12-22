"""#5105: scripts/lib/backup-collect.sh copies secret values without ever showing them."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

LIB = Path(__file__).resolve().parents[1] / "lib" / "backup-collect.sh"

# Stands in for docker: one task, this test's own process, with two secrets.
DOCKER = """#!/bin/sh
echo "docker $*" >> "{calls}"
case "$1 $2" in
  "ps --filter") echo "task1 service1" ;;
  "inspect --format") echo {pid} ;;
  "service inspect") echo "{value} app_token_v1"; echo "{gone} old_key_v1" ;;
  "secret ls") printf 'a\\nb\\n' ;;
esac
"""


def test_values_go_to_files_and_nowhere_else(tmp_path):
    value = tmp_path / "value"
    value.write_text("not-for-anyones-eyes")
    calls = tmp_path / "calls"
    docker = tmp_path / "docker"
    docker.write_text(
        DOCKER.format(calls=calls, pid=os.getpid(), value=value, gone=tmp_path / "gone")
    )
    docker.chmod(0o755)
    dest = tmp_path / "out"
    done = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", f". {LIB}; collect_swarm_secrets {dest}"],
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert (dest / "app_token_v1").read_text() == value.read_text()
    assert (dest / "app_token_v1").stat().st_mode & 0o777 == 0o600
    # One that can't be read leaves no empty file that looks like a backup.
    assert not (dest / "old_key_v1").exists()
    assert "1 of 2 copied" in done.stdout
    assert value.read_text() not in done.stdout + done.stderr + calls.read_text()


def test_owners_and_modes_come_back(tmp_path):
    tree = tmp_path / "tree"
    (tree / "a folder").mkdir(parents=True)
    file = tree / "a folder" / "key"
    file.write_text("x")
    file.chmod(0o440)
    lib = f". {LIB}; "
    subprocess.run(["bash", "-euc", lib + f"list_owners {tree}"], check=True)
    assert f"440 {os.getuid()}:{os.getgid()} a folder/key" in (tree / "owners.txt").read_text()
    file.chmod(0o644)
    subprocess.run(["bash", "-euc", lib + f"restore_owners {tree}"], check=True)
    assert file.stat().st_mode & 0o777 == 0o440
