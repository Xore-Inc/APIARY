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


def lib(command: str, **env: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", "-uo", "pipefail", "-c", f". {LIB}; {command}"],
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_a_nested_owners_txt_is_on_the_list_and_comes_back(tmp_path):
    # #5625: every file of that name was left out, not just the list itself.
    tree = tmp_path / "tree"
    (tree / " a folder").mkdir(parents=True)
    modes = {"key": 0o440, " a folder/owners.txt": 0o604, " a folder/two  spaces ": 0o400}
    for name, mode in modes.items():
        (tree / name).write_text("x")
        (tree / name).chmod(mode)
    assert lib(f"list_owners {tree} && owners_complete {tree}").returncode == 0
    listed = (tree / "owners.txt").read_text().splitlines()
    assert f"604 {os.getuid()}:{os.getgid()}  a folder/owners.txt" in listed
    assert not [line for line in listed if line.endswith(" owners.txt") and "folder" not in line]
    for name in modes:
        (tree / name).chmod(0o666)
    assert lib(f"owners_restored {tree}").returncode != 0
    done = lib(f"restore_owners {tree} && owners_restored {tree}")
    assert done.returncode == 0, done.stderr
    for name, mode in modes.items():
        assert (tree / name).stat().st_mode & 0o777 == mode, name


def test_a_list_that_misses_or_invents_a_file_is_not_complete(tmp_path):
    tree = tmp_path / "tree"
    (tree / "folder").mkdir(parents=True)
    (tree / "folder" / "key").write_text("x")
    owners = tree / "owners.txt"
    assert lib(f"owners_complete {tree}").returncode != 0
    assert lib(f"list_owners {tree}; owners_complete {tree}").returncode == 0
    good = owners.read_text()
    rows = good.splitlines(keepends=True)
    for bad in ("", *("".join(r for r in rows if r != row) for row in rows)):
        owners.write_text(bad)
        assert lib(f"owners_complete {tree}").returncode != 0, bad
    owners.write_text(good + f"600 {os.getuid()}:{os.getgid()} gone\n")
    assert lib(f"owners_complete {tree}").returncode != 0
    done = lib(f"restore_owners {tree}")
    assert done.returncode != 0
    assert "1 entries" in done.stderr
    owners.write_text(good.replace(f"{os.getuid()}:", "x:"))
    assert lib(f"owners_complete {tree}").returncode != 0


def test_a_link_gets_its_owner_back_and_no_mode(tmp_path):
    outside = tmp_path / "outside"
    outside.write_text("x")
    outside.chmod(0o600)
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "link").symlink_to(outside)
    (tree / "dangling").symlink_to(tmp_path / "nowhere")
    done = lib(f"list_owners {tree}; restore_owners {tree} && owners_restored {tree}")
    assert done.returncode == 0, done.stderr
    assert outside.stat().st_mode & 0o777 == 0o600


# Stands in for docker: three services, one of them with nothing running.
SERVICES = """#!/bin/sh
case "$1 $2" in
  "service ls") {ls} ;;
  "service inspect") {inspect} ;;
  *) echo "only the definitions may be asked: $*" >&2; exit 9 ;;
esac
"""


def sensor_settings(tmp_path, mounts: str, ls: str = "printf 'a\\nb\\n'", inspect: str = ""):
    (tmp_path / "mounts").write_text(mounts.replace("STATE", str(tmp_path / "state")))
    docker = tmp_path / "docker"
    docker.write_text(SERVICES.format(ls=ls, inspect=inspect or f"cat {tmp_path}/mounts"))
    docker.chmod(0o755)
    path = f"{tmp_path}:{os.environ['PATH']}"
    return lib(f"collect_sensor_settings {tmp_path}/state {tmp_path}/out", PATH=path)


MOUNTS = """sensor-one bind true STATE/init-markers
sensor-one bind true STATE/one
sensor-two bind true STATE/two
sensor-two bind true STATE/one
sensor-two bind false STATE/written
sensor-two volume true STATE/volume
utilities bind true STATE/other
sensor-two bind true /etc/localtime
"""


def test_sensor_settings_come_from_the_service_definitions(tmp_path):
    for name in ("one", "two", "written", "other", "init-markers"):
        (tmp_path / "state" / name).mkdir(parents=True)
        (tmp_path / "state" / name / "identity.json").write_text(f"made-up {name}")
        (tmp_path / "state" / name / "identity.json").chmod(0o400)
    (tmp_path / "state" / "one").chmod(0o550)
    done = sensor_settings(tmp_path, MOUNTS)
    (tmp_path / "state" / "one").chmod(0o750)
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "out.names").read_text() == "one\ntwo\n"
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == ["one", "two"]
    assert (tmp_path / "out" / "one").stat().st_mode & 0o777 == 0o550
    (tmp_path / "out" / "one").chmod(0o750)
    copy = tmp_path / "out" / "one" / "identity.json"
    assert copy.read_text() == "made-up one"
    assert copy.stat().st_mode & 0o777 == 0o400
    assert "made-up" not in done.stdout + done.stderr


def test_a_named_folder_that_is_missing_stays_on_the_list(tmp_path):
    (tmp_path / "state" / "one").mkdir(parents=True)
    (tmp_path / "state" / "one" / "identity.json").write_text("made-up")
    assert sensor_settings(tmp_path, MOUNTS).returncode == 0
    assert (tmp_path / "out.names").read_text() == "one\ntwo\n"
    assert not (tmp_path / "out" / "two").exists()


def test_services_that_cannot_be_read_leave_no_list(tmp_path):
    (tmp_path / "state").mkdir()
    for fault in ({"ls": "exit 1"}, {"ls": "true"}, {"inspect": "exit 1"}):
        assert sensor_settings(tmp_path, MOUNTS, **fault).returncode != 0, fault
        assert not (tmp_path / "out.names").exists(), fault


# Stands in for docker: two volumes, and a tar that writes what it is told to.
VOLUMES = """#!/bin/sh
case "$1 $2" in
  "volume ls") {ls} ;;
  "run --rm")
    for last; do case $last in /backup/*) file=$last ;; esac; done
    echo made-up > "{dest}/${{file#/backup/}}"
    case $file in *broken*) exit 1 ;; esac ;;
esac
"""


def volumes(tmp_path, ls: str = "printf 'good\\nbroken\\nforeign\\n'"):
    docker = tmp_path / "docker"
    docker.write_text(VOLUMES.format(ls=ls, dest=tmp_path / "volumes"))
    docker.chmod(0o755)
    path = f"{tmp_path}:{os.environ['PATH']}"
    return lib(f"collect_volumes {tmp_path}/volumes image good broken absent", PATH=path)


def test_a_volume_that_cannot_be_archived_stays_on_the_list(tmp_path):
    done = volumes(tmp_path)
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "volumes.names").read_text() == "good\nbroken\n"
    # Half an archive would look like a whole one to whoever only counts files.
    assert [p.name for p in (tmp_path / "volumes").iterdir()] == ["good.tar.gz"]
    assert "volume broken: FAILED" in done.stderr
    assert "volume absent: not on this host" in done.stdout


def test_volumes_that_cannot_be_listed_leave_no_list(tmp_path):
    assert volumes(tmp_path, ls="exit 1").returncode != 0
    assert not (tmp_path / "volumes.names").exists()
