#!/usr/bin/env python3
"""#4497: the mirror watch restarts a mirror that serves a blob as 200 with an empty body.

journalctl, curl and systemctl are replaced by stubs, so nothing touches a real mirror.
"""

import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/github-ci-runner/registry-mirror-watch.sh"
INSTALLER = ROOT / "scripts/github-ci-runner/install-registry-mirror.sh"

BLOB = "sha256:" + "ab" * 32
EMPTY = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _log_line(path, status, size, method="GET"):
    return (
        f'172.16.0.1 - - [11/Dec/2026:16:50:48 +0000] "{method} {path} HTTP/1.1" '
        f'{status} {size} "" "docker/29"\n'
    )


def _run(
    journal, served_bytes, declared=1000, extra_env=None, args=(), state_age=None, task="abc123"
):
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        calls = tmp / "calls"
        (tmp / "journal.txt").write_text(journal)
        (tmp / "journalctl").write_text("#!/bin/bash\ncat " + str(tmp / "journal.txt") + "\n")
        (tmp / "curl").write_text(
            "#!/bin/bash\n"
            'while [ $# -gt 0 ]; do case "$1" in -D) hdr=$2; shift;; esac; shift; done\n'
            f'printf "HTTP/1.1 200 OK\\r\\nContent-Length: {declared}\\r\\n\\r\\n" > "$hdr"\n'
            f"printf {served_bytes}\n"
        )
        (tmp / "systemctl").write_text(f'#!/bin/bash\necho "systemctl $@" >> {calls}\n')
        (tmp / "docker").write_text(
            "#!/bin/bash\n"
            'case "$1" in\n'
            f"  ps) echo {task} ;;\n"
            f"  logs) cat {tmp / 'journal.txt'} ;;\n"
            f'  stop) echo "docker $@" >> {calls} ;;\n'
            "esac\n"
        )
        for name in ("journalctl", "curl", "systemctl", "docker"):
            (tmp / name).chmod(0o755)
        state = tmp / "state"
        if state_age is not None:
            import time

            state.write_text(str(int(time.time()) - state_age))
        env = {
            "PATH": f"{tmp}:/usr/bin:/bin",
            "WATCH_STATE": str(state),
            "MIRROR_ADDR": "127.0.0.1:1",
        }
        env.update(extra_env or {})
        proc = subprocess.run(
            ["bash", str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=60
        )
        return proc, (calls.read_text() if calls.exists() else "")


def test_a_blob_answered_with_an_empty_body_restarts_the_mirror():
    journal = _log_line(f"/v2/library/python/blobs/{BLOB}", 200, 0)
    proc, calls = _run(journal, served_bytes=0)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "short blob" in proc.stdout
    assert calls.strip() == "systemctl restart ci-registry-mirror.service"


def test_a_healthy_mirror_is_left_alone():
    journal = (
        _log_line(f"/v2/library/python/blobs/{BLOB}", 200, 29842182)
        + _log_line("/v2/library/python/manifests/sha256:" + "cd" * 32, 200, 0, method="HEAD")
        + _log_line("/v2/", 200, 2)
    )
    proc, calls = _run(journal, served_bytes=0)
    assert proc.returncode == 0 and calls == ""


def test_the_empty_layer_and_a_blob_that_now_serves_in_full_are_not_faults():
    only_empty = _log_line(f"/v2/library/x/blobs/{EMPTY}", 200, 0)
    proc, calls = _run(only_empty, served_bytes=0)
    assert proc.returncode == 0 and calls == ""
    healed = _log_line(f"/v2/library/python/blobs/{BLOB}", 200, 0)
    proc, calls = _run(healed, served_bytes=1000, declared=1000)
    assert proc.returncode == 0 and calls == ""


def test_restarts_are_spaced_so_a_broken_mirror_is_not_restarted_in_a_loop():
    journal = _log_line(f"/v2/library/python/blobs/{BLOB}", 200, 0)
    proc, calls = _run(journal, served_bytes=0, state_age=60)
    assert proc.returncode == 1
    assert calls == "" and "not restarting" in proc.stdout
    proc, calls = _run(journal, served_bytes=0, state_age=3600)
    assert calls.strip() == "systemctl restart ci-registry-mirror.service"


def test_check_only_reports_without_restarting():
    journal = _log_line(f"/v2/library/python/blobs/{BLOB}", 200, 0)
    proc, calls = _run(journal, served_bytes=0, args=("--check-only",))
    assert proc.returncode == 1 and calls == ""


def test_the_swarm_task_is_stopped_so_swarm_replaces_it():
    """#3587: the mirror is a stack; the log comes from the task's container."""
    journal = _log_line(f"/v2/library/python/blobs/{BLOB}", 200, 0)
    label = {"MIRROR_LABEL": "apiary.ci-mirror=hub"}
    proc, calls = _run(journal, served_bytes=0, extra_env=label)
    assert proc.returncode == 1 and calls.strip() == "docker stop abc123"
    proc, calls = _run(journal, served_bytes=0, extra_env=label, task="")
    assert proc.returncode == 0 and calls == "", "no task, nothing to heal"


def test_the_stack_watch_finds_the_stack():
    unit = (ROOT / "scripts/github-ci-runner/ci-mirror-watch.service").read_text()
    for host in ("homeserver", "precision"):
        stack = (ROOT / f"swarm/stacks/ci-mirror-{host}/stack.yml").read_text()
        assert "apiary.ci-mirror: hub" in stack
        assert "registry:3.1.4@sha256:" in stack
    assert "MIRROR_LABEL=apiary.ci-mirror=hub" in unit
    assert "MIRROR_ADDR=172.16.0.1:15555" in unit


def test_the_installer_pins_the_registry_and_installs_the_watch_timer():
    text = INSTALLER.read_text()
    assert "IMAGE=registry:3.1.4" in text
    assert "IMAGE=registry:3\n" not in text
    assert "ci-registry-mirror-watch.timer" in text
    assert "systemctl enable --now ci-registry-mirror-watch.timer" in text
