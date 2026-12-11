#!/usr/bin/env python3
"""#4459: a spool worker that finds its lock busy must not lose the wake-up.

#4443 showed the failure on the Linux sandbox worker: a path unit on the
directory (PathChanged) does not fire again for a file that is already there,
and a service that exits 0 on a busy `flock -n` leaves such a file for good.
These checks cover the CAPE and Ghidra workers (PathExistsGlob, bounded lock
wait, rescan after a drain) and the Windows and GHOSTS shell workers (bounded
lock wait, rescan after a pass).
"""

import fcntl
import importlib.util
import os
import pathlib
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _directives(rel, key):
    out = []
    for line in (ROOT / rel).read_text().splitlines():
        if line.startswith(f"{key}="):
            out.append(line.split("=", 1)[1])
    return out


def test_cape_path_unit_matches_only_complete_requests():
    unit = "sandbox/cape/worker/honeypot-cape-worker.path"
    assert _directives(unit, "PathExistsGlob") == [
        "/var/lib/honeypot-cape/requests/pending/*.request"
    ]
    assert _directives(unit, "PathChanged") == []


def test_ghidra_path_unit_globs_both_spools_and_keeps_the_action_marker_watch():
    unit = "analysis/ghidra/worker/honeypot-ghidra-worker.path"
    assert _directives(unit, "PathExistsGlob") == [
        "/var/lib/honeypot-ghidra/requests/pending/*.request",
        "/var/lib/honeypot-revdeck/requests/pending/*.request",
    ]
    # revdeck action markers ({sha}.revdeck-action-<id>) cannot be told from their
    # .claimed/.invalid leftovers by a glob; the directory watch stays for them
    assert _directives(unit, "PathChanged") == ["/var/lib/honeypot-ghidra/requests/pending"]


def test_installers_restart_the_changed_path_units():
    assert (
        "systemctl restart honeypot-cape-worker.path"
        in (ROOT / "sandbox/cape/install-host.sh").read_text()
    )
    assert (
        "systemctl restart honeypot-ghidra-worker.path"
        in (ROOT / "analysis/ghidra/install-analysis-host.sh").read_text()
    )


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    import sys

    sys.path.insert(0, str((ROOT / rel).parent))
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.path.pop(0)
    return mod


def _held_lock(path):
    handle = open(path, "w")
    fcntl.flock(handle, fcntl.LOCK_EX)
    return handle


def _check_lock_wait(mod, tmp):
    lock_path = pathlib.Path(tmp) / "w.lock"
    holder = _held_lock(lock_path)
    mine = open(lock_path, "w")
    t0 = time.monotonic()
    assert mod.acquire_lock(mine, 0.6) is False
    assert time.monotonic() - t0 >= 0.5, "waited for the bounded time before giving up"
    holder.close()  # released
    assert mod.acquire_lock(mine, 0.6) is True


def test_cape_worker_waits_for_a_busy_lock_then_takes_it():
    with tempfile.TemporaryDirectory() as tmp:
        _check_lock_wait(_load("cape_worker_4459", "sandbox/cape/worker/cape-worker.py"), tmp)


def test_ghidra_worker_waits_for_a_busy_lock_then_takes_it():
    with tempfile.TemporaryDirectory() as tmp:
        _check_lock_wait(
            _load("ghidra_worker_4459", "analysis/ghidra/worker/ghidra-worker.py"), tmp
        )


def test_cape_drain_rescans_for_requests_that_arrived_mid_drain():
    mod = _load("cape_worker_4459b", "sandbox/cape/worker/cape-worker.py")
    with tempfile.TemporaryDirectory() as tmp:
        req = pathlib.Path(tmp)
        mod.REQUEST_DIR = req
        (req / ("a" * 64 + ".request")).write_text("")
        calls = []

        def fake_drain():
            calls.append(len(list(req.glob("*.request"))))
            for r in req.glob("*.request"):
                r.rename(r.with_suffix(".request.done"))
            if len(calls) == 1:  # a new request lands while the first pass runs
                (req / ("b" * 64 + ".request")).write_text("")
            return 0

        mod.drain = fake_drain
        assert mod.drain_until_quiet() == 0
        assert calls == [1, 1], calls
        assert not list(req.glob("*.request"))


def test_cape_drain_pauses_instead_of_hot_looping_when_it_cannot_consume():
    mod = _load("cape_worker_4459c", "sandbox/cape/worker/cape-worker.py")
    with tempfile.TemporaryDirectory() as tmp:
        req = pathlib.Path(tmp)
        mod.REQUEST_DIR = req
        mod.RETRY_PAUSE_SECS = 0.4
        (req / ("a" * 64 + ".request")).write_text("")
        mod.drain = lambda: 1  # CAPE not ready, queue left intact
        t0 = time.monotonic()
        assert mod.drain_until_quiet() == 1
        assert time.monotonic() - t0 >= 0.4


def test_ghidra_drain_rescans_and_backs_off():
    mod = _load("ghidra_worker_4459b", "analysis/ghidra/worker/ghidra-worker.py")
    with tempfile.TemporaryDirectory() as tmp:
        req = pathlib.Path(tmp)
        mod.REQUEST_DIR = req
        mod.REVDECK_REQUEST_DIR = ""
        mod.drain_revdeck = lambda: 0
        mod.drain_revdeck_actions = lambda: 0
        (req / ("a" * 64 + ".request")).write_text("")
        calls = []

        def fake_drain():
            calls.append(1)
            for r in req.glob("*.request"):
                r.unlink()
            if len(calls) == 1:
                (req / ("b" * 64 + ".request")).write_text("")
            return 0

        mod.drain = fake_drain
        assert mod.drain_until_quiet() == 0
        assert len(calls) == 2
        # Ghidra not ready: queue left, pause before ending
        mod.RETRY_PAUSE_SECS = 0.4
        (req / ("c" * 64 + ".request")).write_text("")
        mod.drain = lambda: 1
        t0 = time.monotonic()
        assert mod.drain_until_quiet() == 1
        assert time.monotonic() - t0 >= 0.4


def _run(script, env, timeout=60):
    return subprocess.run(
        ["bash", str(ROOT / script)], env=env, capture_output=True, text=True, timeout=timeout
    )


def _shell_env(tmp, prefix, requests, results, samples, lock, extra=None):
    env = {
        "PATH": os.environ["PATH"],
        f"{prefix}_REQUEST_DIR": str(requests),
        f"{prefix}_RESULTS_DIR": str(results),
        f"{prefix}_SAMPLES_DIR": str(samples),
        f"{prefix}_LOCK": str(lock),
        f"{prefix}_LOCK_WAIT_SECS": "1",
        "WINDOWS_SANDBOX_KVM_SHARED_LOCK": "",
    }
    env.update(extra or {})
    return env


def _check_shell_worker(script, prefix, orchestrator_var):
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        requests, results, samples = tmp / "req", tmp / "res", tmp / "samples"
        for d in (requests, results, samples):
            d.mkdir(mode=0o700)
        lock = tmp / "worker.lock"
        marker = tmp / "ran.log"
        orch = tmp / "orch.py"
        orch.write_text(
            f"import sys\nopen({str(marker)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        )
        sha1, sha2 = "1" * 64, "2" * 64
        for sha in (sha1,):
            (samples / sha).write_text("x")
            (requests / f"{sha}.request").write_text("")
        extra = {orchestrator_var: str(orch)}
        env = _shell_env(tmp, prefix, requests, results, samples, lock, extra)

        # 1. a busy lock: waits (about the bounded time), exits 0, queue untouched
        holder = _held_lock(lock)
        t0 = time.monotonic()
        busy = _run(script, env)
        assert busy.returncode == 0, busy.stderr
        assert time.monotonic() - t0 >= 0.9
        assert (requests / f"{sha1}.request").exists()
        assert not marker.exists()
        holder.close()

        # 2. a lock released during the wait is taken and the request detonates
        env2 = dict(env, **{f"{prefix}_LOCK_WAIT_SECS": "20"})
        holder = _held_lock(lock)
        proc = subprocess.Popen(
            ["bash", str(ROOT / script)],
            env=env2,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(1.0)
        assert proc.poll() is None, "the worker is waiting, not gone"
        holder.close()
        out, err = proc.communicate(timeout=60)
        assert proc.returncode == 0, err
        assert marker.exists() and sha1 in marker.read_text()
        assert not (requests / f"{sha1}.request").exists()

        # 3. a request written while the drain runs is picked up by the same run
        marker.unlink()
        (requests / f"{sha1}.request").write_text("")
        slow = tmp / "slow.py"
        slow.write_text(
            "import os, sys\n"
            f"open({str(marker)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
            f"late = {str(tmp / 'late')!r}\n"
            "if not os.path.exists(late):\n"
            "    open(late, 'w').close()\n"
            f"    open({str(samples / sha2)!r}, 'w').write('x')\n"
            f"    open({str(requests / (sha2 + '.request'))!r}, 'w').close()\n"
        )
        env3 = dict(env, **{orchestrator_var: str(slow)})
        done = _run(script, env3)
        assert done.returncode == 0, done.stderr
        text = marker.read_text()
        assert sha1 in text and sha2 in text, text
        assert not list(requests.glob("*.request"))


def test_windows_run_pending_waits_and_rescans():
    _check_shell_worker(
        "sandbox/windows/run_pending.sh", "WINDOWS_SANDBOX", "WINDOWS_SANDBOX_ORCHESTRATOR"
    )


def test_ghosts_run_pending_waits_and_rescans():
    _check_shell_worker(
        "sandbox/ghosts/run_pending.sh", "GHOSTS_SANDBOX", "GHOSTS_SANDBOX_ORCHESTRATOR"
    )


def test_web_request_handlers_wait_for_their_lock():
    for rel in (
        "sandbox/windows/process-windows-web-requests.sh",
        "sandbox/ghosts/process-ghosts-web-requests.sh",
    ):
        text = (ROOT / rel).read_text()
        assert "flock -n 9" not in text, rel
        assert 'flock -w "${WEB_REQUESTS_LOCK_WAIT_SECS:-45}" 9' in text, rel
