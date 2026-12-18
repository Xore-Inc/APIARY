"""#4612: exercise the installed validator and drain against an isolated spool."""

import hashlib
import json
import os
import subprocess
from pathlib import Path

WINDOWS = Path(__file__).resolve().parents[2] / "sandbox/windows"
VALIDATOR = WINDOWS / "process-windows-web-requests.sh"
WORKER = WINDOWS / "run_pending.sh"


def _env(tmp):
    for name in (
        "pending",
        "results",
        "samples",
        "cowrie",
        "uploads",
        "binaries",
        "script-payloads",
    ):
        (tmp / name).mkdir()
    # Neither the host service manager nor any actual capture store is touched.
    commands = {
        "systemctl": 'echo "$*" >>"$TMP/starts"',
        "logger": "exit 0",
        "setfacl": "exit 0",
        "install": 'if [[ $1 == -d ]]; then mkdir -p "${@:8}"; else cp -- "$7" "$8"; fi',
        "docker": 'echo "$TMP"',
        "find": """
case "$*" in
  *ffffffffffffffff*) exit 1 ;;
  *111111111111111111*) sleep 30 ;;
esac
exec /usr/bin/find "$@"
""",
        "sha256sum": 'echo hashed >>"$TMP/hashed"; exec /usr/bin/sha256sum "$@"',
    }
    for name, body in commands.items():
        cmd = tmp / name
        cmd.write_text("#!/bin/bash\n" + body + "\n")
        cmd.chmod(0o700)
    (tmp / "record.py").write_text(
        "import os, sys\n"
        "with open(os.environ['TMP'] + '/jobs', 'a') as out:\n"
        "    print(os.path.basename(sys.argv[2]), file=out)\n"
    )
    return {
        "PATH": f"{tmp}:{os.environ['PATH']}",
        "TMP": str(tmp),
        "LC_ALL": "C",
        "WINDOWS_SANDBOX_REQUEST_DIR": str(tmp / "pending"),
        "WINDOWS_SANDBOX_RESULTS_DIR": str(tmp / "results"),
        "WINDOWS_SANDBOX_SAMPLES_DIR": str(tmp / "samples"),
        "WINDOWS_SANDBOX_COWRIE_DIR": str(tmp / "cowrie"),
        "APIARY_UPLOAD_DIR": str(tmp / "uploads"),
        "WINDOWS_SANDBOX_WEB_LOCK": str(tmp / "web.lock"),
        "WINDOWS_SANDBOX_LOCK": str(tmp / "worker.lock"),
        "WINDOWS_SANDBOX_KVM_SHARED_LOCK": "",
        "WINDOWS_SANDBOX_ORCHESTRATOR": str(tmp / "record.py"),
    }


def _run(script, env, *args):
    subprocess.run(["bash", script, *args], env=env, check=True, timeout=16)


def _request(tmp, sha):
    path = tmp / "pending" / f"{sha}.request"
    path.write_text(json.dumps({"route": "windows-sandbox", "run_id": f"run_{sha[:6]}"}))
    return path


def test_missing_valid_unavailable_then_restart(tmp_path):
    env = _env(tmp_path)
    good = hashlib.sha256(b"fixture").hexdigest()
    (tmp_path / "uploads" / good).write_bytes(b"fixture")
    (tmp_path / "binaries" / "other").write_bytes(b"unrelated")
    missing, valid, unavailable = [_request(tmp_path, sha) for sha in ("0" * 64, good, "f" * 64)]
    _run(WORKER, env)  # a concurrent worker must not discard unresolved markers
    assert valid.exists()
    _run(VALIDATOR, env)
    assert (tmp_path / "hashed").read_text().splitlines() == ["hashed"]
    for path, code in ((missing, "missing-sample"), (unavailable, "store-unavailable")):
        assert not path.exists()
        assert (tmp_path / "rejected" / path.name).exists()
        assert (tmp_path / "rejected" / (path.name + ".error")).read_text()
        assert json.loads(Path(str(path) + ".rejected").read_text())["code"] == code
    assert valid.exists()
    (tmp_path / "samples" / missing.stem).write_text("late")
    _run(VALIDATOR, env)
    _run(WORKER, env)
    _run(VALIDATOR, env)
    _run(WORKER, env)
    assert (tmp_path / "jobs").read_text().splitlines() == [good]
    assert not list((tmp_path / "pending").glob("*.request"))


def test_stalled_lookup_does_not_consume_the_next_request(tmp_path):
    env = _env(tmp_path)
    slow = _request(tmp_path, "1" * 64)
    good = _request(tmp_path, "a" * 64)
    (tmp_path / "samples" / good.stem).write_text("cached")
    _run(VALIDATOR, env)
    assert "exceeded" in (tmp_path / "rejected" / (slow.name + ".error")).read_text()
    _run(WORKER, env)
    assert (tmp_path / "jobs").read_text().splitlines() == [good.stem]


def test_timeout_is_visible_even_after_a_clean_retry(tmp_path):
    env = _env(tmp_path)
    _run(VALIDATOR, dict(env, SERVICE_RESULT="timeout"), "--record-result")
    _run(VALIDATOR, dict(env, SERVICE_RESULT="success"), "--record-result")
    assert (tmp_path / "results/.web-requests-failed").is_file()


def test_wrong_content_is_never_published(tmp_path):
    env = _env(tmp_path)
    marker = _request(tmp_path, "b" * 64)
    (tmp_path / "uploads" / marker.stem).write_bytes(b"wrong")
    _run(VALIDATOR, env)
    assert not list((tmp_path / "samples").iterdir())
    assert not (tmp_path / "starts").exists()
    assert "does not match" in (tmp_path / "rejected" / (marker.name + ".error")).read_text()


def test_url_launcher_is_staged_without_a_capture_lookup(tmp_path):
    env = _env(tmp_path)
    marker = _request(tmp_path, "1" * 64)
    marker.write_text(json.dumps({"target": {"kind": "url"}}))
    launcher = tmp_path / "launcher.py"
    launcher.write_text(
        "from pathlib import Path\nimport sys\n"
        "assert sys.argv[1] == 'url-launcher'\n"
        "Path(sys.argv[-1]).write_text('fixture')\n"
    )
    _run(VALIDATOR, dict(env, WINDOWS_SANDBOX_WINSBX=str(launcher)))
    assert (tmp_path / "samples" / marker.stem).read_text() == "fixture"
    assert marker.exists()
    assert not (tmp_path / "hashed").exists()
