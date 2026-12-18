#!/usr/bin/env python3
"""#4495: install-homeserver.sh restores the stack .env files from the local USB archive.

Runs step_restore_env_files from the real installer against a throwaway archive made
with the real gpg and tar, with /var/dockge/stacks redirected to a temp directory.
"""

import pathlib
import shutil
import subprocess
import tempfile

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "scripts/install-homeserver.sh"


def _extract_function(text, name):
    start = text.index(f"{name}() {{")
    depth, i = 0, text.index("{", start)
    for j in range(i, len(text)):
        depth += {"{": 1, "}": -1}.get(text[j], 0)
        if depth == 0:
            return text[start : j + 1]
    raise AssertionError(name)


def _run(tmp, archive_dir, passphrase_file, extra=""):
    text = INSTALLER.read_text()
    funcs = "\n".join(
        _extract_function(text, f)
        for f in (
            "latest_local_essentials_archive",
            "extract_env_from_archive",
            "step_restore_env_files",
        )
    )
    script = f"""
set -euo pipefail
RESTORE_ARCHIVE_DIR={archive_dir}
BACKUP_PASSPHRASE_FILE={passphrase_file}
STACKS_ROOT={tmp}/stacks
RESTORE_STAGE_PARENT={tmp}
with_retry() {{ shift 2; "$@"; }}
env_restore_stacks() {{ printf '%s\\n' alpha beta missing; }}
{funcs}
{extra}
step_restore_env_files
"""
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60)


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg missing")
def test_env_files_come_out_of_the_newest_local_archive():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        pw = tmp / "pass"
        pw.write_text("test-passphrase\n")
        pw.chmod(0o600)
        arch = tmp / "arch"
        arch.mkdir()
        for stamp, val in (("20261101T000000Z", "OLD"), ("20261201T000000Z", "NEW")):
            src = tmp / f"src-{stamp}/homeserver/env"
            src.mkdir(parents=True)
            (src / "alpha.env").write_text(f"K={val}\n")
            (src / "beta.env").write_text(f"K=beta-{val}\n")
            tgz = tmp / f"{stamp}.tgz"
            subprocess.run(
                ["tar", "czf", str(tgz), "-C", str(tmp / f"src-{stamp}"), "."], check=True
            )
            out = arch / f"apiary-essentials-{stamp}.tar.gz.gpg"
            subprocess.run(
                [
                    "gpg",
                    "--batch",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-file",
                    str(pw),
                    "--symmetric",
                    "-o",
                    str(out),
                    str(tgz),
                ],
                check=True,
                capture_output=True,
            )
        proc = _run(tmp, arch, pw)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert (tmp / "stacks/alpha/.env").read_text() == "K=NEW\n"
        assert (tmp / "stacks/beta/.env").read_text() == "K=beta-NEW\n"
        assert not (tmp / "stacks/missing/.env").exists()
        assert "restored 2 .env file(s), 1 missing" in proc.stdout


def test_no_archive_and_no_fallback_fails_closed():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        (tmp / "arch").mkdir()
        proc = _run(tmp, tmp / "arch", tmp / "nopass")
        assert proc.returncode != 0
        assert "Nothing to restore from" in proc.stderr


def test_backup_host_values_are_no_longer_required_up_front():
    text = INSTALLER.read_text()
    head = text[
        text.index("for var in GIT_REPO_URL") : text.index(
            "; do", text.index("for var in GIT_REPO_URL")
        )
    ]
    assert "BACKUP_HOST" not in head
