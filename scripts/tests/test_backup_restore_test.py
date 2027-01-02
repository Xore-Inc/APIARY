#!/usr/bin/env python3
"""Offline tests for scripts/backup-restore-test.sh.

The restore test says whether a backup can be relied on, so it must never pass
on something incomplete, and never say it cleaned up when it didn't. The real
script runs here against an archive made for the test: gpg, tar, openssl and the
checks are real; ssh, sudo, mount and docker are stand-ins on PATH. All data and
the passphrase are made up.
"""

from __future__ import annotations

import gzip
import hashlib
import os
import pathlib
import shutil
import subprocess
import tarfile
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "backup-restore-test.sh"
COLLECT_LIB = REPO_ROOT / "scripts" / "lib" / "backup-collect.sh"
# What opens the archive of the test.
MADE_UP_WORDS = "three invented words"

STUBS = {
    # The last argument is the command for the far side, which reads the passphrase.
    "ssh": """printf %s "${@: -1}" >"$FAKE/command"; exec bash -c "${@: -1}" """,
    "sudo": """[ "$1" = -n ] && shift; exec "$@" """,
    "mktemp": """exec /usr/bin/mktemp -d "$FAKE/run/${2##*/}" """,
    "mount": """exit "${FAKE_MOUNT:-0}" """,
    "umount": """[ -z "${FAKE_UMOUNT:-}" ] || exit 1
chmod -R u+rwX "$2"; find "$2" -mindepth 1 -delete""",
    "sleep": "exit 0",
    # One file per container: its name is the id, its content the label or the name.
    "docker": r"""boxes=$FAKE/boxes
case "$1 $2" in
  "service inspect") echo made-up-image ;;
  "run -d")
    while [ $# -gt 0 ]; do case $1 in --label | --name) label=$2 ;; esac; shift; done
    echo "$label" >"$boxes/new"
    if [ -n "${FAKE_TERM:-}" ]; then
      # Stops the script on the far side, the topmost shell with its arguments.
      pid=$$
      while [ "$pid" -gt 1 ]; do
        mapfile -d '' -t argv <"/proc/$pid/cmdline"
        [ "${argv[3]:-}" = restore-test ] && found=$pid
        pid=$(awk '/^PPid/ {print $2}' "/proc/$pid/status")
      done
      kill -TERM "$found"
    fi
    [ -z "${FAKE_START:-}" ] || exit 1
    echo new ;;
  "logs "*) [ -n "${FAKE_LOGS:-}" ] || printf 'ready to accept connections\n%.0s' 1 2 ;;
  "exec "*)
    case " $* " in *" new "* | *" apiary-restore-test-"*) ;; *) exit 1 ;; esac
    case "$*" in *count*) echo 3 ;; *) cat >/dev/null ;; esac ;;
  "ps -aq")
    [ -z "${FAKE_PS:-}" ] || exit 1
    grep -lxF -- "${4#label=}" "$boxes"/* | sed 's|.*/||' ;;
  "rm -fv")
    shift 2
    [ -z "${FAKE_RM:-}" ] || exit 1
    for id; do
      rm -f "$boxes/$id"
      for box in $(grep -lxF -- "$id" "$boxes"/* 2>/dev/null); do rm -f "$box"; done
    done ;;
esac
exit 0""",
}

PAIR = '{"index":{"_id":"made-up-id"}}\n{"subject":"made-up"}\n'
STATE_MANIFEST = """ok         dashboard-config-v1                    1 doc       45 B
ok         dashboard-users-v1                     1 doc       45 B
# 2 of 2 indices captured, 90 B of documents.
"""


class RestoreTestTest(unittest.TestCase):
    certificate: str

    @classmethod
    def setUpClass(cls) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2"]
                + ["-subj", "/CN=made-up.example", "-keyout", "/dev/null", "-out", f"{tmp}/crt"],
                check=True,
                capture_output=True,
            )
            cls.certificate = pathlib.Path(tmp, "crt").read_text()

    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="bkrestore-test."))
        self.addCleanup(self._remove)
        self.fake = self.tmp / "fake"
        for folder in ("bin", "fake/run", "fake/boxes", "gnupg", "usb"):
            (self.tmp / folder).mkdir(parents=True, mode=0o700)
        for name, body in STUBS.items():
            stub = self.tmp / "bin" / name
            stub.write_text(f"#!/usr/bin/env bash\n{body}\n")
            stub.chmod(0o755)
        (self.tmp / "pass").write_text(MADE_UP_WORDS + "\n")
        # Somebody else's container, with the same kind of label.
        (self.fake / "boxes" / "foreign").write_text("apiary.restore-test=another-run\n")

    def _remove(self) -> None:
        subprocess.run(["chmod", "-R", "u+rwX", str(self.tmp)], check=False)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def files(self) -> dict[str, str | bytes | None]:
        volume = self.tmp / "volume.tar.gz"
        with tarfile.open(volume, "w:gz") as tf:
            tf.add(self.tmp / "pass", arcname="state")
        state = "homeserver/es-operator-state"
        files: dict[str, str | bytes | None] = {
            "MANIFEST.txt": "status     complete\n",
            "repo/docs/BACKUP-ESSENTIALS.md": "made-up",
            "homeserver/wireguard/wg0.conf": f"PrivateKey = {'A' * 43}=\n",
            "homeserver/backend-tls/server.crt": self.certificate,
            "homeserver/volumes.names": "dashboard-state\n",
            "homeserver/volumes/dashboard-state.tar.gz": volume.read_bytes(),
            "homeserver/keycloak/keycloak.sql.gz": gzip.compress(b"made-up"),
            "homeserver/sensor-settings.names": "one\n",
            "homeserver/sensor-settings/one/identity.json": "made-up",
            f"{state}/MANIFEST.txt": STATE_MANIFEST,
        }
        for index in ("dashboard-config-v1", "dashboard-users-v1"):
            files[f"{state}/{index}.mapping.json"] = '{"mappings": {}}'
            files[f"{state}/{index}.docs.ndjson.gz"] = gzip.compress(PAIR.encode())
        for part in ("installer", "env", "etc-apiary", "swarm-secrets"):
            files[f"homeserver/{part}/file"] = "made-up"
        for part in ("env", "secrets", "traefik", "wireguard"):
            files[f"vps/{part}/file"] = "made-up"
        return files

    def archive(self, changes: dict[str, str | bytes | None] | None = None) -> pathlib.Path:
        tree = self.tmp / "tree"
        if tree.exists():
            shutil.rmtree(tree)
        for rel, body in (self.files() | (changes or {})).items():
            if body is not None:
                (tree / rel).parent.mkdir(parents=True, exist_ok=True)
                (tree / rel).write_bytes(body if isinstance(body, bytes) else body.encode())
        for part in ("homeserver", "vps"):
            if f"{part}/owners.txt" not in (changes or {}):
                command = f". {COLLECT_LIB}; list_owners {tree / part}"
                subprocess.run(["bash", "-euc", command], check=True)
        plain = self.tmp / "plain.tar.gz"
        with tarfile.open(plain, "w:gz") as tf:
            tf.add(tree, arcname=".")
        out = self.tmp / "usb" / "apiary-essentials-20270101T000000Z.tar.gz.gpg"
        subprocess.run(
            ["gpg", "--homedir", str(self.tmp / "gnupg"), "--batch", "--yes", "--quiet"]
            + ["--pinentry-mode", "loopback", "--passphrase-file", str(self.tmp / "pass")]
            + ["--symmetric", "--output", str(out), str(plain)],
            check=True,
        )
        digest = hashlib.sha256(out.read_bytes()).hexdigest()
        out.with_name(out.name + ".sha256").write_text(f"{digest}  {out.name}\n")
        return out

    def run_test(self, **env: str) -> subprocess.CompletedProcess:
        done = subprocess.run(
            ["bash", str(SCRIPT)],
            env={
                "PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}",
                "HOME": str(self.tmp),
                "FAKE": str(self.fake),
                "PASSPHRASE_FILE": str(self.tmp / "pass"),
                "BACKUP_DIR": str(self.tmp / "usb"),
                **env,
            },
            capture_output=True,
            text=True,
            timeout=120,
        )
        for private in ("made-up", MADE_UP_WORDS):
            self.assertNotIn(private, done.stdout + done.stderr)
        self.assertNotIn(MADE_UP_WORDS, (self.fake / "command").read_text())
        self.assertTrue((self.fake / "boxes" / "foreign").exists(), "not ours to remove")
        return done

    def boxes(self) -> list[str]:
        return [p.name for p in (self.fake / "boxes").iterdir() if p.name != "foreign"]

    def refused(self, done: subprocess.CompletedProcess, *said: str) -> None:
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertNotIn("restore test passed", done.stdout)
        for text in said:
            self.assertIn(text, done.stdout)

    def clean(self, done: subprocess.CompletedProcess) -> None:
        self.assertEqual(self.boxes(), [])
        self.assertEqual(list((self.fake / "run").iterdir()), [])
        self.assertIn("ok    throwaway database removed", done.stdout)
        self.assertIn("ok    scratch folder removed", done.stdout)

    # -- a whole archive -----------------------------------------------------

    def test_a_whole_archive_passes_and_nothing_is_left(self) -> None:
        self.archive()
        done = self.run_test()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("FAIL", done.stdout)
        self.assertIn("restore test passed", done.stdout)
        self.clean(done)
        # Linux takes at most 128 KiB in one argument, and the tool rides in it.
        self.assertLess((self.fake / "command").stat().st_size, 100_000)

    # -- an incomplete one ---------------------------------------------------

    def test_documents_that_restore_only_in_part_fail(self) -> None:
        state = "homeserver/es-operator-state"
        docs = f"{state}/dashboard-users-v1.docs.ndjson.gz"
        action = PAIR.splitlines()[0]
        for name, body in {
            "cut after an action line": gzip.compress((PAIR + action).encode()),
            "only an action line": gzip.compress(action.encode()),
            "an action without an id": gzip.compress(b'{"index":{}}\n{"subject":"made-up"}\n'),
            "an empty file": b"",
            "no file": None,
            "cut-off compression": gzip.compress(PAIR.encode())[:-9],
        }.items():
            with self.subTest(name):
                self.archive({docs: body})
                done = self.run_test()
                self.refused(done, "FAIL  operator documents can all be restored")
                self.assertRegex(done.stdout, r"(?m)^      dashboard-users-v1: ")
                self.assertNotIn("dashboard-config-v1", done.stdout)
                self.assertEqual(done.stdout.count("FAIL"), 1, done.stdout)
                self.clean(done)

    def test_settings_volumes_and_owners_that_are_not_whole_fail(self) -> None:
        settings = "private settings of every sensor are there"
        volumes = "volume archives are whole"
        owners = "every file gets its owner and mode back"
        for name, changes, check in (
            ("settings missing", {"homeserver/sensor-settings.names": "one\ntwo\n"}, settings),
            ("settings empty", {"homeserver/sensor-settings/one/identity.json": ""}, settings),
            ("no list of settings", {"homeserver/sensor-settings.names": None}, settings),
            ("empty list of settings", {"homeserver/sensor-settings.names": ""}, settings),
            ("volume missing", {"homeserver/volumes.names": "dashboard-state\nb\n"}, volumes),
            ("no list of volumes", {"homeserver/volumes.names": None}, volumes),
            ("an owner missing", {"vps/owners.txt": "600 0:0 env/file\n"}, owners),
        ):
            with self.subTest(name):
                self.archive(changes)
                done = self.run_test()
                self.refused(done, f"FAIL  {check}")
                self.assertEqual(done.stdout.count("FAIL"), 1, done.stdout)
                self.clean(done)

    def test_an_archive_that_calls_itself_incomplete_fails(self) -> None:
        self.archive({"MANIFEST.txt": "status     INCOMPLETE -- missing: x\n"})
        self.refused(self.run_test(), "FAIL  manifest says complete")

    # -- the clean-up --------------------------------------------------------

    def test_a_container_that_stays_fails_the_test(self) -> None:
        self.archive()
        done = self.run_test(FAKE_RM="1")
        self.refused(done, "FAIL  the throwaway database is left behind")
        self.assertIn("ok    scratch folder removed", done.stdout)
        self.assertEqual(self.boxes(), ["new"])

    def test_a_folder_that_stays_fails_the_test(self) -> None:
        self.archive()
        done = self.run_test(FAKE_UMOUNT="1")
        self.refused(done, "FAIL  the scratch folder is left behind")
        self.assertIn("ok    throwaway database removed", done.stdout)

    def test_docker_that_cannot_be_asked_proves_nothing(self) -> None:
        self.archive()
        done = self.run_test(FAKE_PS="1")
        self.refused(done, "FAIL  can't tell whether the throwaway database is gone")
        self.assertNotIn("database removed", done.stdout)

    def test_a_container_that_was_made_but_did_not_start_is_removed(self) -> None:
        self.archive()
        done = self.run_test(FAKE_START="1")
        self.refused(done, "FAIL  throwaway database starts")
        self.assertNotIn("identity database loads", done.stdout)
        self.clean(done)
        done = self.run_test(FAKE_LOGS="silent")
        self.refused(done, "FAIL  throwaway database starts")
        self.clean(done)

    def test_a_stop_while_the_container_is_made_cleans_up(self) -> None:
        self.archive()
        done = self.run_test(FAKE_TERM="1")
        self.refused(done)
        self.assertNotIn("identity database", done.stdout)
        self.clean(done)

    def test_a_stop_before_anything_was_made_says_so(self) -> None:
        nothing = ("ok    no throwaway database to remove", "ok    no scratch folder to remove")
        self.refused(self.run_test(), "FAIL  no archive found", *nothing)
        self.archive()
        self.refused(self.run_test(FAKE_MOUNT="1"), "FAIL  no folder in memory", *nothing)
        (self.tmp / "pass").write_text("another one\n")
        done = self.run_test()
        self.refused(done, "FAIL  archive decrypts and unpacks", nothing[0])
        self.assertIn("ok    scratch folder removed", done.stdout)
        self.assertEqual(list((self.fake / "run").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
