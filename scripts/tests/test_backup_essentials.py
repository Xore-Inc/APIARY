#!/usr/bin/env python3
"""Offline tests for scripts/backup-essentials.sh (#3709).

Incident #3708 found an archive that silently lacked the installer answers
file and the dashboard operator state, reached only 2 of 3 destinations, and
was produced by an installed copy six weeks older than the checkout -- with
exit status 0 throughout. What is pinned here is that none of those can be
quiet again:

  * every REQUIRED item missing from the collected tree makes the run exit 1
    with an ERROR line naming it (the archive is still written);
  * a destination that cannot be written, or a USB path that is not a mounted
    filesystem, is a failed destination in the exit status -- and the
    unmounted path is never created or written to;
  * an installed copy whose sha256 stamp differs from the checkout (or has no
    stamp) logs a WARNING, and `--check` fails on it.

No network and no real hosts: `ssh`/`scp` are stubs on PATH that serve canned
tar streams for the homeserver and VPS collectors and run the trivial
follow-up commands locally. The fixtures hold placeholder bytes only.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import pathlib
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "backup-essentials.sh"
COLLECT_LIB = REPO_ROOT / "scripts" / "lib" / "backup-collect.sh"
INSTALLER = REPO_ROOT / "scripts" / "install-backup-essentials.sh"

# One entry per REQUIRED item: tree path inside the homeserver tar.
REQUIRED = {
    "installer answers file": "installer/etc_apiary_install-home.conf",
    "operator-state export": "es-operator-state/MANIFEST.txt",
    "Keycloak dump": "keycloak/keycloak.sql.gz",
    "stack .env files": "env/honeypot-dashboard.env",
    "WireGuard keys": "wireguard/wg0.conf",
    "host keys and identities": "etc-apiary/service-identities/example",
    "Swarm secrets": "swarm-secrets/app_token_v1",
    "sensors' private settings": "sensor-settings.names",
    "list of volumes": "volumes.names",
}

# What an export of one index looks like. All of it is made up.
PAIR = '{"index":{"_id":"u"}}\n{"subject":"made-up"}\n'
STATE_MANIFEST = """# APIARY operator state export
ok         dashboard-users-v1                     1 doc       45 B
#
# 1 of 1 indices captured, 45 B of documents.
"""


def archived(files: dict[str, str]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tf:
        for name, text in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(text)
            tf.addfile(info, io.BytesIO(text.encode()))
    return out.getvalue()


def default_files() -> dict[str, str | bytes]:
    return dict.fromkeys(REQUIRED.values(), "placeholder\n") | {
        "es-operator-state/MANIFEST.txt": STATE_MANIFEST,
        "es-operator-state/dashboard-users-v1.mapping.json": '{"mappings": {}}',
        "es-operator-state/dashboard-users-v1.docs.ndjson.gz": gzip.compress(PAIR.encode()),
        "sensor-settings.names": "one\ntwo\n",
        "sensor-settings/one/identity.json": "{}",
        "sensor-settings/two/identity.json": "{}",
        "volumes.names": "dashboard-state\n",
        "volumes/dashboard-state.tar.gz": archived({"users.json": "made-up"}),
    }


FAKE_SSH = r"""#!/usr/bin/env bash
# Stub for ssh: last arg is the remote command, the one before it the host.
cmd=${@: -1}
case $cmd in
  true|'sudo -n true') exit 0 ;;
  'sudo bash -s') cat >/dev/null; cat "$FAKE_HS_TAR"; exit 0 ;;
  'bash -s')      cat >/dev/null; cat "$FAKE_VPS_TAR"; exit 0 ;;
  mountpoint*)    [ "${FAKE_SERVER_MOUNTED:-1}" = 1 ]; exit $? ;;
  *) exec bash -c "$cmd" ;;
esac
"""

FAKE_SCP = r"""#!/usr/bin/env bash
# Stub for scp: sources are local files, destination is host:dir.
args=()
for a in "$@"; do case $a in -*|BatchMode*|ConnectTimeout*|ServerAliveInterval*) ;; *) args+=("$a") ;; esac; done
dest=${args[-1]#*:}
unset 'args[-1]'
# skip the value words of -o options
files=()
for a in "${args[@]}"; do [ -f "$a" ] && files+=("$a"); done
cp -- "${files[@]}" "$dest/"
"""


def write_exec(path: pathlib.Path, text: str) -> None:
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def make_tar(dest: pathlib.Path, root: pathlib.Path) -> None:
    """What a collector sends: the tree with its list of owners."""
    if not (root / "owners.txt").exists():
        command = f". {COLLECT_LIB}; list_owners {root}"
        subprocess.run(["bash", "-euc", command], check=True)
    with tarfile.open(dest, "w") as tf:
        for p in sorted(root.rglob("*")):
            tf.add(p, arcname=str(p.relative_to(root)), recursive=False)


MODULES = ("apiary-analysis", "apiary-backend", "apiary-sandbox")


class BackupEssentialsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="bkess-test."))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.hs_extra: dict[str, str | bytes | None] = {}
        self.hs_modes: dict[str, int] = {}
        # The script refuses a folder that isn't in memory.
        self.memory = pathlib.Path(tempfile.mkdtemp(prefix="bkess-test.", dir="/dev/shm"))
        self.addCleanup(shutil.rmtree, self.memory, ignore_errors=True)
        self.passphrase = self.tmp / "passphrase"
        self.passphrase.write_text("placeholder\n")
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        write_exec(self.bin / "ssh", FAKE_SSH)
        write_exec(self.bin / "scp", FAKE_SCP)
        self.vps_tar = self.tmp / "vps.tar"
        make_tar(self.vps_tar, self._tree("vps", {"env/vps.env": "PLACEHOLDER=1\n"}))

    def _tree(
        self, name: str, files: dict[str, str | bytes | None], modes: dict[str, int] | None = None
    ) -> pathlib.Path:
        root = self.tmp / f"tree-{name}"
        if root.exists():
            subprocess.run(["chmod", "-R", "u+rwX", str(root)], check=True)
            shutil.rmtree(root)
        root.mkdir()
        for rel, body in files.items():
            if body is None:
                continue
            f = root / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(body if isinstance(body, bytes) else body.encode())
        for rel, mode in (modes or {}).items():
            (root / rel).chmod(mode)
        return root

    def _hs_tar(self, omit: str | None = None) -> pathlib.Path:
        files = default_files() | self.hs_extra
        if omit:
            files.pop(REQUIRED[omit])
        out = self.tmp / "hs.tar"
        make_tar(out, self._tree("hs", files, self.hs_modes))
        return out

    def _run(
        self,
        *args: str,
        omit: str | None = None,
        script: pathlib.Path = SCRIPT,
        env_extra: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess:
        self.dest = {"srv": self.tmp / "dest-srv" / "apiary-backups"}
        (self.tmp / "dest-srv").mkdir(exist_ok=True)
        env = {
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "HOME": str(self.tmp),
            # Without it every test talks to the one agent in /run/user/<uid>,
            # and two that start it at the same moment get in each other's way.
            "GNUPGHOME": str(self._gnupg()),
            "HOMESERVER_SSH": "fake-hs",
            "VPS_SSH": "fake-vps",
            "DEST_SERVER_USB": str(self.dest["srv"]),
            "REPO_DIR": str(self.tmp / "no-checkout"),
            "PASSPHRASE_FILE": str(self.passphrase),
            "MEMORY_DIR": str(self.memory),
            "FAKE_HS_TAR": str(self._hs_tar(omit)),
            "FAKE_VPS_TAR": str(self.vps_tar),
        }
        env.update(env_extra or {})
        return subprocess.run(
            ["bash", str(script), *args], env=env, text=True, capture_output=True, timeout=120
        )

    def _archives(self, d: pathlib.Path) -> list[pathlib.Path]:
        return sorted(d.glob("apiary-essentials-*.tar.gz.gpg")) if d.is_dir() else []

    def _read(self, member: str) -> str:
        """One file of the archive on the stand-in USB disk."""
        plain = subprocess.run(
            ["gpg", "--batch", "--quiet", "--homedir", str(self._gnupg()), "--pinentry-mode"]
            + ["loopback", "--passphrase-file", str(self.passphrase), "-d"]
            + [str(self._archives(self.dest["srv"])[0])],
            check=True,
            capture_output=True,
        ).stdout
        with tarfile.open(fileobj=io.BytesIO(plain)) as tf:
            return tf.extractfile(member).read().decode()

    def _gnupg(self) -> pathlib.Path:
        home = self.tmp / "gnupg"
        home.mkdir(mode=0o700, exist_ok=True)
        return home

    # -- the happy path ------------------------------------------------------

    def test_complete_run_exits_zero_and_writes_the_homeserver_usb(self) -> None:
        r = self._run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("stored on", r.stderr)
        self.assertEqual(len(self._archives(self.dest["srv"])), 1)
        # no other destination exists any more (#4456)
        self.assertFalse((self.tmp / "apiary-backups").exists())
        # the archive self-describes as complete
        manifest = self._read("./MANIFEST.txt")
        self.assertIn("status     complete", manifest)

    def test_nothing_unencrypted_is_left_or_put_on_a_disk(self) -> None:
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual(list(self.memory.iterdir()), [])
        self.assertEqual(
            [p.name for p in self.dest["srv"].iterdir() if ".gpg" not in p.name],
            ["RESTORE-README.txt"],
        )
        r = self._run(env_extra={"MEMORY_DIR": str(REPO_ROOT)})
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("is not in memory", r.stderr)
        for collector in SCRIPT.read_text().split("<<'REMOTE'")[1:]:
            self.assertIn("stage=$(memory_dir", collector)
            self.assertNotIn("mktemp", collector.split("\nREMOTE\n")[0])

    # -- required items ------------------------------------------------------

    def test_each_missing_required_item_fails_loudly(self) -> None:
        for item in REQUIRED:
            with self.subTest(item=item):
                r = self._run(omit=item)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn("ERROR: REQUIRED item missing", r.stderr)
                self.assertIn("archive is INCOMPLETE", r.stderr)
                # a partial archive is still written to the USB disk
                self.assertEqual(len(self._archives(self.dest["srv"])), 1)
                manifest = self._read("./MANIFEST.txt")
                self.assertIn("INCOMPLETE", manifest)
                shutil.rmtree(self.dest["srv"])

    def test_cut_off_operator_state_fails(self) -> None:
        # #5105: the alert export was cut at its size limit and the run stayed green.
        # #5610: a file that restores only in part, and an export without documents.
        docs = "es-operator-state/dashboard-users-v1.docs.ndjson.gz"
        manifest = "es-operator-state/MANIFEST.txt"
        absent = STATE_MANIFEST.replace("ok    ", "absent").replace("1 of 1", "0 of 1")
        for name, change in {
            "truncated": {manifest: STATE_MANIFEST.replace("ok       ", "truncated")},
            "failed": {manifest: STATE_MANIFEST.replace("ok    ", "failed")},
            "cut after an action line": {docs: gzip.compress(PAIR.splitlines()[0].encode())},
            "no file": {docs: None},
            "nothing exported": {docs: None, manifest: absent.replace("1 doc ", "0 docs")},
        }.items():
            with self.subTest(name):
                self.hs_extra = change
                self._incomplete("part of the dashboard operator state")

    def _incomplete(self, reason: str) -> subprocess.CompletedProcess:
        """The run is red, says why, and has still written what it has."""
        r = self._run()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(f"REQUIRED item missing: {reason}", r.stderr)
        self.assertIn(reason, self._read("./MANIFEST.txt"))
        self.assertEqual(list(self.memory.iterdir()), [])
        shutil.rmtree(self.dest["srv"])
        return r

    # -- lists of what has to be there (#5355) -------------------------------

    def test_sensor_settings_that_are_named_have_to_be_there(self) -> None:
        for name, change, reason in (
            ("empty list", {"sensor-settings.names": ""}, "the list of the sensors' private"),
            (
                "a folder is missing",
                {"sensor-settings/two/identity.json": None},
                "private settings of a sensor (homeserver/sensor-settings/two)",
            ),
            (
                "a folder without content",
                {"sensor-settings/two/identity.json": ""},
                "private settings of a sensor (homeserver/sensor-settings/two)",
            ),
        ):
            with self.subTest(name):
                self.hs_extra = change
                r = self._incomplete(reason)
                self.assertNotIn("sensor-settings/one)", r.stderr)

    def test_settings_that_are_gone_since_the_last_archive_are_a_warning(self) -> None:
        r = self._run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("were in the last archive", r.stderr)
        self.assertIn("this one does not:\n  none", self._read("./MANIFEST.txt"))
        shutil.rmtree(self.dest["srv"])
        self.hs_extra = {
            "sensor-settings.names": "one\n",
            "sensor-settings/two/identity.json": None,
        }
        r = self._run(env_extra={"FAKE_SERVER_MOUNTED": "0"})
        self.assertEqual(r.returncode, 1, r.stderr)
        # That one was never written, so the next run still compares with the first.
        r = self._run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WARNING: sensor settings 'two' were in the last archive", r.stderr)
        self.assertNotIn("'one'", r.stderr)
        self.assertIn("this one does not:\n  two", self._read("./MANIFEST.txt"))
        shutil.rmtree(self.dest["srv"])
        self.assertNotIn("were in the last archive", self._run().stderr)

    def test_a_folder_that_cannot_be_written_leaves_nothing_behind(self) -> None:
        self.hs_modes = {
            "sensor-settings/one/identity.json": 0o400,
            "sensor-settings/one": 0o550,
        }
        r = self._run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(list(self.memory.iterdir()), [])
        listed = self._read("./homeserver/owners.txt")
        self.assertRegex(listed, r"(?m)^550 \d+:\d+ sensor-settings/one$")
        self.assertRegex(listed, r"(?m)^400 \d+:\d+ sensor-settings/one/identity.json$")

    def test_a_volume_that_is_named_has_to_be_there_and_whole(self) -> None:
        file = "volumes/dashboard-state.tar.gz"
        whole = archived({"users.json": "made-up " * 400})
        for name, body in {
            "missing": None,
            "empty": b"",
            "cut off": whole[:-12],
            "no tar": gzip.compress(b"made-up" * 200),
        }.items():
            with self.subTest(name):
                self.hs_extra = {file: body}
                self._incomplete(f"the volume dashboard-state (homeserver/{file})")
        with self.subTest("empty list"):
            self.hs_extra = {"volumes.names": ""}
            self._incomplete("the list of volumes")

    def test_a_file_without_an_owner_on_the_list_fails(self) -> None:
        # #5625: a nested owners.txt wasn't on the list, and nobody noticed.
        self.hs_extra = {"owners.txt": "600 0:0 env/honeypot-dashboard.env\n"}
        self._incomplete("owner and mode of every file (homeserver/owners.txt")
        self.hs_extra = {}
        make_tar(
            self.vps_tar, self._tree("vps", {"env/vps.env": "A=1\n", "owners.txt": "600 0:0 x\n"})
        )
        self._incomplete("owner and mode of every file (vps/owners.txt")

    def test_manifest_names_the_secrets_it_does_not_hold(self) -> None:
        self.hs_extra = {"swarm-secrets.names": "app_token_v1\nedge_key_v1\ninit_password_v1\n"}
        make_tar(
            self.vps_tar,
            self._tree("vps", {"env/vps.env": "A=1\n", "swarm-secrets/edge_key_v1": "x\n"}),
        )
        r = self._run()
        self.assertEqual(r.returncode, 0, r.stderr)
        manifest = self._read("./MANIFEST.txt")
        held_back = manifest.split("does NOT hold")[1].split("Restore procedure")[0]
        self.assertIn("  init_password_v1", held_back)
        self.assertNotIn("app_token_v1", held_back)
        self.assertNotIn("edge_key_v1", held_back)

    def test_dry_run_also_fails_on_missing_item(self) -> None:
        r = self._run("--dry-run", omit="operator-state export")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("es-operator-state", r.stderr)

    # -- destinations --------------------------------------------------------

    def test_workstation_destinations_are_gone(self) -> None:
        text = SCRIPT.read_text()
        for gone in ("DEST_LOCAL_USB", "DEST_LOCAL_DISK", "00586654", "copy_local"):
            self.assertNotIn(gone, text)
        self.assertIn("mountpoint -q", text)

    def _module(self, name: str) -> str:
        """A stand-in for a module repository; returns the commit to pin."""
        module = self.tmp / "org" / f"{name}.git"
        for folder in ("docs", "ghidra", "feeds", "scripts", "stacks"):
            (module / folder).mkdir(parents=True)
        (module / "README.md").write_text("module\n")
        (module / "docs" / "models.md").write_text("pinned\n")
        (module / "ghidra" / "install.sh").write_text("true\n")
        (module / "feeds" / "install-feeds.sh").write_text("true\n")
        (module / "ghidra" / "weights.bin").write_text("not a runbook\n")
        (module / "scripts" / "smoke.sh").write_text("true\n")
        (module / "stacks" / "stack.yml").write_text("services: {}\n")
        self._git(module, "init", "-q")
        self._git(module, "add", "-A")
        self._git(module, "commit", "-q", "-m", "pinned")
        commit = subprocess.check_output(["git", "-C", str(module), "rev-parse", "HEAD"], text=True)
        (module / "docs" / "models.md").write_text("newer than the pin\n")
        self._git(module, "commit", "-q", "-a", "-m", "newer")
        return commit.strip()

    def _checkout(self, commit: str = "") -> pathlib.Path:
        """A main that pins both modules, or a commit nobody has."""
        checkout = self.tmp / "no-checkout"
        (checkout / "docs").mkdir(parents=True)
        (checkout / "docs" / "BACKUP-ESSENTIALS.md").write_text("from main\n")
        (checkout / "modules").mkdir()
        lock = {n: {"commit": commit or self._module(n)} for n in MODULES}
        lock["apiary-build"] = {"commit": "f" * 40}
        (checkout / "modules" / "lock.json").write_text(json.dumps(lock, indent=2))
        self._git(checkout, "init", "-q")
        self._git(checkout, "add", "-A")
        self._git(checkout, "commit", "-q", "-m", "main")
        self._git(checkout, "update-ref", "refs/remotes/origin/main", "HEAD")
        return checkout

    def test_module_runbooks_come_from_the_pinned_commit_and_survive_an_outage(self) -> None:
        self._checkout()
        org = {"MODULE_ORG": str(self.tmp / "org")}
        for outage in (False, True):
            with self.subTest(outage=outage):
                if outage:
                    shutil.rmtree(self.tmp / "org")
                    shutil.rmtree(self.dest["srv"])
                r = self._run(env_extra=org)
                self.assertEqual(r.returncode, 0, r.stderr)
                for name in MODULES:
                    text = self._read(f"./repo/modules/{name}/docs/models.md")
                    self.assertEqual(text, "pinned\n", name)
                module = "./repo/modules/apiary-analysis"
                self.assertEqual(self._read(f"{module}/ghidra/install.sh"), "true\n")
                # Host installers live beside docs/ and ghidra/; the whole module is taken.
                self.assertEqual(self._read(f"{module}/feeds/install-feeds.sh"), "true\n")
                with self.assertRaises(KeyError):
                    self._read(f"{module}/ghidra/weights.bin")

    def test_missing_module_runbooks_fail_the_run_but_not_the_archive(self) -> None:
        self._checkout("0" * 40)
        r = self._run(env_extra={"MODULE_ORG": str(self.tmp / "nowhere")})
        self.assertNotEqual(r.returncode, 0)
        for name in MODULES:
            self.assertIn(f"REQUIRED item missing: runbooks of {name}", r.stderr)
            self.assertIn(f"runbooks of {name}", self._read("./MANIFEST.txt"))

    def test_working_tree_fallback_names_the_missing_modules(self) -> None:
        checkout = self._checkout()
        self._git(checkout, "update-ref", "-d", "refs/remotes/origin/main")
        r = self._run(env_extra={"MODULE_ORG": str(self.tmp / "org")})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("runbooks taken from its working tree", r.stderr)
        for name in MODULES:
            self.assertIn(f"REQUIRED item missing: runbooks of {name}", r.stderr)
        self.assertEqual(self._read("./repo/docs/BACKUP-ESSENTIALS.md"), "from main\n")

    def test_runbooks_come_from_origin_main_not_the_working_tree(self) -> None:
        checkout = self._checkout()
        (checkout / "docs" / "BACKUP-ESSENTIALS.md").write_text("dirty working tree\n")
        r = self._run(env_extra={"MODULE_ORG": str(self.tmp / "org")})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("runbooks from origin/main", r.stderr)
        body = self._read("./repo/docs/BACKUP-ESSENTIALS.md")
        self.assertEqual(body, "from main\n")

    def test_unmounted_server_usb_is_failed(self) -> None:
        r = self._run(env_extra={"FAKE_SERVER_MOUNTED": "0"})
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("is not mounted on", r.stderr)
        self.assertEqual(self._archives(self.dest["srv"]), [])

    # -- stale installed copy ------------------------------------------------

    def _installed_copy(self, stamp: str | None) -> pathlib.Path:
        checkout = self.tmp / "no-checkout"
        (checkout / "scripts").mkdir(parents=True, exist_ok=True)
        shutil.copy(SCRIPT, checkout / "scripts" / "backup-essentials.sh")
        inst = self.tmp / "libexec" / "apiary-backup-essentials.sh"
        inst.parent.mkdir(exist_ok=True)
        shutil.copy(SCRIPT, inst)
        # install-backup-essentials.sh puts these beside it.
        tool = "es-operator-state-backup.py"
        shutil.copy(REPO_ROOT / "scripts" / tool, inst.parent / f"apiary-{tool}")
        for lib in ("task-container.sh", "backup-collect.sh"):
            shutil.copy(REPO_ROOT / "scripts" / "lib" / lib, inst.parent / f"apiary-{lib}")
        stamp_file = pathlib.Path(str(inst) + ".src-sha256")
        stamp_file.unlink(missing_ok=True)
        if stamp is not None:
            stamp_file.write_text(stamp + "\n")
        return inst

    def test_matching_stamp_is_quiet(self) -> None:
        sha = hashlib.sha256(SCRIPT.read_bytes()).hexdigest()
        r = self._run(script=self._installed_copy(sha))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("installed copy", r.stderr)

    def test_stale_stamp_warns(self) -> None:
        r = self._run(script=self._installed_copy("0" * 64))
        self.assertIn("differs from origin/main", r.stderr)
        self.assertIn("install-backup-essentials.sh", r.stderr)

    def _git(self, repo: pathlib.Path, *args: str) -> None:
        subprocess.run(
            ["git", "-C", str(repo), *args],
            check=True,
            capture_output=True,
            env={
                **os.environ,
                "GIT_AUTHOR_NAME": "t",
                "GIT_AUTHOR_EMAIL": "t@t",
                "GIT_COMMITTER_NAME": "t",
                "GIT_COMMITTER_EMAIL": "t@t",
            },
        )

    def test_stamp_is_compared_with_origin_main_not_the_working_tree(self) -> None:
        # #4212: REPO_DIR is a checkout that lags main (APIARY-grit on
        # grit-base). A copy installed from main must not warn because the
        # checkout's working tree is older, and a copy that differs from main
        # must warn even when the working tree happens to match it.
        inst = self._installed_copy(None)
        checkout = self.tmp / "no-checkout"
        self._git(checkout, "init", "-q")
        self._git(checkout, "add", "-A")
        self._git(checkout, "commit", "-q", "-m", "main")
        self._git(checkout, "update-ref", "refs/remotes/origin/main", "HEAD")
        main_sha = hashlib.sha256(SCRIPT.read_bytes()).hexdigest()
        (checkout / "scripts" / "backup-essentials.sh").write_text("# older grit-base copy\n")
        pathlib.Path(str(inst) + ".src-sha256").write_text(main_sha + "\n")
        r = self._run(script=inst)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("installed copy", r.stderr)
        pathlib.Path(str(inst) + ".src-sha256").write_text(
            hashlib.sha256(b"# older grit-base copy\n").hexdigest() + "\n"
        )
        r = self._run(script=inst)
        self.assertIn("differs from origin/main", r.stderr)

    def test_missing_stamp_warns(self) -> None:
        r = self._run(script=self._installed_copy(None))
        self.assertIn("has no install stamp", r.stderr)

    def test_check_mode_fails_on_stale_copy(self) -> None:
        # --check needs a fresh archive somewhere; a normal run provides it
        # (the stale copy itself is exercised by the run below, not the first).
        self.assertEqual(self._run().returncode, 0)
        inst = self._installed_copy("0" * 64)
        env = {
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "HOME": str(self.tmp),
            # Without it every test talks to the one agent in /run/user/<uid>,
            # and two that start it at the same moment get in each other's way.
            "GNUPGHOME": str(self._gnupg()),
            "HOMESERVER_SSH": "fake-hs",
            "DEST_SERVER_USB": str(self.dest["srv"]),
            "REPO_DIR": str(self.tmp / "no-checkout"),
        }
        r = subprocess.run(
            ["bash", str(inst), "--check"], env=env, text=True, capture_output=True, timeout=60
        )
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("installed copy of this script is stale", r.stderr)

    # -- collector paths and installer stamp (static) ------------------------

    def test_collector_looks_where_the_installer_conf_really_lives(self) -> None:
        text = SCRIPT.read_text()
        for path in (
            "/etc/apiary/install-home.conf",
            "/root/apiary-install/install-homeserver.conf",
            "/home/*/install/install-homeserver.conf",
        ):
            self.assertIn(path, text)

    def test_installer_writes_the_stamp_the_script_reads(self) -> None:
        text = INSTALLER.read_text()
        self.assertIn('"$libexec.src-sha256"', text)
        self.assertIn(".src-sha256", SCRIPT.read_text())


class RulesPublisherTest(unittest.TestCase):
    def test_its_settings_are_collected_without_the_token(self):
        text = SCRIPT.read_text()
        start = text.index("if [ -d /etc/apiary-rules-publish ]; then")
        block = text[start : text.index("\nfi\n", start) + 4]
        with tempfile.TemporaryDirectory() as tmp:
            conf, stage = pathlib.Path(tmp, "conf"), pathlib.Path(tmp, "stage")
            (conf / "sources").mkdir(parents=True)
            for name in (
                "catalog.json",
                "denylist.txt",
                "sources/a.yar",
                "token",
                "token.new",
                "config.json.bak-1",
            ):
                (conf / name).write_text("invented\n")
            subprocess.run(
                [
                    "bash",
                    "-euo",
                    "pipefail",
                    "-c",
                    block.replace("/etc/apiary-rules-publish", str(conf)),
                ],
                check=True,
                capture_output=True,
                env={"PATH": os.environ["PATH"], "stage": str(stage)},
            )
            copied = stage / "etc-apiary-rules-publish"
            self.assertEqual(
                sorted(str(p.relative_to(copied)) for p in copied.rglob("*") if p.is_file()),
                ["catalog.json", "denylist.txt", "sources/a.yar"],
            )


if __name__ == "__main__":
    unittest.main()
