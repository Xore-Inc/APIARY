#!/usr/bin/env python3
"""SSH policy, SSH guard, file checks and the weekly report of the hosts."""

import datetime
import gzip
import importlib.machinery
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from ipaddress import ip_network
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True


def load(path):
    loader = importlib.machinery.SourceFileLoader(
        Path(path).name.replace("-", "_"), str(ROOT / path)
    )
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


GUARD = load("ops/ssh/apiary-ssh-guard")
FILES = load("ops/host-baseline/apiary-host-guard")
WATCH = load("scripts/host-updates-watch.py")


class SshPolicy(unittest.TestCase):
    def render(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".env") as conf:
            conf.write(text)
            conf.flush()
            return subprocess.run(
                [ROOT / "ops/ssh/apply-ssh-policy.sh", "render"],
                env={**os.environ, "APIARY_SSH_POLICY": conf.name},
                capture_output=True,
                text=True,
            )

    def test_password_only_inside_the_match_block(self):
        out = self.render("PASSWORD_USER=admin\nPASSWORD_FROM=192.0.2.0/24\nTRUSTED=::1\n").stdout
        before, block = out.split("Match User admin Address 192.0.2.0/24")
        self.assertIn("PasswordAuthentication no", before)
        self.assertNotIn("PasswordAuthentication yes", before)
        self.assertIn("PasswordAuthentication yes", block)
        # fail2ban alone slows that range down.
        self.assertIn("PerSourcePenaltyExemptList ::1,192.0.2.0/24", before)

    def test_keys_only_without_a_password_user(self):
        out = self.render("TRUSTED=::1\n").stdout
        self.assertNotIn("PasswordAuthentication yes", out)
        self.assertNotIn("Match User", out)

    def test_password_without_a_range_or_no_trusted_hosts_is_refused(self):
        self.assertNotEqual(self.render("PASSWORD_USER=admin\nTRUSTED=::1\n").returncode, 0)
        self.assertNotEqual(self.render("PASSWORD_USER=\n").returncode, 0)

    def test_the_example_renders(self):
        example = (ROOT / "ops/ssh/hosts/ssh-policy.env.example").read_text()
        self.assertEqual(self.render(example).returncode, 0)


class SshGuard(unittest.TestCase):
    def test_a_tunnel_endpoint_is_an_own_address(self):
        text = "wg0\tKEY1\t198.51.100.7:51820\nwg0\tKEY2\t(none)\nwg0\tKEY3\t[2001:db8::1]:51820\n"
        with mock.patch.object(GUARD, "run", return_value=text):
            networks = GUARD.own({"TRUSTED": "127.0.0.0/8, 10.0.0.2"})
        for address in ("198.51.100.7", "2001:db8::1", "10.0.0.2", "::ffff:198.51.100.7"):
            self.assertTrue(GUARD.is_own(address, networks), address)
        self.assertFalse(GUARD.is_own("198.51.100.8", networks))

    def test_fail2ban_gets_the_own_addresses_and_loses_their_bans(self):
        calls = []

        def run(args, **_):
            calls.append(args)
            return {"ignoreip": "|- 127.0.0.0/8", "banip": "192.0.2.1 203.0.113.9"}.get(
                args[-1], ""
            )

        networks = [ip_network("127.0.0.0/8"), ip_network("192.0.2.1/32")]
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(GUARD, "JAIL_OWN", Path(folder) / "own.local"),
            mock.patch.object(GUARD, "run", side_effect=run),
            mock.patch.object(GUARD.subprocess, "run", return_value=mock.Mock(returncode=0)),
        ):
            GUARD.tell_fail2ban(networks)
            self.assertIn("ignoreip = 127.0.0.0/8 192.0.2.1\n", GUARD.JAIL_OWN.read_text())
        self.assertIn(["fail2ban-client", "set", "sshd", "addignoreip", "192.0.2.1"], calls)
        self.assertIn(["fail2ban-client", "set", "sshd", "unbanip", "192.0.2.1"], calls)
        self.assertNotIn(["fail2ban-client", "set", "sshd", "unbanip", "203.0.113.9"], calls)

    def signins(self, lines):
        entries = [
            {"__CURSOR": str(i), "__REALTIME_TIMESTAMP": "1000000", "MESSAGE": m}
            for i, m in enumerate(lines)
        ]
        conf = {"TRUSTED": "::1", "SIGNIN_KEYS": "SHA256:own", "SIGNIN_KEYS_ANYWHERE": "SHA256:ci"}
        journal = "\n".join(map(json.dumps, entries))
        with (
            tempfile.TemporaryDirectory() as state,
            mock.patch.object(GUARD, "STATE", Path(state)),
            mock.patch.object(GUARD, "own", return_value=[ip_network("192.0.2.1/32")]),
            mock.patch.object(GUARD, "run", return_value=journal),
        ):
            return GUARD.signins(conf)

    def test_unexpected_signins_stay_open(self):
        line = "Accepted publickey for root from {} port 5 ssh2: ED25519 {}"
        self.assertEqual(self.signins([line.format("192.0.2.1", "SHA256:own")]), 0)
        self.assertEqual(self.signins([line.format("203.0.113.9", "SHA256:ci")]), 0)
        self.assertEqual(self.signins([line.format("203.0.113.9", "SHA256:own")]), 1)
        self.assertEqual(self.signins([line.format("192.0.2.1", "SHA256:other")]), 1)
        self.assertEqual(self.signins(["Accepted password for root from 192.0.2.1 port 5 ssh2"]), 1)


class HostGuard(unittest.TestCase):
    def test_only_what_rpm_compares_is_vouched_for(self):
        g = load("ops/host-baseline/apiary-host-guard")
        rows = {
            "compared": ["-1 0 /etc/file", "-1 0 /etc/link", "-2 0 /etc/link"],
            "not compared": [
                "-1 64 /etc/file",  # ghost
                "-1 64 /etc/link",  # ghost
                "-2 0 /etc/file",  # no digest bit
                "-5 0 /etc/link",  # no link bit
            ],
        }
        kinds = {"islink": "/etc/link", "isfile": "/etc/file"}
        with unittest.mock.patch.multiple(
            os.path, **{f: lambda p, at=at: p == at for f, at in kinds.items()}
        ):
            for expected, listed in rows.items():
                for row in listed:
                    g.run = lambda cmd, row=row: subprocess.CompletedProcess(cmd, 0, row)
                    self.assertEqual(bool(g.unchecked("p")), expected != "compared", row)

    def test_links_in_the_certificate_folders(self):
        g = load("ops/host-baseline/apiary-host-guard")
        inside = "/etc/pki/ca-trust/extracted/pem/directory-hash/a.pem"
        for link, target, taken in (
            (True, inside, True),
            (True, "/usr/share/evil.pem", False),
            (False, inside, False),  # a file where a hash link was
        ):
            g.real = lambda p, target=target: target
            with unittest.mock.patch.object(os.path, "islink", lambda p, link=link: link):
                name = "/etc/pki/tls/certs/0123abcd.0"
                self.assertEqual(g.on_the_packages_word(name), taken, (link, target))

    def test_boot_files_have_a_counterpart_or_a_logged_install(self):
        g = load("ops/host-baseline/apiary-host-guard")
        for path, parts in (
            ("/boot/vmlinuz-6.1-2.x86_64", ("vmlinuz", "6.1-2.x86_64", None)),
            ("/boot/.vmlinuz-6.1-2.x86_64.hmac", (".vmlinuz", "6.1-2.x86_64", ".hmac")),
            ("/boot/symvers-6.1-2.x86_64.xz", ("symvers", "6.1-2.x86_64", ".xz")),
        ):
            self.assertEqual(g.BOOT_COPY.fullmatch(path).groups(), parts)
        self.assertIsNone(g.BOOT_COPY.fullmatch("/boot/vmlinuz-0-rescue/x"))
        with tempfile.TemporaryDirectory() as folder:
            image, log = Path(folder, "initramfs-6.1.img"), Path(folder, "rpm.log")
            image.touch()
            g.MADE_HERE = re.compile(re.escape(folder) + r"/initramfs-(\d.*)\.img()")
            g.PACKAGE_LOGS = [str(log), str(log) + ".1"]
            made = os.lstat(image).st_ctime
            noted = []
            g.note = lambda event, **data: noted.append(data["path"])

            def explained(before, what="Installed: kernel-core-6.1"):
                at = datetime.datetime.fromtimestamp(made - before).astimezone()
                log.write_text(f"{at:%Y-%m-%dT%H:%M:%S%z} SUBDEBUG {what}\n")
                return g.boot_explained(str(image))

            self.assertFalse(g.boot_explained(str(image)), "no log")
            self.assertTrue(explained(60))
            self.assertTrue(explained(360, "Upgrade: dracut-107-11.el10.x86_64"))
            self.assertFalse(explained(3600), "an hour before")
            self.assertFalse(explained(-60), "logged after the file was made")
            self.assertFalse(explained(60, "Erase: kernel-core-6.0"))
            self.assertFalse(explained(60, "Installed: kernelshark-2.0"))
            self.assertFalse(explained(60, "Installed: kernel-headers-6.1"))
            self.assertFalse(explained(60, "Installed: kernel-core-6.2"), "other one")
            self.assertEqual(noted, [str(image)] * 2, "each one taken is written down")
            image.unlink()
            image.symlink_to("rpm.log")
            self.assertFalse(explained(60), "a link")

    def test_a_boot_copy_or_link_holds_what_its_source_holds(self):
        g = load("ops/host-baseline/apiary-host-guard")
        with tempfile.TemporaryDirectory() as folder:
            source, copy = Path(folder, "vmlinuz"), Path(folder, "copy")
            source.write_text("kernel")
            altered = set()
            g.boot_source = lambda p: str(source)
            g.package_broken = lambda paths: set(paths) & altered
            copy.write_text("kernel")
            self.assertTrue(g.boot_explained(str(copy)))
            copy.write_text("other")
            self.assertFalse(g.boot_explained(str(copy)))
            copy.unlink()
            copy.symlink_to(source)
            self.assertTrue(g.boot_explained(str(copy)))
            altered.add(str(source))
            self.assertFalse(g.boot_explained(str(copy)), "the source does not verify")
            altered.clear()
            copy.unlink()
            copy.symlink_to("vmlinuz")
            self.assertTrue(g.boot_explained(str(copy)), "the same, relative")
            copy.unlink()
            copy.symlink_to("other")
            self.assertFalse(g.boot_explained(str(copy)), "points somewhere else")

    def test_boot_loader_entries_need_an_install_too(self):
        g = load("ops/host-baseline/apiary-host-guard")
        entry = f"/boot/loader/entries/{'a' * 32}-6.1.x86_64.conf"
        self.assertEqual(g.MADE_HERE.fullmatch(entry)[2], "6.1.x86_64")
        g.run = lambda cmd, ok=0: subprocess.CompletedProcess(cmd, 1, "not owned")
        with tempfile.TemporaryDirectory() as folder:
            here = str(Path(folder).resolve() / "entry.conf")
            Path(here).touch()
            g.LOADER_ENTRIES = os.path.dirname(here) + "/"
            for explained, found in ((False, {here}), (True, set())):
                g.boot_explained = lambda p, explained=explained: explained
                self.assertEqual(g.package_broken([here]), found)
        self.assertNotIn("loader", (ROOT / "ops/host-baseline/aide.conf").read_text())

    def test_a_file_has_one_name_in_both_spellings(self):
        g = load("ops/host-baseline/apiary-host-guard")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            (root / "usr/lib").mkdir(parents=True)
            (root / "lib").symlink_to("usr/lib")
            (root / "loop").symlink_to("loop")
            for name in ("swapped", "same"):
                (root / "usr/lib" / name).touch()
            said = {}

            def run(cmd, ok=0):
                out = {"-qf": "kernel\n", "-q": "", "-V": said["-V"]}[cmd[1]]
                return subprocess.CompletedProcess(cmd, 0, out)

            g.run = run
            for recorded, asked in (("lib", "usr/lib"), ("usr/lib", "lib")):
                said["-V"] = f"S.5......    {root}/{recorded}/swapped\n"
                paths = [f"{root}/{asked}/swapped", f"{root}/{asked}/same"]
                self.assertEqual(g.package_broken(paths), {paths[0]}, recorded)
            said["-V"] = ""
            for gone in (f"{root}/lib/gone", f"{root}/loop/same"):
                self.assertEqual(g.package_broken([gone]), {gone}, gone)

    def test_no_command_can_change_a_scanned_file(self):
        source = (ROOT / "ops/host-baseline/apiary-host-guard").read_text()
        self.assertNotRegex(source, r"--(remove|move|copy)\b")

    def test_findings_stay_until_acknowledged(self):
        with (
            tempfile.TemporaryDirectory() as state,
            mock.patch.object(FILES, "STATE", Path(state)),
        ):
            self.assertEqual(FILES.finish("malware", {}), 0)
            self.assertEqual(FILES.finish("malware", {"/a": "Test"}), 1)
            self.assertEqual(FILES.finish("malware", {}), 1)
            FILES.ack("malware")
            self.assertEqual(FILES.finish("malware", {}), 0)

    def test_planned_packages_never_install_by_themselves(self):
        text = (ROOT / "ops/host-baseline/automatic.conf").read_text()
        excluded = re.search(r"^excludepkgs = (.*)$", text, re.M).group(1).split()
        for name in ("docker-*", "containerd*", "kernel*", "libvirt*", "*nvidia*", "firewalld*"):
            self.assertIn(name, excluded)
        self.assertRegex(text, r"(?m)^reboot = never$")

    def scan(self, state, clamscan, full=True):
        with (
            mock.patch.object(FILES, "STATE", state),
            mock.patch.object(FILES, "SCAN_CONF", state / "conf"),
            mock.patch.object(FILES, "BATCH", 2),
            mock.patch.object(FILES, "run"),
            mock.patch.object(FILES.Path, "glob", return_value=[state / "conf"]),
            mock.patch.object(FILES, "clamscan", side_effect=clamscan),
        ):
            return FILES.malware(full)

    def files(self, folder):
        state, data = Path(folder) / "state", Path(folder) / "data"
        for path in (state, data / "node_modules", data / "samples"):
            path.mkdir(parents=True)
        for name in ("a", "b", "c", "d", "e", "samples/x", "node_modules/y"):
            (data / name).write_text("text")
        (data / "big").write_bytes(bytes(3 * 1024 * 1024))
        (state / "conf").write_text(
            f"scan {data}  # all\nskip */samples\nweekly */node_modules\nnight-max 2M\n"
        )
        return state

    def test_night_leaves_large_files_and_weekly_folders_to_sunday(self):
        with tempfile.TemporaryDirectory() as folder:
            state, seen = self.files(folder), {}
            for full in (False, True):
                names = []
                self.scan(state, lambda batch, _, names=names: names.extend(batch) or {}, full)
                seen[full] = [Path(n.decode().strip()).name for n in names]
        self.assertEqual(seen[False], ["a", "b", "c", "d", "e"])
        self.assertEqual(seen[True], ["a", "b", "big", "c", "d", "e", "y"])

    def test_a_stopped_full_scan_goes_on_where_it_was(self):
        with tempfile.TemporaryDirectory() as folder:
            state, answers, names = self.files(folder), [{}, None], []

            def clamscan(batch, _):
                answer = answers.pop(0) if answers else {}
                if answer is not None:
                    names.extend(Path(n.decode().strip()).name for n in batch)
                return answer

            self.assertEqual(self.scan(state, clamscan), 0)
            self.assertEqual(names, ["a", "b"])
            self.assertEqual(self.scan(state, clamscan), 0)
            self.assertEqual(names, ["a", "b", "big", "c", "d", "e", "y"])
            self.assertFalse((state / "full-position").exists())
            os.utime(state / "full-passed", (0, 0))
            answers.append(None)
            with self.assertRaisesRegex(SystemExit, "no complete full scan"):
                self.scan(state, clamscan)


def state(content, mode="100644"):
    return f"{mode} 0 0 {content} 0"


def said(before, after, **extra):
    return {"before": before, "after": after, "at": "2026-12-25T00:00:00", "by": "root", **extra}


class AnnouncedInstalls(unittest.TestCase):
    """#5178: only the exact announced write is planned."""

    def planned(self, now_state, rows, base=None, path="/etc/x", **other):
        listed = {path: rows, **other.get("listed", {})}
        baseline = {path: base or state("v0"), **other.get("baseline", {})}
        return path in FILES.planned([path], {path: now_state}, baseline, listed)

    def test_the_announced_content_and_mode(self):
        rows = [said(state("v0"), state("v1"))]
        self.assertTrue(self.planned(state("v1"), rows))
        self.assertFalse(self.planned(state("v1", "104644"), rows), "setuid on top")
        self.assertFalse(self.planned(state("evil"), rows), "changed after the install")
        self.assertFalse(self.planned(state("v1"), []), "nothing announced")

    def test_installs_in_a_row_and_no_way_back_by_hand(self):
        rows = [
            said(state("v0"), state("v1")),
            said(state("v1"), state("v2")),
            said(state("v2"), state("v3")),
        ]
        self.assertTrue(self.planned(state("v3"), rows))
        self.assertFalse(self.planned(state("v1"), rows), "an earlier announced version")
        self.assertTrue(self.planned(state("v3"), rows, base=state("v2")), "checked in between")

    def test_an_install_over_a_changed_file(self):
        self.assertFalse(self.planned(state("v1"), [said(state("evil"), state("v1"))]))

    def test_a_backup_copy_holds_only_what_the_original_was(self):
        original = [said(state("v0"), state("v1"))]
        for content, expected in (("v0", True), ("v1", True), ("evil", False)):
            rows = [said("gone", state(content), backup_of="/etc/o")]
            got = self.planned(
                state(content),
                rows,
                base="gone",
                listed={"/etc/o": original},
                baseline={"/etc/o": state("v0")},
            )
            self.assertEqual(got, expected, content)

    def test_announce_takes_a_source_never_the_file_itself(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(FILES, "STATE", Path(folder)),
            mock.patch.object(FILES.syslog, "syslog"),
        ):
            source, target = Path(folder, "source"), Path(folder, "target")
            source.write_text("new")
            target.write_text("old")
            for bad in (
                {"path": str(target), "source": str(target), "mode": "644"},
                {"path": "relative", "source": str(source), "mode": "644"},
                {"path": str(target), "source": str(source)},
                {"path": str(target), "source": str(source), "mode": "644", "link": "/x"},
                {"path": str(target), "backup_of": str(target)},
            ):
                with self.assertRaises(SystemExit, msg=bad):
                    FILES.announce(**bad)
            FILES.announce(str(target), source=str(source), mode="0644")
            row = FILES.announcements()[str(target)][0]
            self.assertEqual(row["before"], FILES.disk_state(str(target)))
            self.assertEqual(row["after"], state(FILES.checksum(b"new")))
            listed = Path(folder, "announced.jsonl")
            listed.write_text(listed.read_text().replace(row["at"], "2000-01-01T00:00:00"))
            self.assertEqual(FILES.announcements(), {}, "older than a day")
            listed.write_text(json.dumps(row) + "\n{broken\n")
            self.assertEqual(FILES.announcements(), {}, "a damaged list")

    def test_states_come_from_the_database_of_the_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            database = Path(folder, "db.gz")
            with gzip.open(database, "wt") as out:
                out.write(
                    "@@begin_db\n# x\n@@db_spec name lname perm uid gid inode attr sha256\n"
                    "/etc/a%20b 0 100644 0 0 7 1 abc=\n/etc/l /x%20y 120777 0 0 8 1 0\n@@end_db\n"
                )
            self.assertEqual(
                FILES.database_states(database, {"/etc/a b", "/etc/l"}),
                {"/etc/a b": state("abc="), "/etc/l": "120777 0 0 0 /x y"},
            )

    def test_ack_takes_only_what_was_shown(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(FILES, "STATE", Path(folder)),
            mock.patch.object(FILES.syslog, "syslog"),
            mock.patch.object(FILES.subprocess, "run"),
            mock.patch.object(FILES, "adopt") as adopt,
            mock.patch.object(FILES, "compare") as compare,
        ):
            compare.return_value = ({"/etc/a": "changed"}, {}, True, {"/etc/a": state("v1")})
            self.assertEqual(FILES.ack("integrity"), 1, "nothing was shown yet")
            seen = FILES.seen_id(FILES.load("integrity"))
            compare.return_value = ({"/etc/a": "changed"}, {}, True, {"/etc/a": state("v2")})
            self.assertEqual(FILES.ack("integrity", seen), 1, "it changed again")
            adopt.assert_not_called()
            seen = FILES.seen_id(FILES.load("integrity"))
            self.assertEqual(FILES.ack("integrity", seen), 0)
            adopt.assert_called_once()
            compare.return_value = ({}, {}, False, {})
            self.assertEqual(FILES.ack("integrity"), 0)
            lines = Path(folder, "acknowledged.log").read_text().splitlines()
            self.assertEqual([len(json.loads(x)["findings"]) for x in lines], [1, 0])


PAM_FILE = """auth        required      pam_env.so
auth        sufficient    pam_unix.so try_first_pass nullok
auth        required      pam_deny.so
account     required      pam_unix.so
password    required      pam_deny.so
session     required      pam_unix.so
"""


class LockoutWithoutAuthselect(unittest.TestCase):
    def run_on(self, folder, conf="deny = 5\n", text=PAM_FILE, module=True):
        pam = Path(folder)
        for name in ("system-auth", "password-auth"):
            if not (pam / name).exists():
                (pam / name).write_text(text)
        (pam / "faillock.conf").write_text(conf)
        if module:
            (pam / "pam_faillock.so").touch()
        out = subprocess.run(
            [ROOT / "ops/host-baseline/pam-faillock.sh", folder],
            env={
                **os.environ,
                "APIARY_FAILLOCK_CONF": str(pam / "faillock.conf"),
                "APIARY_FAILLOCK_MODULE": str(pam / "pam_faillock.so"),
            },
            capture_output=True,
            text=True,
        )
        return out.returncode, (pam / "system-auth").read_text()

    def test_the_three_lines_once(self):
        with tempfile.TemporaryDirectory() as folder:
            code, text = self.run_on(folder)
            self.assertEqual(code, 0)
            lines = [" ".join(line.split()) for line in text.splitlines()]
            self.assertEqual(
                lines[1:6],
                [
                    "auth required pam_faillock.so preauth silent",
                    "auth sufficient pam_unix.so try_first_pass nullok",
                    "auth required pam_faillock.so authfail",
                    "auth required pam_deny.so",
                    "account required pam_faillock.so",
                ],
            )
            self.assertEqual(Path(folder, "system-auth.before-apiary").read_text(), PAM_FILE)
            self.assertEqual(self.run_on(folder), (0, text), "a second run changes nothing")

    def test_a_comment_is_not_the_rule(self):
        with tempfile.TemporaryDirectory() as folder:
            code, text = self.run_on(folder, text="# pam_faillock.so\n" + PAM_FILE)
            self.assertEqual(code, 0)
            self.assertEqual(text.count("required      pam_faillock.so"), 3)

    def test_refuses_and_touches_nothing(self):
        other = PAM_FILE.replace(
            "auth        required      pam_deny.so", "auth sufficient pam_sss.so"
        )
        for kwargs in (
            {"conf": "even_deny_root\n"},
            {"conf": "root_unlock_time = 60\n"},
            {"module": False},
            {"text": other},
            {"text": PAM_FILE + "account     required      pam_faillock.so\n"},
            {"text": PAM_FILE.replace("account     required      pam_unix.so\n", "")},
        ):
            with tempfile.TemporaryDirectory() as folder:
                code, text = self.run_on(folder, **kwargs)
                self.assertNotEqual(code, 0, kwargs)
                self.assertEqual(text, kwargs.get("text", PAM_FILE), kwargs)
                self.assertEqual(list(Path(folder).glob("*.before-apiary")), [], kwargs)


class WeeklyReport(unittest.TestCase):
    def test_only_yes_and_no_are_published(self):
        reports = {"a": {"restart": True, "waiting": 0}, "b": {"restart": False, "waiting": 7}}
        self.assertTrue(WATCH.due(reports))
        text = WATCH.table(reports)
        self.assertIn("| a | yes | no |", text)
        self.assertIn("| b | no | yes |", text)
        self.assertNotIn("7", text)
        self.assertFalse(WATCH.due({"a": {"restart": False, "waiting": 0}}))


if __name__ == "__main__":
    unittest.main()
