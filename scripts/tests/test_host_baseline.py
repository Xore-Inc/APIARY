#!/usr/bin/env python3
"""SSH policy, SSH guard, file checks and the weekly report of the hosts."""

import importlib.machinery
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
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

    def test_weekly_folders_are_left_out_at_night_only(self):
        with tempfile.NamedTemporaryFile("w") as conf:
            conf.write("scan /home  # all\nskip /home/samples\nweekly */node_modules\n")
            conf.flush()
            with mock.patch.object(FILES, "SCAN_CONF", Path(conf.name)):
                night, full = FILES.scan_settings(False), FILES.scan_settings(True)
        self.assertEqual(night, (["/home"], ["/home/samples", "*/node_modules"]))
        self.assertEqual(full, (["/home"], ["/home/samples"]))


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
