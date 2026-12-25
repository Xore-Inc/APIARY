#!/usr/bin/env python3
"""#5404: the home network's DNS server is optional and its files come from outside.

Runs the real pieces of install-homeserver.sh and backup-essentials.sh in a folder.
"""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = (ROOT / "scripts" / "install-homeserver.sh").read_text()
BACKUP = (ROOT / "scripts" / "backup-essentials.sh").read_text()


def between(text: str, start: str, end: str) -> str:
    begin = text.index(start)
    return text[begin : text.index(end, begin)]


def bash(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", "set -euo pipefail\n" + script], capture_output=True, text=True, timeout=30
    )


class DnsStackTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.source = self.tmp / "source"
        (self.source / "image").mkdir(parents=True)
        (self.source / "compose.yml").write_text("name: technitium\n")
        (self.source / "image/Dockerfile").write_text("FROM x\n")
        (self.source / ".env.example").write_text("LAN_IP=127.0.0.1\nA=b\n")

    def check_config(self, **settings: str) -> subprocess.CompletedProcess[str]:
        lines = "".join(f"{k}='{v}'\n" for k, v in settings.items())
        part = between(
            INSTALLER, 'TECHNITIUM_LAN_IP="${TECHNITIUM_LAN_IP:-}"', "# KEYCLOAK_PUBLIC_DOMAIN is"
        )
        return bash("CONFIG_FILE=conf\n" + lines + part + "echo goes on\n")

    def test_no_address_means_no_dns_server(self) -> None:
        self.assertIn("goes on", self.check_config().stdout)
        steps = between(INSTALLER, 'if [[ -n "$TECHNITIUM_LAN_IP" ]]; then\n  run_step', "\nfi\n")
        self.assertEqual(steps.count("run_step"), 5)
        for step in ("technitium-", "host-resolver-order"):
            self.assertEqual(INSTALLER.count(f"run_step {step}"), steps.count(f"run_step {step}"))
        # #3068: a wrong network card has to be found before the server starts.
        self.assertLess(steps.index("technitium-lan-route"), steps.index("technitium-start"))

    def test_an_address_needs_the_folder_before_anything_runs(self) -> None:
        for settings in (
            {"TECHNITIUM_LAN_IP": "192.0.2.1"},
            {"TECHNITIUM_LAN_IP": "192.0.2.1", "TECHNITIUM_STACK_DIR": str(self.tmp)},
            {"TECHNITIUM_LAN_IP": "<IP>", "TECHNITIUM_STACK_DIR": str(self.source)},
        ):
            with self.subTest(settings):
                self.assertEqual(self.check_config(**settings).returncode, 1)
        good = {"TECHNITIUM_LAN_IP": "192.0.2.1", "TECHNITIUM_STACK_DIR": str(self.source)}
        self.assertIn("goes on", self.check_config(**good).stdout)

    def provision(self, source: Path) -> Path:
        live = self.tmp / "live"
        step = between(INSTALLER, "step_technitium_provision() {", "\n}\n") + "\n}\n"
        self.assertIn('"/var/dockge/stacks/technitium"', step)
        step = step.replace("/var/dockge/stacks/technitium", str(live))
        done = bash(
            f"TECHNITIUM_LAN_IP=192.0.2.1 TECHNITIUM_STACK_DIR='{source}'\n{step}"
            "step_technitium_provision\n"
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return live

    def test_the_files_come_from_the_folder(self) -> None:
        live = self.provision(self.source)
        self.assertEqual((live / "compose.yml").read_text(), "name: technitium\n")
        self.assertEqual((live / "image/Dockerfile").read_text(), "FROM x\n")
        self.assertEqual((live / ".env").read_text(), "LAN_IP=192.0.2.1\nA=b\n")
        self.assertEqual((live / ".env").stat().st_mode & 0o777, 0o600)
        self.provision(live)  # The live folder itself is a valid source.
        self.assertEqual((live / "compose.yml").read_text(), "name: technitium\n")

    def missing(self, tree: Path) -> str:
        part = between(BACKUP, 'if [ -f "$hs/env/technitium.env" ]', 'nonempty_dir "$hs/wireguard"')
        helper = between(BACKUP, "nonempty_dir() {", "\n")
        return bash(f"hs='{tree}'\nmissing=()\n{helper}\n{part}\necho \"${{missing[*]:-}}\"").stdout

    def test_the_backup_misses_the_server_only_where_it_runs(self) -> None:
        tree = self.tmp / "archive"
        (tree / "env").mkdir(parents=True)
        self.assertEqual(self.missing(tree).strip(), "")
        (tree / "env/technitium.env").write_text("A=b\n")
        self.assertIn("DNS zones", self.missing(tree))
        self.assertIn("Compose file", self.missing(tree))
        for name in ("technitium/zones", "technitium-stack/compose.yml"):
            (tree / name).parent.mkdir()
            (tree / name).write_text("x")
        self.assertEqual(self.missing(tree).strip(), "")


if __name__ == "__main__":
    unittest.main()
