#!/usr/bin/env python3
"""Exercise arcane-stamp-git-sha.sh against fixture sync data: a stub
`curl` on PATH answers the sync list, and a temporary STACKS_DIR holds the
stack's .env. No Arcane call, no real stack."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "arcane-stamp-git-sha.sh"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


class StampTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.stack = self.dir / "stacks" / "honeypot-dashboard-backend"
        self.stack.mkdir(parents=True)
        self.key = self.dir / "key"
        self.key.write_text("fixture-key\n")
        self.bin = self.dir / "bin"
        self.bin.mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_script(self, syncs: list[dict], *args: str) -> subprocess.CompletedProcess:
        fixture = self.dir / "syncs.json"
        fixture.write_text(json.dumps({"data": syncs}))
        curl = self.bin / "curl"
        # The stub also records the header it was handed on stdin.
        curl.write_text(f"#!/bin/sh\ncat > {self.dir / 'header'}\ncat {fixture}\n")
        curl.chmod(curl.stat().st_mode | stat.S_IEXEC)
        env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "ARCANE_API_KEY_FILE": str(self.key),
            "STACKS_DIR": str(self.dir / "stacks"),
        }
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
        )

    def sync(self, commit: str = COMMIT) -> list[dict]:
        return [
            {"id": "a", "name": "honeypot-dashboard", "lastSyncCommit": commit},
            {"id": "b", "name": "honeypot-dashboard-backend", "lastSyncCommit": "f" * 40},
        ]

    def test_replaces_only_the_git_sha_line_and_keeps_a_backup(self) -> None:
        env = self.stack / ".env"
        env.write_text("A=1\nGIT_SHA=" + "e" * 40 + "\nB=2\n")
        result = self.run_script(self.sync())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(env.read_text(), f"A=1\nGIT_SHA={COMMIT}\nB=2\n")
        backups = list(self.stack.glob(".env.bak-gitsha-*"))
        self.assertEqual(len(backups), 1)
        self.assertIn("GIT_SHA=" + "e" * 40, backups[0].read_text())
        # The key went to curl on stdin as a header, not on its command line.
        self.assertEqual((self.dir / "header").read_text().strip(), "X-API-Key: fixture-key")

    def test_appends_the_line_when_missing(self) -> None:
        env = self.stack / ".env"
        env.write_text("A=1\n")
        self.assertEqual(self.run_script(self.sync()).returncode, 0)
        self.assertEqual(env.read_text(), f"A=1\nGIT_SHA={COMMIT}\n")

    def test_check_writes_nothing(self) -> None:
        env = self.stack / ".env"
        env.write_text("GIT_SHA=\n")
        result = self.run_script(self.sync(), "--check")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"-> {COMMIT}", result.stdout)
        self.assertEqual(env.read_text(), "GIT_SHA=\n")
        self.assertEqual(list(self.stack.glob(".env.bak-gitsha-*")), [])

    def test_an_already_stamped_stack_is_left_alone(self) -> None:
        env = self.stack / ".env"
        env.write_text(f"GIT_SHA={COMMIT}\n")
        result = self.run_script(self.sync())
        self.assertIn("already", result.stdout)
        self.assertEqual(list(self.stack.glob(".env.bak-gitsha-*")), [])

    def test_refuses_a_sync_without_a_commit(self) -> None:
        env = self.stack / ".env"
        env.write_text("GIT_SHA=\n")
        result = self.run_script(self.sync(commit="main"))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(env.read_text(), "GIT_SHA=\n")


if __name__ == "__main__":
    unittest.main()
