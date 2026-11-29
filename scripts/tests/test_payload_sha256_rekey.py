"""Tests for scripts/payload-sha256-rekey.py (#4030).

Each state the re-key can meet: a new link, an alias that already exists, a
name that does not match its bytes, a same-content file on another inode, and
a dry run that must change nothing.
"""

import hashlib
import importlib.util
import io
import os
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "payload-sha256-rekey.py"
spec = importlib.util.spec_from_file_location("rekey", SCRIPT)
rekey = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rekey)


def md5_hex(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def sha_hex(data):
    return hashlib.sha256(data).hexdigest()


class RekeyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def capture(self, data, name=None):
        name = name or md5_hex(data)
        (self.dir / name).write_bytes(data)
        return name

    def run_rekey(self, apply):
        log = io.StringIO()
        summary = rekey.rekey(str(self.dir), apply, log)
        return summary, log.getvalue()

    def test_new_capture_gets_a_sha256_hardlink(self):
        data = b"MZ dll body"
        md5 = self.capture(data)
        summary, _ = self.run_rekey(apply=True)
        sha = sha_hex(data)
        self.assertEqual(summary["linked"], 1)
        self.assertEqual(os.stat(self.dir / md5).st_ino, os.stat(self.dir / sha).st_ino)
        self.assertEqual(summary["errors"], [])

    def test_an_existing_alias_is_not_hashed_or_relinked(self):
        data = b"already aliased"
        md5 = self.capture(data)
        sha = sha_hex(data)
        os.link(self.dir / md5, self.dir / sha)
        summary, _ = self.run_rekey(apply=True)
        self.assertEqual(summary["already_aliased"], 1)
        self.assertEqual(summary["linked"], 0)
        self.assertEqual(summary["relinked"], 0)

    def test_a_name_that_does_not_match_its_bytes_is_reported_and_left_alone(self):
        wrong = "0" * 32
        (self.dir / wrong).write_bytes(b"bytes whose md5 is not the name")
        summary, _ = self.run_rekey(apply=True)
        self.assertEqual(len(summary["mismatch"]), 1)
        self.assertEqual(summary["linked"], 0)
        self.assertEqual(sorted(os.listdir(self.dir)), [wrong])

    def test_same_bytes_on_another_inode_are_relinked_to_the_sha256_inode(self):
        data = b"same content twice"
        md5 = self.capture(data)
        sha = sha_hex(data)
        (self.dir / sha).write_bytes(data)  # a separate inode with the same bytes
        self.assertNotEqual(os.stat(self.dir / md5).st_ino, os.stat(self.dir / sha).st_ino)
        summary, _ = self.run_rekey(apply=True)
        self.assertEqual(summary["relinked"], 1)
        self.assertEqual(os.stat(self.dir / md5).st_ino, os.stat(self.dir / sha).st_ino)

    def test_dry_run_changes_nothing(self):
        data = b"dry run body"
        md5 = self.capture(data)
        before = sorted(os.listdir(self.dir))
        summary, _ = self.run_rekey(apply=False)
        self.assertEqual(summary["linked"], 1)
        self.assertEqual(sorted(os.listdir(self.dir)), before)
        self.assertEqual(os.stat(self.dir / md5).st_nlink, 1)

    def test_a_second_run_is_a_no_op(self):
        self.capture(b"repeat run")
        self.run_rekey(apply=True)
        summary, _ = self.run_rekey(apply=True)
        self.assertEqual(summary["linked"], 0)
        self.assertEqual(summary["already_aliased"], 1)


if __name__ == "__main__":
    unittest.main()
