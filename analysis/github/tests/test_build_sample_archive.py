"""Tests for analysis/github/build-sample-archive.py using synthetic bytes only (no real samples).

Needs gpg and 7za (p7zip) on PATH; skipped otherwise. The store, passphrase and archive all
live in a temp dir.
"""

import csv
import hashlib
import importlib.util
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "build-sample-archive.py"
FIXTURE = os.urandom(24).hex()  # random throwaway value, never a real key
os.environ["PAYLOAD_ARCHIVE_PASSWORD"] = "unit-test-archive-password"


def load_module():
    spec = importlib.util.spec_from_file_location("build_sample_archive", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def have_tools():
    return shutil.which("gpg") and (shutil.which("7za") or shutil.which("7z"))


@unittest.skipUnless(have_tools(), "gpg and 7za required")
class BuildSampleArchiveTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_module()
        self.sevenz = shutil.which("7za") or shutil.which("7z")
        self.tmp = Path(tempfile.mkdtemp(prefix="gh-archive-test-"))
        self.store = self.tmp / "store"
        self.out = self.tmp / "out"
        self.pass_file = self.tmp / "store.pass"
        self.pass_file.write_text(FIXTURE + "\n")
        os.chmod(self.pass_file, 0o600)
        self.sample = b"MZ" + bytes(range(256)) * 64  # synthetic, not a real sample
        self.sha = hashlib.sha256(self.sample).hexdigest()
        self.rel = f"linux/elf/unknown/2026-11/{self.sha}.bin.gpg"
        enc_path = self.store / self.rel
        enc_path.parent.mkdir(parents=True)
        self.plain = self.tmp / "plain.bin"
        self.plain.write_bytes(self.sample)
        subprocess.run(
            [
                "gpg",
                "--batch",
                "--yes",
                "--quiet",
                "--no-tty",
                "--symmetric",
                "--cipher-algo",
                "AES256",
                "--passphrase-file",
                str(self.pass_file),
                "--output",
                str(enc_path),
                str(self.plain),
            ],
            check=True,
        )
        self.write_index(enc_sha=self.mod.sha256_file(enc_path), size=len(self.sample))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_index(self, enc_sha, size, sha=None):
        index = self.store / "INDEX.csv"
        with open(index, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["sha256", "size_bytes", "store_path", "enc_sha256"])
            w.writeheader()
            w.writerow(
                {
                    "sha256": sha or self.sha,
                    "size_bytes": size,
                    "store_path": self.rel,
                    "enc_sha256": enc_sha,
                }
            )

    def run_build(self):
        return self.mod.build(self.store, self.sha, self.out, self.pass_file, self.sevenz)

    def test_builds_verified_encrypted_archive(self):
        result = self.run_build()
        archive = self.out / f"{self.sha}.7z"
        self.assertTrue(archive.is_file())
        self.assertEqual(result["member"], f"{self.sha}.bin")
        self.assertEqual(result["sample_bytes"], len(self.sample))
        # extracts to the exact sample bytes with the documented password
        extracted = subprocess.run(
            [self.sevenz, "x", "-so", "-p" + os.environ["PAYLOAD_ARCHIVE_PASSWORD"], str(archive)],
            stdout=subprocess.PIPE,
            check=True,
        ).stdout
        self.assertEqual(hashlib.sha256(extracted).hexdigest(), self.sha)
        # headers are encrypted: the member name is not visible without the password
        listing = subprocess.run([self.sevenz, "l", "-p-wrong", str(archive)], capture_output=True)
        self.assertNotIn(f"{self.sha}.bin".encode(), listing.stdout)
        # no plaintext and no temp file left behind
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), [f"{self.sha}.7z"])

    def test_refuses_when_encrypted_file_changed(self):
        self.write_index(enc_sha="0" * 64, size=len(self.sample))
        with self.assertRaises(self.mod.ArchiveError):
            self.run_build()
        self.assertFalse((self.out / f"{self.sha}.7z").exists())

    def test_refuses_size_mismatch(self):
        self.write_index(enc_sha=self.mod.sha256_file(self.store / self.rel), size=7)
        with self.assertRaises(self.mod.ArchiveError) as cm:
            self.run_build()
        self.assertIn("size", str(cm.exception))
        self.assertFalse((self.out / f"{self.sha}.7z").exists())

    def test_refuses_unknown_sha(self):
        other = "f" * 64
        with self.assertRaises(self.mod.ArchiveError):
            self.mod.build(self.store, other, self.out, self.pass_file, self.sevenz)

    def test_refuses_readable_passphrase(self):
        # Written under a 022 umask, so the file is world-readable and must be refused.
        self.pass_file.unlink()
        old = os.umask(0o022)
        try:
            self.pass_file.write_text(FIXTURE + "\n")
        finally:
            os.umask(old)
        with self.assertRaises(self.mod.ArchiveError):
            self.mod.passphrase_file(str(self.pass_file))

    def test_cli_rejects_bad_hash(self):
        self.assertEqual(self.mod.main(["not-a-hash", "--out-dir", str(self.out)]), 2)


if __name__ == "__main__":
    unittest.main()
