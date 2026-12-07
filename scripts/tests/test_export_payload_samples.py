"""Tests for scripts/export-payload-samples.py using synthetic files only (no real samples)."""

import csv
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "export-payload-samples.py"


def load_module():
    spec = importlib.util.spec_from_file_location("export_payload_samples", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def pe_bytes(dll):
    data = bytearray(0x200)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    data[0x80:0x84] = b"PE\0\0"
    characteristics = 0x2102 if dll else 0x0102
    data[0x80 + 22 : 0x80 + 24] = characteristics.to_bytes(2, "little")
    data[0x100:0x1FF] = os.urandom(0xFF)
    return bytes(data)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ExportPayloadSamplesTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_module()
        self.tmp = Path(tempfile.mkdtemp(prefix="export-test-"))
        self.store = self.tmp / "store"
        self.store.mkdir()
        self.repo = self.tmp / "repo"
        self.evidence = self.tmp / "evidence"
        self.staging = self.tmp / "staging"

        self.files = {
            "dll": pe_bytes(dll=True),
            "exe": pe_bytes(dll=False),
            "elf_truncated": b"\x7fELF" + os.urandom(64),
            "already": pe_bytes(dll=True),
            "dup_copy": pe_bytes(dll=True),
        }
        self.hashes = {name: sha(data) for name, data in self.files.items()}
        # One unique file per content; the duplicate copy is stored under a second name.
        for name, data in self.files.items():
            if name == "dup_copy":
                continue
            (self.store / f"{self.hashes[name]}").write_bytes(data)
        (self.store / "copy-of-dll.bin").write_bytes(self.files["dll"])

        def item(name, kind, platform, truncated=False):
            return {
                "_source": {
                    "sha256": self.hashes[name],
                    "md5": "",
                    "Size": len(self.files[name]),
                    "KindCode": kind,
                    "Platform": platform,
                    "MtimeUTC": "2026-11-05T10:00:00+00:00",
                    "Sources": ["dionaea"],
                    "Truncated": truncated,
                }
            }

        hits = [
            item("dll", "pe-dll", "Windows"),
            item("exe", "pe-dll", "Windows"),
            item("elf_truncated", "elf-exe", "Linux", truncated=True),
            item("already", "pe-dll", "Windows"),
        ]
        self.inventory = self.tmp / "inventory.json"
        self.inventory.write_text(json.dumps({"hits": {"hits": hits}}))
        self.exclude = self.tmp / "exclude.txt"
        self.exclude.write_text(self.hashes["already"] + "\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_export(self):
        import contextlib
        import io

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = self.mod.main(
                [
                    "--inventory",
                    str(self.inventory),
                    "--store",
                    f"dionaea={self.store}",
                    "--exclude-sha",
                    str(self.exclude),
                    "--repo",
                    str(self.repo),
                    "--evidence",
                    str(self.evidence),
                    "--staging",
                    str(self.staging),
                    "--password",
                    "infected",
                ]
            )
        self.assertEqual(rc, 0)
        return json.loads(buf.getvalue())

    def test_dedup_exclusion_and_layout(self):
        if not shutil.which("7za"):
            self.skipTest("7za not installed")
        summary = self.run_export()
        self.assertEqual(summary["inventory_items"], 4)
        self.assertEqual(summary["already_in_repo"], 1)
        self.assertEqual(summary["truncated_excluded"], 1)
        self.assertEqual(summary["exported_new"], 2)

        with open(self.repo / "payloads" / "INDEX.csv", newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual({r["sha256"] for r in rows}, {self.hashes["dll"], self.hashes["exe"]})
        by_sha = {r["sha256"]: r for r in rows}
        self.assertEqual(by_sha[self.hashes["dll"]]["kind"], "dll")
        self.assertEqual(by_sha[self.hashes["exe"]]["kind"], "exe")
        self.assertEqual(by_sha[self.hashes["dll"]]["platform"], "windows")
        self.assertEqual(by_sha[self.hashes["dll"]]["first_seen"], "2026-11-05")
        self.assertTrue(
            by_sha[self.hashes["dll"]]["member"].startswith("windows/dll/unknown/2026-11/")
        )

        # Every archive opens with the documented password and holds the indexed members.
        archives = {r["archive"] for r in rows}
        extracted = self.tmp / "extract"
        for archive in archives:
            subprocess.run(
                ["7za", "x", "-pinfected", "-y", f"-o{extracted}", str(self.repo / archive)],
                check=True,
                stdout=subprocess.DEVNULL,
            )
        for row in rows:
            member = extracted / row["member"]
            self.assertTrue(member.exists(), row["member"])
            self.assertEqual(sha(member.read_bytes()), row["sha256"])

        for row in rows:
            self.assertEqual(
                row["archive"], f"{row['archive'].rsplit('/', 1)[0]}/{row['sha256']}.7z"
            )
            self.assertTrue((self.repo / row["archive"]).exists())
            self.assertEqual(sum(1 for r in rows if r["archive"] == row["archive"]), 1)

        self.assertTrue((self.repo / "payloads" / "README.md").exists())
        self.assertFalse(self.staging.exists(), "staging with plaintext must be removed")

    def test_incremental_run_adds_nothing_twice(self):
        if not shutil.which("7za"):
            self.skipTest("7za not installed")
        self.run_export()
        before = sorted(p.name for p in self.repo.rglob("*.7z"))
        summary = self.run_export()
        self.assertEqual(summary["exported_new"], 0)
        self.assertEqual(sorted(p.name for p in self.repo.rglob("*.7z")), before)


if __name__ == "__main__":
    unittest.main()
