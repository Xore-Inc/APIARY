"""Tests for scripts/payload-samples-store.py using synthetic files only (no real samples)."""

import base64
import contextlib
import csv
import hashlib
import importlib.util
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "payload-samples-store.py"


def load_module():
    spec = importlib.util.spec_from_file_location("payload_samples_store", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def pe_bytes(tag):
    data = bytearray(0x200)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    data[0x80:0x84] = b"PE\0\0"
    data[0x80 + 22 : 0x80 + 24] = (0x2102).to_bytes(2, "little")
    data[0x100:0x110] = tag.encode().ljust(16, b"_")
    return bytes(data)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class PayloadSamplesStoreTest(unittest.TestCase):
    def setUp(self):
        if not shutil.which("gpg"):
            self.skipTest("gpg not installed")
        self.mod = load_module()
        self.tmp = Path(tempfile.mkdtemp(prefix="store-test-"))
        self.store = self.tmp / "store"
        self.store.mkdir()
        self.dest = self.tmp / "dest"
        self.evidence = self.tmp / "evidence"
        self.passfile = self.tmp / "pass"
        self.passfile.write_text("test-passphrase-only\n")
        os.chmod(self.passfile, 0o600)

        self.payloads = {
            "a": pe_bytes("alpha"),
            "b": pe_bytes("bravo"),
            "t": b"\x7fELF" + os.urandom(64),
        }
        self.hashes = {k: sha(v) for k, v in self.payloads.items()}
        for k, v in self.payloads.items():
            (self.store / self.hashes[k]).write_bytes(v)

        def item(k, kind, truncated=False):
            return {
                "_source": {
                    "sha256": self.hashes[k],
                    "md5": "",
                    "Size": len(self.payloads[k]),
                    "KindCode": kind,
                    "Platform": "Linux" if kind == "elf-exe" else "Windows",
                    "MtimeUTC": "2026-11-05T10:00:00+00:00",
                    "Sources": ["dionaea"],
                    "Truncated": truncated,
                }
            }

        inv = {
            "hits": {"hits": [item("a", "pe-dll"), item("b", "pe-dll"), item("t", "elf-exe", True)]}
        }
        self.inventory = self.tmp / "inventory.json"
        self.inventory.write_text(json.dumps(inv))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_store(self, extra=()):
        buf = io.StringIO()
        argv = [
            "--inventory",
            str(self.inventory),
            "--store",
            f"dionaea={self.store}",
            "--dest",
            str(self.dest),
            "--mount",
            "",
            "--passphrase-file",
            str(self.passfile),
            "--evidence",
            str(self.evidence),
            "--min-free-gb",
            "0",
            *extra,
        ]
        with contextlib.redirect_stdout(buf):
            rc = self.mod.main(argv)
        return rc, json.loads(buf.getvalue())

    def test_encrypts_verifies_and_indexes_every_sample(self):
        rc, summary = self.run_store()
        self.assertEqual(rc, 0)
        self.assertEqual(summary["stored_new"], 3)
        self.assertEqual(summary["truncated_rows_total"], 1)
        with open(self.dest / "INDEX.csv", newline="", encoding="utf-8") as f:
            rows = {r["sha256"]: r for r in csv.DictReader(f)}
        self.assertEqual(set(rows), set(self.hashes.values()))
        for r in rows.values():
            path = self.dest / r["store_path"]
            self.assertTrue(path.exists())
            self.assertTrue(r["store_path"].endswith(".gpg"))
            # Encrypted file is not the plaintext.
            self.assertNotEqual(path.read_bytes()[:2], b"MZ")
            self.assertEqual(sha(path.read_bytes()), r["enc_sha256"])
        # No plaintext or partial files are left behind.
        leftovers = [
            p
            for p in self.dest.rglob("*")
            if p.is_file() and not p.name.endswith(".gpg") and p.name != "INDEX.csv"
        ]
        self.assertEqual(leftovers, [])

    def test_missing_truncated_capture_is_reported_not_fatal(self):
        os.remove(self.store / self.hashes["t"])  # truncated ELF cleaned up by the sensor
        rc, summary = self.run_store()
        self.assertEqual(rc, 0)
        self.assertEqual(summary["missing_on_disk"], 1)
        self.assertEqual(summary["missing_truncated"], 1)
        listed = json.loads((self.evidence / "store-missing.json").read_text())
        self.assertEqual([m["sha256"] for m in listed], [self.hashes["t"]])
        # The next clean run removes the stale list.
        (self.store / self.hashes["t"]).write_bytes(self.payloads["t"])
        rc, summary = self.run_store()
        self.assertEqual((rc, summary["missing_on_disk"]), (0, 0))
        self.assertFalse((self.evidence / "store-missing.json").exists())

    def test_missing_complete_capture_is_logged_not_fatal(self):
        os.remove(self.store / self.hashes["a"])
        rc, summary = self.run_store()
        self.assertEqual(rc, 0)
        self.assertEqual(
            (summary["missing_on_disk"], summary["missing_complete"], summary["missing_truncated"]),
            (1, 1, 0),
        )
        listed = json.loads((self.evidence / "store-missing.json").read_text())
        self.assertEqual([m["sha256"] for m in listed], [self.hashes["a"]])

    def test_file_vanishing_during_scan_is_skipped(self):
        gone = self.store / self.hashes["a"]
        real = self.mod.export.hash_file

        def racing(path):
            if path == str(gone):
                os.remove(path)  # removed between the listing and the hash
                raise FileNotFoundError(path)
            return real(path)

        self.mod.export.hash_file = racing
        try:
            rc, summary = self.run_store()
        finally:
            self.mod.export.hash_file = real
        self.assertEqual(rc, 0)
        self.assertEqual((summary["stored_new"], summary["missing_complete"]), (2, 1))

    def test_bytes_mirror_recovers_gone_samples_and_checks_the_hash(self):
        os.remove(self.store / self.hashes["b"])
        os.remove(self.store / self.hashes["t"])
        docs = [
            {
                "hash": self.hashes["b"],
                "size_bytes": len(self.payloads["b"]),
                "data_base64": base64.b64encode(self.payloads["b"]).decode(),
            },
            # Decoy: right hash and size, wrong bytes. Must not be stored.
            {
                "hash": self.hashes["t"],
                "size_bytes": len(self.payloads["t"]),
                "data_base64": base64.b64encode(bytes(len(self.payloads["t"]))).decode(),
            },
        ]
        work = self.tmp / "work"
        work.mkdir(mode=0o700)
        real = self.mod.fetch_es_bytes
        self.mod.fetch_es_bytes = lambda worker, es, shas, *_access: iter(docs)
        try:
            rc, summary = self.run_store(["--work", str(work), "--es-worker", "test-worker"])
        finally:
            self.mod.fetch_es_bytes = real
        self.assertEqual(rc, 0)
        self.assertEqual(summary["recovered_from_es_bytes"], [self.hashes["b"]])
        self.assertEqual((summary["stored_new"], summary["missing_truncated"]), (2, 1))
        with open(self.dest / "INDEX.csv", newline="", encoding="utf-8") as f:
            rows = {r["sha256"] for r in csv.DictReader(f)}
        self.assertIn(self.hashes["b"], rows)
        self.assertNotIn(self.hashes["t"], rows)
        self.assertEqual(list(work.iterdir()), [])  # scratch copies are removed

    def test_truncated_inventory_dump_is_refused(self):
        inv = json.loads(self.inventory.read_text())
        inv["hits"]["total"] = {"value": 10000, "relation": "gte"}
        self.inventory.write_text(json.dumps(inv))
        with self.assertRaises(SystemExit) as ctx:
            self.run_store()
        self.assertIn("truncated", str(ctx.exception))
        inv["hits"]["total"] = {"value": 3, "relation": "eq"}
        self.inventory.write_text(json.dumps(inv))
        rc, _ = self.run_store()
        self.assertEqual(rc, 0)

    def test_rerun_is_incremental(self):
        self.run_store()
        rc, summary = self.run_store()
        self.assertEqual(rc, 0)
        self.assertEqual(summary["stored_new"], 0)
        self.assertEqual(summary["already_stored"], 3)

    def write_yara(self, matches):
        """matches: {key in self.hashes: [rule names]} as a yara-analysis-v1 _search dump."""
        hits = [
            {"_source": {"file": {"hash": {"sha256": self.hashes[k]}}, "yara": {"matches": rules}}}
            for k, rules in matches.items()
        ]
        path = self.tmp / "yara.json"
        path.write_text(
            json.dumps({"hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits}})
        )
        return str(path)

    def index_rows(self):
        with open(self.dest / "INDEX.csv", newline="", encoding="utf-8") as f:
            return {r["sha256"]: r for r in csv.DictReader(f)}

    def test_yara_verdicts_are_written_to_the_index(self):
        # #4461: the sync script fetched them and the store dropped them.
        yara = self.write_yara({"a": ["Evil_Rule", "Other_Rule"], "b": []})
        rc, summary = self.run_store(["--yara", yara])
        self.assertEqual(rc, 0)
        rows = self.index_rows()
        self.assertEqual(rows[self.hashes["a"]]["verdict"], "Evil_Rule;Other_Rule")
        self.assertEqual(rows[self.hashes["b"]]["verdict"], "none")  # scanned, no match
        self.assertEqual(rows[self.hashes["t"]]["verdict"], "")  # not scanned

    def test_verdicts_of_already_stored_rows_are_backfilled_and_refreshed(self):
        self.run_store()  # no --yara: the verdict column is empty everywhere
        self.assertEqual({r["verdict"] for r in self.index_rows().values()}, {""})
        yara = self.write_yara({"a": ["Evil_Rule"], "t": []})
        rc, summary = self.run_store(["--yara", yara])
        self.assertEqual((rc, summary["stored_new"], summary["verdicts_updated"]), (0, 0, 2))
        rows = self.index_rows()
        self.assertEqual(rows[self.hashes["a"]]["verdict"], "Evil_Rule")
        self.assertEqual(rows[self.hashes["t"]]["verdict"], "none")
        self.assertEqual(rows[self.hashes["b"]]["verdict"], "")
        # a rule change moves the verdict; a sample missing from the dump keeps its own
        yara = self.write_yara({"a": ["Better_Rule"]})
        self.run_store(["--yara", yara])
        rows = self.index_rows()
        self.assertEqual(rows[self.hashes["a"]]["verdict"], "Better_Rule")
        self.assertEqual(rows[self.hashes["t"]]["verdict"], "none")

    def test_an_index_written_before_the_column_existed_is_upgraded(self):
        self.run_store()
        path = self.dest / "INDEX.csv"
        with open(path, newline="", encoding="utf-8") as f:
            old = list(csv.DictReader(f))
        fields = [k for k in old[0] if k != "verdict"]
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            for r in old:
                w.writerow({k: r[k] for k in fields})
        rc, summary = self.run_store(["--yara", self.write_yara({"a": ["X"]})])
        self.assertEqual((rc, summary["already_stored"]), (0, 3))
        self.assertEqual(self.index_rows()[self.hashes["a"]]["verdict"], "X")

    def test_restore_proof_matches_sha(self):
        self.run_store()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = self.mod.restore_test(
                str(self.dest), self.hashes["a"], str(self.passfile), str(self.evidence)
            )
        self.assertEqual(rc, 0)
        proof = json.loads((self.evidence / f"restore-{self.hashes['a']}.json").read_text())
        self.assertTrue(proof["match"])
        self.assertEqual(proof["size_restored"], len(self.payloads["a"]))

    def test_refuses_unmounted_destination(self):
        argv = [
            "--inventory",
            str(self.inventory),
            "--store",
            f"dionaea={self.store}",
            "--dest",
            str(self.dest),
            "--passphrase-file",
            str(self.passfile),
            "--evidence",
            str(self.evidence),
            "--min-free-gb",
            "0",
            "--mount",
            str(self.tmp),
        ]
        with self.assertRaises(SystemExit):
            self.mod.main(argv)  # tmp is not a mount point


if __name__ == "__main__":
    unittest.main()
