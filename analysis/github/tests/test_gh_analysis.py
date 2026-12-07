"""Tests for the on-demand GitHub analysis (#4141). Synthetic bytes only, no network.

Run with a Python that has yara-python (the rule tests skip without it):
    python3 -I analysis/github/tests/test_gh_analysis.py
The publish test builds a real archive (needs gpg and 7za) and pushes to a local bare repo
that stands in for Xore/Honeypot.
"""

import csv
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
GITHUB_DIR = HERE.parent
sys.path.insert(0, str(GITHUB_DIR))

TMP = Path(tempfile.mkdtemp(prefix="gh-analysis-test-"))
PASS_FILE = TMP / "store.pass"
PASS_FILE.write_text("unit-test-passphrase-not-real\n")
os.chmod(PASS_FILE, 0o600)
os.environ.update(
    {
        "GITHUB_CLONE": str(TMP / "clone"),
        "PAYLOAD_STORE_DEST": str(TMP / "store"),
        "PAYLOAD_STORE_PASSFILE": str(PASS_FILE),
        "GITHUB_ANALYSIS_PENDING_DIR": str(TMP / "pending"),
        "GITHUB_ANALYSIS_RESULTS_DIR": str(TMP / "results"),
        "GH_ANALYSIS_WORK_ROOT": str(TMP / "work"),
        "GH_ANALYSIS_REPO_LOCK": str(TMP / "lock"),
        "GH_PAT": "test-token-not-real",
        "PAYLOAD_ARCHIVE_PASSWORD": "unit-test-archive-password",
    }
)

import gh_analysis_lib as lib  # noqa: E402
import gh_rules  # noqa: E402


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, GITHUB_DIR / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def have_yara():
    try:
        import yara  # noqa: F401

        return True
    except ImportError:
        return False


def elf_bytes(tag: str, extra: bytes = b"") -> bytes:
    body = bytearray(4096)
    body[0:4] = b"\x7fELF"
    strings = [f"apiary-test-marker-{tag}-{i:02d}".encode() for i in range(6)]
    payload = b"\x00".join(strings) + b"\x00" + extra
    body[64 : 64 + len(payload)] = payload
    return bytes(body)


class LayoutTest(unittest.TestCase):
    def test_sorted_layout(self):
        row = {
            "sha256": "ab" * 32,
            "platform": "linux",
            "kind": "elf",
            "family": "mirai",
            "first_seen": "2026-11-30",
        }
        self.assertEqual(
            lib.archive_rel_path(row), f"payloads/linux/elf/mirai/2026-11/{'ab' * 32}.7z"
        )
        self.assertEqual(lib.rules_rel_path(row), f"rules/yara/mirai/{'ab' * 32}.yar")
        row["family"] = ""
        self.assertEqual(lib.rules_rel_path(row), f"rules/yara/unknown/{'ab' * 32}.yar")

    def test_passphrase_path_comes_from_sync_script(self):
        sync = TMP / "sync.sh"
        sync.write_text("PASS=${PAYLOAD_STORE_PASSFILE:-/etc/example-store.pass}\n")
        saved = (lib.SYNC_SCRIPT, os.environ.pop("PAYLOAD_STORE_PASSFILE"))
        try:
            lib.SYNC_SCRIPT = sync
            self.assertEqual(lib.store_passphrase_file(), Path("/etc/example-store.pass"))
        finally:
            lib.SYNC_SCRIPT, os.environ["PAYLOAD_STORE_PASSFILE"] = saved[0], saved[1]

    def test_index_round_trip_keeps_columns(self):
        path = TMP / "INDEX.csv"
        fields = ["sha256", "status", "archive"]
        lib.write_index(
            path, fields, {"b" * 64: {"sha256": "b" * 64, "status": "x", "archive": "p"}}
        )
        read_fields, rows = lib.read_index(path)
        self.assertEqual(read_fields, fields)
        self.assertEqual(rows["b" * 64]["status"], "x")

    def test_askpass_helper_never_contains_the_token(self):
        with lib.askpass() as helper:
            body = Path(helper).read_text()
            self.assertNotIn(os.environ["GH_PAT"], body)
            self.assertIn("GH_PAT", body)
            self.assertEqual(os.stat(helper).st_mode & 0o777, 0o700)

    def test_verdict_levels(self):
        self.assertEqual(lib.verdict_level(0), "clean")
        self.assertEqual(lib.verdict_level(1), "low")
        self.assertEqual(lib.verdict_level(3), "medium")
        self.assertEqual(lib.verdict_level(10), "high")


@unittest.skipUnless(have_yara(), "yara-python required")
class RulesTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="rules-", dir=TMP))
        self.benign_dir = self.dir / "benign"
        self.benign_dir.mkdir()
        for i in range(5):
            (self.benign_dir / f"ok{i}.bin").write_bytes(
                elf_bytes(f"benign{i}", b"common shared text")
            )
        self.sample = elf_bytes("sample")
        self.sha = lib.sha256_file(self._write("sample.bin", self.sample))

    def _write(self, name, data):
        p = self.dir / name
        p.write_bytes(data)
        return p

    def test_strings_and_hash_rules_match_sample_and_not_benign(self):
        benign = sorted(self.benign_dir.glob("*.bin"))
        picked_a, picked_w = gh_rules.select_strings(self.sample, "elf", benign)
        self.assertGreaterEqual(len(picked_a), gh_rules.MIN_STRINGS)
        for s in picked_a:
            self.assertNotIn("common", s)  # benign-shared strings are excluded
        text = gh_rules.build_text(self.sha, "testfam", "elf", len(self.sample), picked_a, picked_w)
        report = gh_rules.validate(text, self._write("s2.bin", self.sample), self.sha, benign)
        self.assertEqual(report["benign_hits"], 0)
        self.assertIn(f"apiary_{self.sha[:12]}_hash", report["sample_matches"])
        self.assertIn(f"apiary_{self.sha[:12]}_strings", report["sample_matches"])

    def test_validation_refuses_a_rule_that_does_not_match(self):
        benign = sorted(self.benign_dir.glob("*.bin"))
        text = gh_rules.build_text(
            self.sha,
            "f",
            "elf",
            len(self.sample),
            ["never-in-this-file-xyz-1", "never-in-this-file-xyz-2", "never-in-this-file-xyz-3"],
            [],
        )
        with self.assertRaises(lib.StepError) as cm:
            gh_rules.validate(text, self._write("s3.bin", self.sample), self.sha, benign)
        self.assertEqual(cm.exception.step, "rules: sample match")

    def test_validation_refuses_a_false_positive(self):
        markers = [f"apiary-test-marker-sample-{i:02d}" for i in range(3)]
        extra = self.benign_dir / "copy.bin"
        extra.write_bytes(elf_bytes("benign-copy") + "\x00".join(markers).encode() + b"\x00")
        text = gh_rules.build_text(self.sha, "f", "elf", len(self.sample), markers, [])
        with self.assertRaises(lib.StepError) as cm:
            gh_rules.validate(
                text,
                self._write("s4.bin", self.sample),
                self.sha,
                sorted(self.benign_dir.glob("*.bin")),
            )
        self.assertEqual(cm.exception.step, "rules: false positive")

    def test_compile_error_is_a_named_step(self):
        benign = sorted(self.benign_dir.glob("*.bin"))
        with self.assertRaises(lib.StepError) as cm:
            gh_rules.validate(
                "rule broken { condition: }", self._write("s5.bin", self.sample), self.sha, benign
            )
        self.assertEqual(cm.exception.step, "rules: compile")


class ReportMappingTest(unittest.TestCase):
    def setUp(self):
        self.collect = _load("collect_artifacts", "collect-artifacts.py")

    def test_clean_report_maps_to_scanners_and_verdict(self):
        report = {
            "member_count": 1,
            "yara_rule_files": 4,
            "yara_hit_members": 0,
            "clamav": {"exit": 0, "findings": {}},
            "clamav_hit_members": 0,
            "members": [
                {
                    "kind": "elf",
                    "yara": [],
                    "capa": {"status": "ok", "rule_count": 7},
                    "floss": {"status": "ok", "static_string_count": 30},
                }
            ],
            "kind_counts": {"elf": 1},
            "capa_ok": 1,
            "capa_not_ok": 0,
            "errors": [],
        }
        scanners, static = self.collect.scanners_from(report, {"html_url": "https://example/run/1"})
        self.assertTrue(all(s["ok"] for s in scanners))
        self.assertEqual(static["capa_rule_count"], 7)
        self.assertEqual(static["floss_string_count"], 30)
        self.assertEqual(self.collect.scan_failure(report), "")

    def test_failures_are_named(self):
        self.assertIn(
            "SHA-256", self.collect.scan_failure({"integrity_mismatch": ["x"], "members": [1]})
        )
        self.assertEqual(
            self.collect.scan_failure({"errors": ["extract failed (exit 2)"]}),
            "extract failed (exit 2)",
        )
        self.assertEqual(self.collect.scan_failure({"members": []}), "archive has no members")


@unittest.skipUnless(shutil.which("gpg") and shutil.which("7za"), "gpg and 7za required")
class PublishIntegrationTest(unittest.TestCase):
    """publish() end to end against a local bare repo: archive, layout, index, identity, pending."""

    def setUp(self):
        self.sha_sample = elf_bytes("publish-test")
        self.sha = lib.sha256_file(self._stage(self.sha_sample))
        store = Path(os.environ["PAYLOAD_STORE_DEST"])
        rel = f"linux/elf/mirai/2026-11/{self.sha}.bin.gpg"
        enc = store / rel
        enc.parent.mkdir(parents=True, exist_ok=True)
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
                str(PASS_FILE),
                "--output",
                str(enc),
                str(self.stage),
            ],
            check=True,
        )
        with open(store / "INDEX.csv", "w", newline="") as f:
            w = csv.DictWriter(
                f,
                fieldnames=[
                    "sha256",
                    "md5",
                    "size_bytes",
                    "kind",
                    "platform",
                    "family",
                    "first_seen",
                    "source_sensor",
                    "store_path",
                    "enc_sha256",
                ],
            )
            w.writeheader()
            w.writerow(
                {
                    "sha256": self.sha,
                    "md5": "0" * 32,
                    "size_bytes": len(self.sha_sample),
                    "kind": "elf",
                    "platform": "linux",
                    "family": "mirai",
                    "first_seen": "2026-11-30",
                    "source_sensor": "dionaea",
                    "store_path": rel,
                    "enc_sha256": lib.sha256_file(enc),
                }
            )
        origin = TMP / "origin.git"
        clone = Path(os.environ["GITHUB_CLONE"])
        if not origin.exists():
            subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
            seed = TMP / "seed"
            subprocess.run(["git", "init", "-q", "-b", "main", str(seed)], check=True)
            (seed / "payloads").mkdir()
            (seed / "payloads" / "INDEX.csv").write_text(
                "sha256,md5,size_bytes,kind,platform,family,verdict,"
                "first_seen,source_sensor,archive,member,status\n"
            )
            subprocess.run(["git", "-C", str(seed), "add", "."], check=True)
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(seed),
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "commit",
                    "-q",
                    "-m",
                    "seed",
                ],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(seed), "remote", "add", "origin", str(origin)], check=True
            )
            subprocess.run(["git", "-C", str(seed), "push", "-q", "origin", "main"], check=True)
        if clone.exists():
            shutil.rmtree(clone)
        subprocess.run(["git", "clone", "-q", str(origin), str(clone)], check=True)
        self.origin = origin
        self.clone = clone

    def _stage(self, data):
        self.stage = TMP / "plain-sample.bin"
        self.stage.write_bytes(data)
        return self.stage

    def test_publish_pushes_archive_index_and_pending(self):
        publish = _load("publish_archive", "publish-archive.py")
        pending_dir = Path(os.environ["GITHUB_ANALYSIS_PENDING_DIR"])
        rc = publish.main([self.sha])
        self.assertEqual(rc, 0)
        archive = self.clone / "payloads/linux/elf/mirai/2026-11" / f"{self.sha}.7z"
        self.assertTrue(archive.is_file())
        _, rows = lib.read_index(self.clone / lib.INDEX_REL)
        self.assertEqual(rows[self.sha]["status"], lib.STATUS_REQUESTED)
        self.assertEqual(rows[self.sha]["member"], f"{self.sha}.bin")
        log = subprocess.run(
            ["git", "-C", str(self.clone), "log", "-1", "--format=%an <%ae>%n%B"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertIn("Xore <Xore@users.noreply.github.com>", log)
        self.assertNotRegex(log.lower(), r"claude|anthropic|co-authored|generated with")
        pending = json.loads((pending_dir / f"{self.sha}.pending").read_text())
        self.assertEqual(pending["archive"], f"payloads/linux/elf/mirai/2026-11/{self.sha}.7z")
        # the pushed commit is on origin
        remote_head = subprocess.run(
            ["git", "-C", str(self.origin), "rev-parse", "main"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        self.assertEqual(remote_head, pending["commit"])
        # a second request is terminal and pushes nothing
        self.assertEqual(publish.main([self.sha]), 3)


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
