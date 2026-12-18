"""#4226: the run-level purge removes exactly the run's artifacts and verifies."""

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("purge", HERE / "honeypot-sandbox-purge.py")
purge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(purge)

RUN = "run_" + "a" * 64
SHA = "b" * 64
URL_SHA = "c" * 64
DL = "d" * 64
WJOB = "windows-20261202T033944-cccccccccccc"
LJOB = "linux-20261202T033944Z-bbbbbbbbbbbb"


class PurgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(os.path.realpath(self.tmp.name))
        self.roots = {k: base / k for k in purge.ROOTS}
        for d in self.roots.values():
            d.mkdir()
        self.pending, self.rejected, self.receipts = (
            base / "pending",
            base / "rejected",
            self.roots["linux-export"],
        )
        self.pending.mkdir()
        self.patches = [
            mock.patch.dict(purge.ROOTS, self.roots),
            mock.patch.object(purge, "PENDING", self.pending),
            mock.patch.object(purge, "REJECTED", self.rejected),
            mock.patch.object(purge, "RECEIPTS", self.receipts),
            mock.patch.object(purge, "log", lambda m: None),
        ]
        for p in self.patches:
            p.start()
        r = self.roots
        (r["linux-export"] / f"{LJOB}.json").write_text("{}")
        (r["linux-export"] / f"{LJOB}.host.pcap").write_text("x")
        (r["linux-results"] / LJOB).mkdir()
        (r["windows-export"] / f"{WJOB}.json").write_text(
            json.dumps(
                {"sha256": URL_SHA, "target": {"kind": "url"}, "downloads": [{"sha256": DL}]}
            )
        )
        (r["windows-export"] / f"{WJOB}.screen.webm").write_text("v")
        (r["windows-runs"] / WJOB).mkdir()
        (r["samples"] / URL_SHA).write_text("launcher")
        (r["downloads"] / DL).write_text("exe")
        (r["ghidra-results"] / f"{SHA}_ghidra.json").write_text("{}")
        (r["ghidra-results"] / f"{SHA}_callgraph.svg").write_text("<svg/>")
        (r["ghidra-results"] / f"{SHA}_statictools.json").write_text("{}")
        (r["ghidra-results"] / f"{'e' * 64}_ghidra.json").write_text("{}")  # another sample's
        (r["tools"] / SHA).write_text("tool")
        os.symlink("/etc/passwd", r["revdeck-results"] / f"{SHA}_revdeck.json")

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def marker(self, artifacts, dry_run=False):
        path = self.pending / f"{RUN}.purge"
        path.write_text(
            json.dumps(
                {
                    "version": 2,
                    "kind": purge.KIND,
                    "run_id": RUN,
                    "dry_run": dry_run,
                    "artifacts": artifacts,
                }
            )
        )
        return path

    ALL = [
        {"type": "linux-job", "job": LJOB},
        {"type": "windows-job", "job": WJOB},
        {"type": "ghidra-result", "sha256": SHA},
        {"type": "statictools-result", "sha256": SHA},
        {"type": "revdeck-result", "sha256": SHA},
        {"type": "tool", "sha256": SHA},
    ]

    def test_a_dry_run_lists_and_removes_nothing(self):
        self.marker(self.ALL, dry_run=True)
        self.assertEqual(purge.main([]), 0)
        receipt = json.loads((self.receipts / f"purge-{RUN}.receipt").read_text())
        self.assertTrue(receipt["dry_run"])
        self.assertFalse(receipt["verified"])
        self.assertIn(str(self.roots["tools"] / SHA), receipt["would_remove"])
        self.assertTrue((self.roots["tools"] / SHA).exists())

    def test_every_artifact_goes_and_the_receipt_verifies(self):
        self.marker(self.ALL)
        self.assertEqual(purge.main([]), 0)
        receipt = json.loads((self.receipts / f"purge-{RUN}.receipt").read_text())
        self.assertTrue(receipt["verified"], receipt)
        self.assertEqual(receipt["downloads_removed"], [DL])
        self.assertEqual(
            sorted(
                p.name
                for d in self.roots.values()
                for p in d.iterdir()
                if not p.name.startswith("purge-")
            ),
            sorted([f"{'e' * 64}_ghidra.json", f"{SHA}_revdeck.json"]),
        )
        self.assertTrue(any("symlink" in k for k in receipt["kept"]))
        self.assertFalse((self.pending / f"{RUN}.purge").exists())

    def test_a_download_another_result_lists_is_kept(self):
        (self.roots["windows-export"] / "windows-20261202T040000-cccccccccccc.json").write_text(
            json.dumps({"downloads": [{"sha256": DL}]})
        )
        self.marker([{"type": "windows-job", "job": WJOB}])
        purge.main([])
        self.assertTrue((self.roots["downloads"] / DL).exists())

    def test_bad_markers_are_rejected_before_anything_is_removed(self):
        for artifacts in (
            [{"type": "path", "path": "/etc"}],
            [{"type": "tool", "sha256": "../x"}],
            self.ALL + [{"type": "windows-job", "job": "windows-../../x"}],
        ):
            self.marker(artifacts)
            self.assertEqual(purge.main([]), 1)
            self.assertTrue((self.roots["tools"] / SHA).exists())
            self.assertTrue((self.rejected / f"{RUN}.purge").exists())
        other = self.pending / f"run_{'f' * 64}.purge"
        other.write_text(
            json.dumps({"version": 2, "kind": purge.KIND, "run_id": RUN, "artifacts": []})
        )
        self.assertEqual(purge.main([]), 1)

    def test_version_one_markers_still_work(self):
        path = self.pending / f"{LJOB}.purge"
        path.write_text(json.dumps({"version": 1, "kind": purge.KIND, "job": LJOB}))
        self.assertEqual(purge.main([]), 0)
        self.assertFalse((self.roots["linux-results"] / LJOB).exists())
        self.assertTrue((self.roots["tools"] / SHA).exists())


if __name__ == "__main__":
    unittest.main()
