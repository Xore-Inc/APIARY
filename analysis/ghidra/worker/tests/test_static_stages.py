#!/usr/bin/env python3
"""Stage records, refresh planning and nested-file accounting (#4667, #4672).

The worker runs against a stand-in for the sidecar; no service is contacted.
"""

import base64
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import hermetic  # noqa: E402, F401 -- closes every live default (#4172)
import static_stages as st  # noqa: E402

SHA = "a" * 64
LIEF = {"format": "PE"}
HASHES = {"ssdeep": "3:a:b", "tlsh": None}
CAPA = {"capabilities": [{"name": "x"}, {"name": "y"}]}
FLOSS = {"static_strings": ["a"] * 200, "static_strings_total": 271}
IDENTITIES = {s: {"identity": f"{s}-1", "tool": f"{s} 1.0"} for s in st.STAGES}


def load_worker():
    spec = importlib.util.spec_from_file_location("ghidra_worker", HERE.parent / "ghidra-worker.py")
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    worker.STATICTOOLS_API_BASE = "http://127.0.0.1:1"
    return worker


class Sidecar:
    """Answers per path; counts what it was asked to analyse."""

    def __init__(self):
        self.identities = json.loads(json.dumps(IDENTITIES))
        self.answers = {
            "/v1/lief-parse": (LIEF, "ok", ""),
            "/v1/fuzzy-hash": (HASHES, "ok", ""),
            "/v1/capa": (CAPA, "ok", ""),
            "/v1/floss": (FLOSS, "ok", ""),
            "/v1/dotnet": (
                {"unsupported": "not a .NET program"},
                "unsupported",
                "not a .NET program",
            ),
        }
        self.asked: list = []

    def __call__(self, path, _data):
        if path == "/v1/stages":
            return self.identities, "ok", ""
        self.asked.append(path.rsplit("/", 1)[1])
        return self.answers[path]


class RefreshTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        root = Path(self.dir.name)
        self.sample = root / "sample"
        self.sample.write_bytes(b"inert")
        self.worker = load_worker()
        self.worker.RESULTS_DIR = root / "results"
        self.worker._grant_backend_read = lambda _path: None
        self.sidecar = self.worker._statictools_call = Sidecar()
        self.clock = 0
        self.worker.now = self.tick

    def tick(self) -> str:
        self.clock += 1
        return f"2026-12-22T00:00:{self.clock:02d}+00:00"

    def request(self) -> dict:
        self.sidecar.asked.clear()
        payload = self.worker.statictools_payload(SHA, self.sample, "t0")
        self.worker.write_statictools_result(SHA, payload)
        return payload

    def test_a_capa_timeout_reads_partial_not_zero(self) -> None:
        self.sidecar.answers["/v1/capa"] = (None, "transient_failure", "capa timed out")
        payload = self.request()
        self.assertEqual(payload["exit_status"], "ok")
        self.assertEqual(payload["static_coverage"], "partial")
        self.assertIsNone(payload["capa_capabilities"])
        self.assertEqual(payload["static_stages"]["capa"]["reason"], "capa timed out")
        self.assertEqual(payload["floss_strings"], 271, "the total, not the clipped list")

    def test_a_successful_empty_capa_reads_zero(self) -> None:
        self.sidecar.answers["/v1/capa"] = ({"capabilities": []}, "ok", "")
        payload = self.request()
        self.assertEqual(payload["static_coverage"], "complete")
        self.assertEqual(payload["capa_capabilities"], 0)
        self.assertEqual(payload["static_stages"]["capa"]["state"], "empty")

    def test_new_capa_rules_schedule_only_capa(self) -> None:
        first = self.request()
        self.assertEqual(len(self.sidecar.asked), len(st.STAGES))
        self.sidecar.identities["capa"]["identity"] = "capa-2"
        second = self.request()
        self.assertEqual(self.sidecar.asked, ["capa"])
        self.assertEqual(second["stages_run"], ["capa"])
        # A reused value never looks newly observed.
        for stage in ("lief", "floss", "fuzzy_hashes"):
            self.assertEqual(
                second["static_stages"][stage]["observed_at"],
                first["static_stages"][stage]["observed_at"],
            )
        self.assertGreater(second["completed_at"], first["completed_at"])

    def test_an_unchanged_second_request_runs_nothing(self) -> None:
        first = self.request()
        second = self.request()
        self.assertEqual(self.sidecar.asked, [])
        self.assertEqual(second["statictools"], first["statictools"])
        self.assertEqual(second["static_coverage"], "complete")

    def test_unsupported_input_does_not_loop(self) -> None:
        declined = {"unsupported": "unsupported architecture"}
        self.sidecar.answers["/v1/capa"] = (declined, "unsupported", "unsupported architecture")
        payload = self.request()
        self.assertEqual(payload["static_coverage"], "complete")
        self.assertIsNone(payload["capa_capabilities"], "declined is not zero")
        self.assertEqual(payload["statictools"]["capa"], declined)
        self.request()
        self.assertEqual(self.sidecar.asked, [])

    def test_retries_stop_after_the_limit(self) -> None:
        self.sidecar.answers["/v1/capa"] = (None, "transient_failure", "capa timed out")
        tries = []
        for _ in range(st.MAX_ATTEMPTS + 2):
            self.request()
            tries.append("capa" in self.sidecar.asked)
        self.assertEqual(tries, [True] * st.MAX_ATTEMPTS + [False] * 2)
        self.sidecar.identities["capa"]["identity"] = "capa-2"
        self.request()
        self.assertEqual(self.sidecar.asked, ["capa"], "a new engine gets new tries")

    def test_a_failed_refresh_keeps_the_earlier_result_and_its_time(self) -> None:
        first = self.request()
        self.sidecar.identities["capa"]["identity"] = "capa-2"
        self.sidecar.answers["/v1/capa"] = (None, "transient_failure", "capa timed out")
        for attempt in (1, 2):
            second = self.request()
            record = second["static_stages"]["capa"]
            self.assertEqual(second["statictools"]["capa"], CAPA)
            self.assertEqual(second["capa_capabilities"], 2)
            self.assertEqual(record["observed_at"], first["static_stages"]["capa"]["observed_at"])
            self.assertEqual(record["refresh_failure"]["attempts"], attempt)
            self.assertEqual(second["static_coverage"], "partial")
        self.sidecar.answers["/v1/capa"] = ({"capabilities": []}, "ok", "")
        third = self.request()
        self.assertNotIn("refresh_failure", third["static_stages"]["capa"])
        self.assertEqual((third["static_coverage"], third["capa_capabilities"]), ("complete", 0))

    def test_a_sidecar_that_is_down_keeps_everything_and_costs_no_tries(self) -> None:
        first = self.request()
        answering = self.worker._statictools_call
        self.worker._statictools_call = lambda _p, _d: (None, "transient_failure", "refused")
        for _ in range(st.MAX_ATTEMPTS + 1):
            down = self.request()
        self.assertEqual(down["statictools"], first["statictools"])
        self.assertEqual(down["static_coverage"], "partial")
        self.worker._statictools_call = answering
        up = self.request()
        self.assertEqual(up["static_coverage"], "complete")
        self.assertEqual(len(self.sidecar.asked), len(st.STAGES))

    def test_nothing_answered_is_an_error(self) -> None:
        self.worker._statictools_call = lambda _p, _d: (None, "transient_failure", "refused")
        payload = self.request()
        self.assertEqual((payload["exit_status"], payload["static_coverage"]), ("error", "none"))
        self.assertIn("capa: refused", payload["error"])

    def test_a_result_from_before_this_has_unknown_coverage(self) -> None:
        self.assertEqual(st.coverage(None), "unknown")
        self.assertEqual(
            set(st.plan({}, IDENTITIES).values()), {"no earlier result in this format"}
        )


class NestedFilesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.worker = load_worker()
        self.worker.EMBEDDED_DIR = Path(self.dir.name) / "embedded"
        self.tree: dict = {}
        self.analysed: list = []
        self.worker._statictools_post = lambda _path, data: self.tree.get(
            data, {"children": [], "truncated": False, "skipped": {}}
        )
        self.worker.analyse_one = self.analyse_one
        self.worker.write_result = lambda _sha, _payload: None
        self.worker.patch_result_field = lambda _sha, _key, _value: True

    def analyse_one(self, _client, sha, _path, _at, _depth=0, _budget=None) -> dict:
        self.analysed.append(sha)
        return {"sha256": sha, "exit_status": "ok", "strings": [], "imports": []}

    @staticmethod
    def child(blob: bytes, offset: int, kind: str = "pe") -> dict:
        return {
            "kind": kind,
            "offset": offset,
            "size": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
            "source": "carved",
            "data_b64": base64.b64encode(blob).decode(),
        }

    def run_on(self, blob: bytes) -> dict:
        sample = Path(self.dir.name) / "root"
        sample.write_bytes(blob)
        sha = hashlib.sha256(blob).hexdigest()
        return self.worker.analyse_embedded(None, sha, sample, "t0", 0, None)

    def test_the_same_child_under_two_parents(self) -> None:
        shared = self.child(b"shared", 10)
        self.tree = {
            b"root": {"children": [self.child(b"one", 1), self.child(b"two", 2)]},
            b"one": {"children": [shared]},
            b"two": {"children": [shared]},
        }
        found = self.run_on(b"root")
        first, second = (c["children"][0] for c in found["children"])
        self.assertEqual(first["sha256"], second["sha256"])
        self.assertEqual((first["occurrence"], second["occurrence"]), ("0.0.0", "0.1.0"))
        self.assertEqual((first["analysis"], second["analysis"]), ("analysed", "reused"))
        self.assertEqual(self.analysed.count(shared["sha256"]), 1)
        self.assertEqual(
            {k: found["coverage"][k] for k in ("occurrences", "distinct", "analysed", "reused")},
            {"occurrences": 4, "distinct": 3, "analysed": 3, "reused": 1},
        )
        self.assertTrue(found["coverage"]["complete"])

    def test_a_depth_stop_keeps_the_node_and_says_so(self) -> None:
        self.worker.EMBEDDED_MAX_DEPTH = 1
        self.tree = {b"root": {"children": [self.child(b"one", 1)]}}
        found = self.run_on(b"root")
        node = found["children"][0]
        self.assertEqual((node["analysis"], node["traversal"]), ("analysed", "depth_limit"))
        self.assertEqual(node["exit_status"], "ok")
        self.assertEqual(found["coverage"]["unexamined"], 1)
        self.assertFalse(found["coverage"]["complete"])

    def test_the_node_limit_names_itself(self) -> None:
        self.worker.EMBEDDED_MAX_NODES = 1
        self.tree = {b"root": {"children": [self.child(b"one", 1), self.child(b"two", 2)]}}
        second = self.run_on(b"root")["children"][1]
        self.assertEqual((second["storage"], second["analysis"]), ("stored", "node_limit"))
        self.assertEqual(second["traversal"], "not_reached")

    def test_an_archive_is_listed_and_counts_as_looked_at(self) -> None:
        self.tree = {b"root": {"children": [self.child(b"zipped", 1, "zip")]}}
        found = self.run_on(b"root")
        self.assertEqual(found["children"][0]["analysis"], "unsupported_kind")
        self.assertTrue(found["coverage"]["complete"])

    def test_no_answer_differs_from_nothing_found(self) -> None:
        empty = self.run_on(b"root")
        self.assertEqual((empty["scan"], empty["children"]), ("scanned", []))
        self.assertTrue(empty["coverage"]["complete"])
        self.worker._statictools_post = lambda _path, _data: None
        down = self.run_on(b"root")
        self.assertEqual(down["scan"], "failed")
        self.assertIn("did not run", down["error"])
        self.assertFalse(down["coverage"]["complete"])

    def test_bytes_that_do_not_match_are_listed_without_a_link(self) -> None:
        wrong = self.child(b"one", 1)
        wrong["sha256"] = "f" * 64
        self.tree = {b"root": {"children": [wrong]}}
        found = self.run_on(b"root")
        node = found["children"][0]
        self.assertEqual((node["storage"], node["analysis"]), ("integrity_failure", "not_stored"))
        self.assertIsNone(node["sha256"])
        self.assertEqual(self.analysed, [])
        self.assertFalse(found["coverage"]["complete"])
        self.assertFalse(self.worker.EMBEDDED_DIR.exists())

    def test_the_prompt_digest_reads_a_child_without_a_hash(self) -> None:
        wrong = self.child(b"one", 1)
        wrong["sha256"] = "f" * 64
        self.tree = {b"root": {"children": [wrong]}}
        result = {"embedded": self.run_on(b"root")}
        self.assertIn(
            "not stored",
            "\n".join(self.worker.rdp.child_summary(result["embedded"]["children"][0])),
        )

    def test_what_the_extractor_left_out_is_counted_up_the_tree(self) -> None:
        self.tree = {
            b"root": {"children": [self.child(b"one", 1)]},
            b"one": {"children": [], "truncated": True, "skipped": {"child_too_large": 2}},
        }
        found = self.run_on(b"root")
        self.assertEqual(found["coverage"]["skipped"], {"child_too_large": 2})
        self.assertFalse(found["coverage"]["complete"])

    def test_a_failed_analysis_does_not_lose_its_siblings(self) -> None:
        def broken(_client, sha, *_args):
            if sha == hashlib.sha256(b"one").hexdigest():
                raise self.worker.GhidraError("export failed")
            return self.analyse_one(None, sha, None, None)

        self.worker.analyse_one = broken
        self.tree = {b"root": {"children": [self.child(b"one", 1), self.child(b"two", 2)]}}
        found = self.run_on(b"root")
        self.assertEqual([c["analysis"] for c in found["children"]], ["failed", "analysed"])
        self.assertEqual(found["coverage"]["unexamined"], 1)


if __name__ == "__main__":
    unittest.main()
