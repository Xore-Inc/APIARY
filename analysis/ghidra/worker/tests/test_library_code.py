#!/usr/bin/env python3
"""Recognised library code and results without code (#4631)."""

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hermetic  # noqa: E402, F401 -- before the worker reads its settings

WORKER = Path(__file__).resolve().parent.parent / "ghidra-worker.py"
sys.path.insert(0, str(WORKER.parent))
spec = importlib.util.spec_from_file_location("ghidra_worker", WORKER)
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)

OWN = {"address": "0x10", "name": "FUN_10", "signature": "int FUN_10(char *host)", "size": 40}
LIBC = {
    "address": "0x20",
    "name": "connect",
    "signature": "int connect(int fd)",
    "size": 900,
    "library_match": "Library Function - Single Match, connect",
}


class Client:
    """A finished job with the given parts and memory map."""

    def __init__(self, functions, memory_map):
        self.functions, self.memory_map = functions, memory_map

    def analyze(self, sample):
        return "job"

    def wait(self, job):
        return {}

    def collect(self, job):
        return {"functions": self.functions, "strings": [], "imports": []}

    def deep_dive(self, job, functions):
        return {
            "types": [],
            "globals": [],
            "annotations": None,
            "memory_map": self.memory_map,
            "analyzers": {"analyzers": []},
            "functions_deepened": 0,
            "functions_deepened_truncated": False,
        }


class LibraryCode(unittest.TestCase):
    def test_own_code_comes_before_larger_library_code(self):
        self.assertEqual([f["name"] for f in w.by_interest([LIBC, OWN])], ["FUN_10", "connect"])

    def test_the_model_sees_library_code_by_name_only(self):
        block, note = w._evidence({"functions": [LIBC, OWN]})
        self.assertIn("LIBRARY FUNCTIONS RECOGNISED (1 shown of 1):\n  connect", block)
        self.assertIn("FUNCTIONS (1 shown of 1, largest first):\n  int FUN_10(char *host)", block)
        self.assertNotIn("int connect(int fd)", block)
        self.assertIn("1/1 library functions", note)

    def test_the_model_reads_the_source_of_a_dotnet_program(self):
        source = "[assembly: Debuggable]\nnamespace Control;\n" + "x" * w.TRIAGE_SOURCE_CHARS
        block, note = w._evidence({"functions": [OWN], "dotnet": {"source": source}})
        self.assertIn("  namespace Control;", block)
        self.assertNotIn("Debuggable", block)
        self.assertLess(len(block), w.TRIAGE_SOURCE_CHARS + 1000)
        self.assertIn(f"{w.TRIAGE_SOURCE_CHARS}/", note)

    def test_without_library_matches_the_evidence_is_as_before(self):
        block, note = w._evidence({"functions": [OWN]})
        self.assertNotIn("LIBRARY", block)
        self.assertNotIn("library", note)


class NothingRecovered(unittest.TestCase):
    def analyse(self, memory_map, static=None):
        asked = []
        w.triage = lambda parts, sha: asked.append(sha)
        w.run_static_stages = lambda sha, sample: (static or {}, {}, [])
        w.generate_report = w.build_call_graph = lambda *a: None
        w.yara_matches = w.scan_crypto = lambda sample: []
        w.revdeck_via_queue = lambda: True
        with tempfile.NamedTemporaryFile() as sample:
            return w.analyse_one(Client([], memory_map), "a" * 64, Path(sample.name), "t"), asked

    def test_a_program_without_code_is_a_result(self):
        result, asked = self.analyse([{"start": "0x100000", "size": 10}])
        self.assertTrue(result["nothing_recovered"])
        self.assertEqual(result["exit_status"], "ok")
        self.assertEqual(asked, [], "the model has nothing to judge")

    def test_source_is_enough_for_the_model(self):
        dotnet = {"dotnet": {"source": "class Loader {}"}}
        result, asked = self.analyse([{"start": "0x100000", "size": 10}], dotnet)
        self.assertEqual(asked, ["a" * 64])
        self.assertEqual(result["dotnet"], dotnet["dotnet"])

    def test_an_answer_without_anything_is_still_a_failure(self):
        with self.assertRaisesRegex(w.GhidraError, "memory map"):
            self.analyse([])


if __name__ == "__main__":
    unittest.main()
