#!/usr/bin/env python3
"""The regressions evidence_check.py has to catch (#4740), without the engines:
the committed baseline stands in for a run, changed one way at a time."""

import copy
import importlib.util
import json
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent / "regression"
SPEC = importlib.util.spec_from_file_location("evidence_check", HERE / "evidence_check.py")
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)
BASELINE = json.loads(CHECK.BASELINE.read_text(encoding="utf-8"))
PE_CAPA, PE_FLOSS, PE_LIEF = "capa pe-x86_64", "floss pe-x86_64", "lief pe-x86_64"


class EvidenceCheckTest(unittest.TestCase):
    def setUp(self) -> None:
        self.run = copy.deepcopy(BASELINE)

    def problems(self) -> list[str]:
        return CHECK.compare(BASELINE, self.run)["problems"]

    def assert_one(self, *parts: str) -> None:
        problems = self.problems()
        self.assertEqual(len(problems), 1, problems)
        for part in parts:
            self.assertIn(part, problems[0])

    def test_an_unchanged_run_passes(self) -> None:
        self.assertEqual(self.problems(), [])
        text = CHECK.report(BASELINE, self.run, CHECK.compare(BASELINE, self.run))
        self.assertIn("No difference in 20 results", text)

    def test_a_lost_architecture(self) -> None:
        del self.run["results"][PE_LIEF]["summary"]["architecture"]
        self.assert_one("LOST", PE_LIEF, "/architecture", "AMD64")

    def test_a_technique_mapping_the_summary_drops(self) -> None:
        record = self.run["results"][PE_CAPA]
        dropped = record["summary"]["attack"].pop(0)
        record["mismatches"] = CHECK.capa_mismatches(record["engine"], record["summary"])
        found = "\n".join(self.problems())
        self.assertIn(f"attack mapping lost: ['{dropped['id']}']", found)
        self.assertIn("LOST " + PE_CAPA, found)

    def test_a_technique_mapping_the_rules_drop(self) -> None:
        self.run["results"][PE_CAPA]["engine"]["rules"]["get hostname"]["attack"] = []
        found = "\n".join(self.problems())
        self.assertIn("get hostname/attack", found)
        self.assertIn("T1082", found)

    def test_a_string_total_counted_after_clipping(self) -> None:
        record = self.run["results"][PE_FLOSS]
        shown = len(record["summary"]["static_strings"])
        self.assertEqual(shown, 200)
        self.assertGreater(record["summary"]["static_strings_total"], shown)
        record["summary"]["static_strings_total"] = shown
        record["summary"]["truncated"] = False
        found = CHECK.floss_mismatches(record["engine"], record["summary"])
        self.assertEqual(len(found), 2, found)
        self.assertIn("summary says 200", found[0])
        self.assertIn("without a truncation marker", found[1])

    def test_unsupported_turned_into_an_empty_success(self) -> None:
        empty = {f"{kind}_total": 0 for kind in CHECK.STRING_KINDS}
        self.assertEqual(CHECK.state(empty), "empty")
        self.run["results"]["floss elf-mips"] = {"state": "empty", "summary": empty}
        self.assert_one("STATE", "floss elf-mips", "unsupported -> empty")

    def test_the_kinds_of_result_stay_apart(self) -> None:
        self.assertEqual(CHECK.state(None), "absent")
        self.assertEqual(CHECK.state({"unsupported": "x"}), "unsupported")
        self.assertEqual(CHECK.state({"capabilities": [], "format": ""}), "empty")
        self.assertEqual(CHECK.state({"ssdeep": None, "tlsh": None}), "empty")

    def test_signatures_of_the_fixtures(self) -> None:
        def seen(name: str) -> list:
            record = BASELINE["results"][f"lief {name}"]["summary"]["authenticode"]
            return [record["state"], *(s["integrity"] for s in record["signatures"])]

        self.assertEqual(seen("pe-x86_64"), ["none"])
        self.assertEqual(seen("pe-signed"), ["present", "intact"])
        self.assertEqual(seen("pe-signed-twice"), ["present", "intact", "intact"])
        self.assertEqual(seen("pe-tampered"), ["present", "digest_mismatch"])
        self.assertEqual(seen("pe-garbled-signature"), ["malformed"])
        twice = BASELINE["results"]["lief pe-signed-twice"]["summary"]["authenticode"]["signatures"]
        self.assertEqual(twice[0]["signer"]["subject"], twice[1]["signer"]["subject"])
        self.assertNotEqual(twice[0]["signer"]["sha256"], twice[1]["signer"]["sha256"])

    def test_an_engine_that_got_much_slower(self) -> None:
        warm = BASELINE["timing"]["capa"]["warm"]
        self.run["timing"]["capa"]["warm"] = [w * 4 for w in warm]
        self.assert_one("SLOWER capa")
        # A busy CI machine is not a regression, nor is a slow microsecond.
        self.run["timing"]["capa"]["warm"] = [w * 2 for w in warm]
        self.run["timing"]["fuzzy"]["warm"] = [0.5] * 3
        self.assertEqual(self.problems(), [])

    def test_order_counts_only_where_it_means_something(self) -> None:
        self.run["results"][PE_CAPA]["summary"]["capabilities"].reverse()
        self.run["results"][PE_CAPA]["summary"]["attack"].reverse()
        self.assertEqual(self.problems(), [])
        self.run["results"][PE_LIEF]["summary"]["sections"].reverse()
        self.assertTrue(self.problems())

    def test_changed_inputs_are_reported_and_pass(self) -> None:
        self.run["pins"]["package vivisect"] = "0"
        difference = CHECK.compare(BASELINE, self.run)
        self.assertEqual(difference["problems"], [])
        self.assertEqual(len(difference["pins"]), 1)
        self.assertIn("vivisect", CHECK.report(BASELINE, self.run, difference))

    def test_the_report_is_bounded_and_names_lost_evidence_first(self) -> None:
        rules = self.run["results"][PE_CAPA]["engine"]["rules"]
        for i in range(500):
            rules[f"new rule {i}"] = {"namespace": "x"}
        del self.run["results"][PE_LIEF]["summary"]["architecture"]
        text = CHECK.report(BASELINE, self.run, CHECK.compare(BASELINE, self.run))
        listed = [line for line in text.splitlines() if line.startswith("- `")]
        self.assertEqual(len(listed), CHECK.MAX_REPORTED)
        self.assertIn("LOST", listed[0])
        self.assertIn("and 441 more", text)

    def test_the_baseline_carries_a_reason_and_no_failures(self) -> None:
        self.assertTrue(BASELINE["reason"].strip())
        for key, record in BASELINE["results"].items():
            self.assertNotEqual(record["state"], "failed", key)
            self.assertFalse(record.get("mismatches"), key)

    def test_collect_sees_the_engine_output_behind_the_summary(self) -> None:
        def broken(_data):
            raise ValueError("Expecting value")

        server = types.SimpleNamespace(
            __file__=str(HERE / "evidence_check.py"),
            CAPA_RULES_DIR=str(HERE / "none"),
            CAPA_SIGS_DIR=str(HERE / "none"),
            tree_digest=lambda _root: "",
            lief_parse=lambda _data: None,
            embedded_mod=types.SimpleNamespace(
                embedded=lambda _data, include_data: {"children": []}, upx_version=lambda: ""
            ),
            dotnet=types.SimpleNamespace(
                decompile=lambda _data: {"unsupported": "x"}, version=lambda: ""
            ),
            fuzzy_hash=broken,
            _capa_summarise=lambda _doc: {
                "capabilities": [],
                "capabilities_truncated": False,
                "attack": [],
                "mbc": [],
            },
            _floss_summarise=lambda _doc: {"unsupported": "x"},
            floss_scan=lambda _data: {"unsupported": "x"},
        )
        rule = {"meta": {"attack": [{"id": "T1"}]}, "matches": [[{"type": "absolute"}, {}]]}
        server.capa_scan = lambda _data: server._capa_summarise({"rules": {"r": rule}})
        results = CHECK.collect(server, {"f": b"x"})["results"]
        self.assertEqual(results["lief f"]["state"], "absent")
        self.assertEqual(results["fuzzy f"]["state"], "failed")
        self.assertEqual(results["floss f"]["state"], "unsupported")
        self.assertEqual(
            results["capa f"]["mismatches"],
            ["capability 'r': 1 -> None", "attack mapping lost: ['T1']"],
        )


if __name__ == "__main__":
    unittest.main()
