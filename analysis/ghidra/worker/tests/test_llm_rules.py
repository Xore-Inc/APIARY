#!/usr/bin/env python3
"""llm_rules (#4245 phase 3): rule extraction, the retry-on-compile-error
loop and what is offered, with a stubbed model; the yara checks themselves
run when the yara CLI is installed (they skip otherwise)."""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

import hermetic  # noqa: F401 - closes every live default (#4172)

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import llm_rules  # noqa: E402

fails: list[str] = []


def check(cond, label):
    print(("  PASS  " if cond else "  FAIL  ") + label)
    if not cond:
        fails.append(label)


GOOD = 'rule m { strings: $a = "POST /cdn-cgi/" condition: uint32(0) == 0x464c457f and $a }'


def test_extract():
    check(
        llm_rules.extract_rule(f"text\n```yara\n{GOOD}\n```\nmore") == GOOD,
        "the fenced rule is extracted",
    )
    check(
        llm_rules.extract_rule(f"```yara\n{GOOD}\n") == GOOD,
        "an unclosed fence is not part of the rule",
    )
    check(llm_rules.extract_rule("<think>x</think>" + GOOD) == GOOD, "a think block is dropped")


def test_retry_and_offer():
    calls = []

    def asker(base, model, evidence, note=""):
        calls.append(note)
        return ("```yara\nrule broken {\n```" if len(calls) == 1 else f"```yara\n{GOOD}\n```"), {
            "output_tokens": 10
        }

    def validator(rule, sample, benign):
        return (
            {"compiles": True, "matches_sample": True, "benign_hits": 0}
            if rule == GOOD
            else {"compiles": False, "error": "syntax error"}
        )

    r = llm_rules.generate(
        "http://x", "m", "EVIDENCE", "/s", asker=asker, validator=validator, benign=[]
    )
    check(
        len(calls) == 2 and "did not compile" in calls[1] and r["offered"] and r["rule"] == GOOD,
        "a rule that does not compile is asked again once, with the error, and the fixed rule is offered",
    )
    fp = llm_rules.generate(
        "http://x",
        "m",
        "E",
        "/s",
        asker=lambda *a, **k: (f"```yara\n{GOOD}\n```", {}),
        validator=lambda *a: {"compiles": True, "matches_sample": True, "benign_hits": 2},
        benign=[],
    )
    check(not fp["offered"], "a rule that hits benign files is not offered")
    miss = llm_rules.generate(
        "http://x",
        "m",
        "E",
        "/s",
        asker=lambda *a, **k: (f"```yara\n{GOOD}\n```", {}),
        validator=lambda *a: {"compiles": True, "matches_sample": False, "benign_hits": 0},
        benign=[],
    )
    check(not miss["offered"], "a rule that misses its own sample is not offered")


def test_validate_with_yara():
    if not shutil.which("yara"):
        print("  SKIP  yara checks (yara not installed)")
        return
    with tempfile.TemporaryDirectory() as td:
        sample = Path(td) / "s"
        sample.write_bytes(b"\x7fELF....POST /cdn-cgi/ HTTP/1.1")
        benign = Path(td) / "b"
        benign.write_bytes(b"\x7fELF ordinary")
        ok = llm_rules.validate(GOOD, str(sample), [str(benign)])
        bad = llm_rules.validate("rule m { condition: nope }", str(sample), [str(benign)])
    check(
        ok["compiles"] and ok["matches_sample"] and ok["benign_hits"] == 0,
        "yara: compiles, matches, no benign hit",
    )
    check(not bad["compiles"] and bad["error"], "yara: a compile error is reported")


def test_non_http_endpoint_is_refused():
    try:
        llm_rules.ask_model("file:///etc", "m", "E")
        refused = False
    except ValueError:
        refused = True
    check(refused, "a non-http(s) model endpoint is refused before any request")


def test_upstream_coverage_gates_generation():
    """#4339: a sample an active upstream rule matches gets no generated rule;
    an uncovered one goes through the custom gate."""

    class Feeds:
        def __init__(self, covered):
            self.covered, self.written = covered, []

        def yara_coverage(self, root, sample, yara_bin="yara"):
            return {
                "covered": self.covered,
                "release": "r1",
                "upstream": [{"rule": "Wannacry_Ransomware", "source": "yara-forge"}]
                if self.covered
                else [],
            }

        def write_custom_yara(self, root, rule, provenance, sample, benign, yara_bin="yara"):
            self.written.append(rule)
            return {"created": True, "rule": "m"}

    asked = []

    def asker(base, model, evidence, note=""):
        asked.append(1)
        return f"```yara\n{GOOD}\n```", {}

    ok = lambda rule, sample, benign: {"compiles": True, "matches_sample": True, "benign_hits": 0}  # noqa: E731
    covered = Feeds(True)
    r = llm_rules.generate(
        "b", "m", "ev", "/s", asker=asker, validator=ok, benign=[], feeds=covered
    )
    check(
        not asked
        and r["reason"] == "covered by upstream"
        and r["covered_by"][0]["rule"] == "Wannacry_Ransomware",
        "a covered sample is linked, the model is not asked",
    )
    gap = Feeds(False)
    r = llm_rules.generate("b", "m", "ev", "/s", asker=asker, validator=ok, benign=[], feeds=gap)
    check(
        asked and r["offered"] and r["custom"]["created"] and gap.written == [GOOD],
        "an uncovered sample's rule goes to apiary/custom",
    )


if __name__ == "__main__":
    test_non_http_endpoint_is_refused()
    test_extract()
    test_retry_and_offer()
    test_validate_with_yara()
    test_upstream_coverage_gates_generation()
    if fails:
        print(f"\n{len(fails)} failure(s)")
        sys.exit(1)
    print("\nall llm_rules tests passed")
