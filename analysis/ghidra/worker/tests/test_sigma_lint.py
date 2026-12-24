#!/usr/bin/env python3
"""sigma_lint (#4146): a good rule passes the linter, and deliberately broken
rules are rejected (bad YAML, a missing section, an unknown modifier, a
condition naming a selection that does not exist, a medium-severity validator
finding, a d3fend tag). Needs pySigma: it skips without it, and runs in full
inside the apiary-sigma image, where the drainer runs the linter:

  docker run --rm --network none -v "$PWD/analysis/ghidra/worker:/w:ro" -v "$PWD/scripts/sigma_feeds.py:/opt/sigma_feeds.py:ro" \\
    -v "$PWD/scripts/upstream-rule-feeds.py:/opt/upstream-rule-feeds.py:ro" \\
    --entrypoint python3 "$(cat /usr/local/libexec/apiary-feeds/sigma-image)" -I /w/tests/test_sigma_lint.py

(The two scripts are mounted into /opt as report_llm.lint() does.)
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import hermetic  # noqa: F401 - closes every live default (#4172)

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
os.environ.setdefault("HOME", "/tmp")
import sigma_lint  # noqa: E402

fails: list[str] = []


def check(cond, label):
    print(("  PASS  " if cond else "  FAIL  ") + label)
    if not cond:
        fails.append(label)


GOOD = r"""title: Run key written by the sample
description: The sample registers itself to start at logon
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\Software\Microsoft\Windows\CurrentVersion\Run\'
    Image|endswith: '\83fbc9b1d450bdf9.exe'
  condition: selection
falsepositives:
  - Installers that register an autostart entry
level: medium
tags:
  - attack.persistence
"""

BROKEN = {
    "not YAML": "title: [unclosed\ndetection: {",
    "no detection": "title: x\nlogsource:\n  product: windows\n  category: process_creation\n",
    "unknown modifier": (
        "title: Unknown modifier\ndescription: x\nlogsource:\n  product: windows\n  category: process_creation\n"
        "detection:\n  selection:\n    CommandLine|containz: evil\n  condition: selection\nlevel: high\n"
    ),
    "dangling condition": (
        "title: Dangling condition\ndescription: x\nlogsource:\n  product: windows\n  category: process_creation\n"
        "detection:\n  selection:\n    Image|endswith: '\\evil.exe'\n  condition: selection and filter\nlevel: high\n"
    ),
    "unused selection": (
        "title: Unused selection\ndescription: x\nlogsource:\n  product: windows\n  category: process_creation\n"
        "detection:\n  selection:\n    Image|endswith: '\\evil.exe'\n  other:\n    CommandLine|contains: x\n"
        "  condition: selection\nlevel: high\n"
    ),
    "d3fend tag": GOOD + "  - d3fend.d3f_FileAnalysis\n",
}


def setup():
    try:
        from sigma.backends.elasticsearch import LuceneBackend
        from sigma.plugins import InstalledSigmaPlugins
        from sigma.validation import SigmaValidator
    except ImportError:
        return None
    plugins = InstalledSigmaPlugins.autodiscover()
    used = [v for k, v in plugins.validators.items() if k not in ("d3_fendtag", "attacktag")]
    return SigmaValidator(used), LuceneBackend()


def test_documents_and_stamp():
    docs = sigma_lint.split_documents("a: 1\n---\nb: 2\n---\n\n")
    check(docs == ["a: 1", "b: 2"], "YAML documents are split on --- lines and empty ones dropped")
    stamped = sigma_lint.stamp(
        {
            "title": "t",
            "id": "made-up",
            "author": "someone",
            "date": "1999-01-01",
            "status": "stable",
            "level": "high",
        },
        "m",
    )
    check(
        stamped["id"] != "made-up" and len(stamped["id"]) == 36,
        "the id is a fresh UUID, never the model's",
    )
    check(
        stamped["author"] == "APIARY local model (m)"
        and stamped["status"] == "experimental"
        and stamped["date"] != "1999-01-01",
        "author, status and date are set here",
    )
    check(
        list(stamped)[0] == "title" and stamped["level"] == "high",
        "title stays first, the rest is kept",
    )


def test_lint():
    tools = setup()
    if tools is None:
        print(
            "  SKIP  linter checks (pySigma not installed; run this inside the apiary-sigma image)"
        )
        return
    validators, backend = tools
    good = sigma_lint.lint_one(GOOD, "m", validators, backend)
    check(
        good["ok"] and good["errors"] == [],
        f"a well-formed rule passes the linter ({good['errors']})",
    )
    check(
        bool(good["query"]) and "TargetObject" in good["query"][0], "and converts to a Lucene query"
    )
    check(
        "id: " in good["rule"] and "author: APIARY local model (m)" in good["rule"],
        "the offered rule carries the stamp",
    )
    for name, text in BROKEN.items():
        result = sigma_lint.lint_one(text, "m", validators, backend)
        check(
            not result["ok"] and result["errors"],
            f"a broken rule is rejected: {name} ({result['errors'][:1]})",
        )


SID = "S-1-5-21-4075154221-3842808766-262536205-1000"
TOKENS = ["DESKTOP-HJDP6TC", "s.iverson"]


def test_generalise():
    g = sigma_lint.generalise_value
    key = rf"HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\Run\ApiaryRebootProof"
    check(
        g(key, [], TOKENS)
        == (["endswith"], r"\Software\Microsoft\Windows\CurrentVersion\Run\ApiaryRebootProof"),
        "an exact registry path with a user SID keeps the stable tail under |endswith",
    )
    check(
        g(r"C:\Users\s.iverson\AppData\Roaming\X\a.bat", [], TOKENS)
        == (["endswith"], r"\AppData\Roaming\X\a.bat"),
        "a user profile folder goes the same way",
    )
    check(
        g(r'cmd.exe /c "C:\Users\s.iverson\AppData\Roaming\X\a.bat"', ["contains"], TOKENS)
        == (["contains"], r'\AppData\Roaming\X\a.bat"'),
        "|contains stays |contains",
    )
    check(
        g(r"C:\Users\s.iverson\AppData\Roaming\X", ["startswith"], TOKENS)
        == (["contains"], r"\AppData\Roaming\X"),
        "|startswith on a value that starts per-host becomes |contains of the tail",
    )
    check(
        g("/home/jhartmann/.cache/x/run.sh", [], ["jhartmann"])
        == (["endswith"], "/.cache/x/run.sh"),
        "Linux home folders too",
    )
    check(
        g(r"C:\Users\Public\Documents\x.exe", [], TOKENS)
        == ([], r"C:\Users\Public\Documents\x.exe"),
        "shared profiles (Public, Default) are not per-host",
    )
    check(
        g(r"\Windows\Temp\x.exe", [], TOKENS) == ([], r"\Windows\Temp\x.exe"),
        "a value with nothing per-host is unchanged",
    )
    check(
        g(r"DESKTOP-HJDP6TC\s.iverson", [], TOKENS) is None,
        "a value that is only per-host material has no stable part",
    )
    check(g(rf"HKU\{SID}\x", [], TOKENS) is None, "a tail too short to mean anything is dropped")
    check(
        g(rf"HKU\{SID}\Software\Run", ["re"], TOKENS) == (["re"], rf"HKU\{SID}\Software\Run"),
        "regexes are left alone",
    )


def test_generalise_detection():
    det = {
        "selection": {
            "TargetObject": [
                rf"HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\Run\A",
                r"HKLM\Software\Vendor\Key",
            ],
            "Image|endswith": r"\a.exe",
        },
        "condition": "selection",
    }
    out, changes, errors = sigma_lint.generalise_detection(det, TOKENS)
    sel = out["selection"]
    check(
        isinstance(sel, list) and len(sel) == 2 and not errors,
        "values of one key that need different modifiers become an OR of maps",
    )
    check(
        {
            "TargetObject|endswith": r"\Software\Microsoft\Windows\CurrentVersion\Run\A",
            "Image|endswith": r"\a.exe",
        }
        in sel
        and {"TargetObject": r"HKLM\Software\Vendor\Key", "Image|endswith": r"\a.exe"} in sel,
        "each map keeps the other keys",
    )
    check(len(changes) == 1 and changes[0]["field"] == "TargetObject", "the change is recorded")
    _, _, errors = sigma_lint.generalise_detection(
        {"selection": {"User": r"DESKTOP-HJDP6TC\s.iverson"}, "condition": "selection"}, TOKENS
    )
    check(errors, "a selection with nothing but per-host values is an error")
    plain, changes, errors = sigma_lint.generalise_detection(
        {"selection": {"Image|endswith": r"\evil.exe"}, "condition": "selection"}, TOKENS
    )
    check(
        plain["selection"] == {"Image|endswith": r"\evil.exe"} and not changes and not errors,
        "a clean rule is untouched",
    )


RUN_KEY = rf"""title: Run key written by the sample
description: The sample registers itself to start at logon
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject: 'HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\Run\ApiaryRebootProof'
  condition: selection
falsepositives:
  - Installers that register an autostart entry
level: medium
tags:
  - attack.persistence
"""


def test_gate():
    tools = setup()
    if tools is None:
        print("  SKIP  gate checks (pySigma not installed; run this inside the apiary-sigma image)")
        return
    validators, backend = tools
    own_ev = {
        "TargetObject": rf"HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\Run\ApiaryRebootProof",
        "EventType": "SetValue",
    }
    other_run_key = {
        "TargetObject": r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive"
    }
    checks = {
        "own": {"registry_set": [own_ev]},
        "baseline": {"registry_set": [other_run_key]},
        "baseline_runs": 4,
        "host_tokens": TOKENS,
    }
    r = sigma_lint.lint_one(RUN_KEY, "m", validators, backend, checks)
    check(
        r["ok"] and r["gate"]["own"] == 1 and r["gate"]["baseline"] == 0,
        f"the overfitted SID rule is generalised and passes the gate ({r['errors']})",
    )
    check(
        SID not in r["rule"] and "endswith" in r["rule"] and r["generalised"],
        "the offered rule no longer carries the guest's SID, and says what changed",
    )
    broad = RUN_KEY.replace(
        rf"TargetObject: 'HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\Run\ApiaryRebootProof'",
        "TargetObject|contains: '\\CurrentVersion\\Run\\'",
    )
    broad = broad.replace("Run key written", "Broad run key written")
    r = sigma_lint.lint_one(broad, "m", validators, backend, checks)
    check(
        not r["ok"] and any("baseline" in e for e in r["errors"]),
        "a rule that fires on a baseline run is rejected",
    )
    miss = RUN_KEY.replace("ApiaryRebootProof", "SomethingElse").replace(SID, "S-1-5-21-9-9-9-1000")
    miss = miss.replace("Run key written", "Missing run key written")
    r = sigma_lint.lint_one(miss, "m", validators, backend, checks)
    check(
        not r["ok"] and any("own run" in e for e in r["errors"]),
        "a rule that does not fire on its own run is rejected",
    )
    noevents = (
        RUN_KEY.replace("registry_set", "dns_query")
        .replace("TargetObject", "QueryName")
        .replace("Run key written", "No events run key written")
    )
    r = sigma_lint.lint_one(noevents, "m", validators, backend, checks)
    check(
        not r["ok"] and any("no dns_query events" in e for e in r["errors"]),
        "a category the run has no events for cannot pass",
    )
    ungated = RUN_KEY.replace("Run key written", "Ungated run key written")
    r = sigma_lint.lint_one(ungated, "m", validators, backend)
    check(
        r["ok"] is True and "gate" not in r,
        "without checks nothing is gated or rewritten (CAPE runs)",
    )


def test_custom_write():
    """#4417: a rule that passes the gate is written to apiary/custom with its provenance."""
    import tempfile

    tools = setup()
    if tools is None:
        print(
            "  SKIP  custom-rule checks (pySigma not installed; run this inside the apiary-sigma image)"
        )
        return
    validators, backend = tools
    own_ev = {
        "TargetObject": rf"HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\Run\ApiaryRebootProof",
        "EventType": "SetValue",
    }
    base = {"own": {"registry_set": [own_ev]}, "baseline": {"registry_set": []}, "baseline_runs": 4}
    with tempfile.TemporaryDirectory() as root:
        os.mkdir(os.path.join(root, "custom-sigma"))
        checks = {**base, "host_tokens": TOKENS, "custom_root": root}
        r = sigma_lint.lint_one(RUN_KEY, "model-x", *tools, checks, "run_abc")
        written = r.get("custom") or {}
        check(
            r["ok"] and written.get("created") is True,
            f"a passing rule is written to custom-sigma ({written})",
        )
        files = os.listdir(os.path.join(root, "custom-sigma"))
        text = open(os.path.join(root, "custom-sigma", files[0])).read() if files else ""
        check(
            len(files) == 1
            and "apiary_source: apiary/custom" in text
            and "generated_by: model-x" in text
            and "run: run_abc" in text,
            "the file carries its provenance (source, model, run)",
        )
        check(SID not in text, "the stored rule is the generalised one, without the guest's SID")
        broad = RUN_KEY.replace(
            rf"TargetObject: 'HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\Run\ApiaryRebootProof'",
            "TargetObject|contains: '\\CurrentVersion\\Run\\'",
        ).replace("Run key written", "Broad run key written")
        checks["baseline"] = {
            "registry_set": [
                {
                    "TargetObject": r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive"
                }
            ]
        }
        r = sigma_lint.lint_one(broad, "model-x", *tools, checks, "run_abc")
        check(
            not r["ok"]
            and "custom" not in r
            and len(os.listdir(os.path.join(root, "custom-sigma"))) == 1,
            "a rejected rule is not written",
        )
        r = sigma_lint.lint_one(
            RUN_KEY.replace("Run key written", "No root run key written"),
            "m",
            *tools,
            {**base, "host_tokens": TOKENS},
        )
        check(r["ok"] and "custom" not in r, "without custom_root nothing is written")


if __name__ == "__main__":
    test_custom_write()
    test_documents_and_stamp()
    test_lint()
    test_generalise()
    test_generalise_detection()
    test_gate()
    if fails:
        print(f"{len(fails)} check(s) failed")
        sys.exit(1)
    print("all checks passed")
