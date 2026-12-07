#!/usr/bin/env python3
"""sigma_lint (#4146): a good rule passes the linter, and deliberately broken
rules are rejected (bad YAML, a missing section, an unknown modifier, a
condition naming a selection that does not exist, a medium-severity validator
finding, a d3fend tag). Needs pySigma: it skips without it, and runs in full
inside the apiary-sigma image, where the drainer runs the linter:

  docker run --rm --network none -v "$PWD/analysis/ghidra/worker:/w:ro" \\
    --entrypoint python3 "$(cat /usr/local/libexec/apiary-feeds/sigma-image)" -I /w/tests/test_sigma_lint.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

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


if __name__ == "__main__":
    test_documents_and_stamp()
    test_lint()
    if fails:
        print(f"{len(fails)} check(s) failed")
        sys.exit(1)
    print("all checks passed")
