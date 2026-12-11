#!/usr/bin/env python3
"""#4495: the essentials backup must not carry Technitium's rebuildable downloads."""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = (ROOT / "scripts/backup-essentials.sh").read_text()
DOC = (ROOT / "docs/BACKUP-ESSENTIALS.md").read_text()


def test_technitium_blocklists_and_dns_cache_are_skipped():
    case = re.search(r"case \"\$base\" in\n\s+(.*?)\) continue ;;", SCRIPT, re.S)
    assert case, "technitium skip case not found"
    patterns = case.group(1).split("|")
    for kept in ("blocklist.config", "dns.config", "zones", "scopes", "apps", "allowed.config"):
        assert not any(_match(p, kept) for p in patterns), kept
    for dropped in ("blocklists", "cache.bin", "stats", "logs"):
        assert any(_match(p, dropped) for p in patterns), dropped


def _match(pattern, name):
    return re.fullmatch(re.escape(pattern).replace(r"\*", ".*"), name) is not None


def test_the_docs_no_longer_claim_a_single_digit_archive():
    assert "single-digit megabytes" not in SCRIPT
    assert "## Archive size" in DOC
