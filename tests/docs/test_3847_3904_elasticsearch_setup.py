#!/usr/bin/env python3
"""Regression tests for #3847 and #3904, both in elasticsearch-setup.sh.

#3847: the zeek-v1 and zeek-proxy-v1 templates mapped `zeek` as flattened with
no ignore_above, so one overlong value (a ~450 KB redis command) dead-lettered
the whole event. Every keyword and flattened field in those templates now has
a length bound.

#3904: no SLM policy existed, and the snapshot pattern "*,-.*" dropped every
honeypot-v2-* data stream. The daily policy must use "*" with no dot exclusion.
"""

import json
import pathlib
import re

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SETUP = REPO_ROOT / "arcane" / "home" / "honeypot-init" / "analysis" / "elasticsearch-setup.sh"


def _heredoc_json(text, marker):
    i = text.index(marker)
    start = text.index("<<'JSON'\n", i) + len("<<'JSON'\n")
    return json.loads(text[start : text.index("\nJSON\n", start)])


def test_zeek_templates_bound_flattened_and_keyword_fields():
    text = SETUP.read_text(encoding="utf-8")
    for name in ("zeek-events", "zeek-proxy-events"):
        props = _heredoc_json(text, f"_index_template/{name}")["template"]["mappings"]["properties"]
        assert props["zeek"]["type"] == "flattened"
        assert props["zeek"]["ignore_above"] == 32000, name
        keywords = {
            k: v for k, v in props["zeek_kw"]["properties"].items() if v.get("type") == "keyword"
        }
        assert keywords, name
        for field, spec in keywords.items():
            assert spec.get("ignore_above"), f"{name}: zeek_kw.{field} has no ignore_above"


def test_daily_snapshot_policy_includes_data_streams():
    text = SETUP.read_text(encoding="utf-8")
    policy = _heredoc_json(text, "_slm/policy/honeypot-daily")
    assert policy["repository"] == "honeypot-fs"
    assert policy["config"]["indices"] == ["*"]
    assert policy["config"]["expand_wildcards"] == "all"
    assert "-.*" not in json.dumps(policy)
    assert re.search(r"min_count\": 3", json.dumps(policy["retention"]))
