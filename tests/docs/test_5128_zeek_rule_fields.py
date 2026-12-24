#!/usr/bin/env python3
"""#5128: the Sigma rules search copies of Zeek's fields, because `zeek` is one
flattened field. Every copied field needs its mapping in the templates and in
the existing indices before the pipeline writes it: a dynamic mapping would
make it text."""

import json
import re
from pathlib import Path

SETUP = Path(__file__).resolve().parents[2] / "arcane/home/honeypot-init/analysis/elasticsearch-setup.sh"  # fmt: skip
TEXT = SETUP.read_text(encoding="utf-8")


def heredoc(marker):
    start = TEXT.index("<<'JSON'\n", TEXT.index(marker)) + len("<<'JSON'\n")
    return json.loads(TEXT[start : TEXT.index("\nJSON\n", start)])


COPIES = json.loads(re.search(r"^zeek_copy_properties='(.*)'$", TEXT, re.M)[1])["zeek_kw"]["properties"]  # fmt: skip
SCRIPT = heredoc("_ingest/pipeline/apiary-zeek-fields")["processors"][0]["script"]


def test_every_copied_field_is_mapped():
    for name in ("zeek-events", "zeek-proxy-events"):
        template = heredoc(f"_index_template/{name}")
        assert "apiary-zeek-fields-v1" in template["composed_of"], name
        own = template["template"]["mappings"]["properties"]["zeek_kw"]["properties"]
        mapped = (set(own) | set(COPIES)) - {"schema", "src_ip"}
        assert set(SCRIPT["params"]["fields"]) == mapped, name


def test_the_copies_can_be_searched_with_a_pattern_and_never_reject_an_event():
    for field in ("uri", "host", "user_agent", "referrer", "query", "answers", "name", "path"):
        assert COPIES[field]["type"] == "wildcard", field
    for field, spec in COPIES.items():
        assert field in ("schema", "src_ip") or spec["ignore_above"] <= 32000, field
    assert COPIES["src_ip"] == {"type": "ip", "ignore_malformed": True}


def test_the_mapping_comes_before_the_first_write():
    order = [
        '_component_template/apiary-zeek-fields-v1"',
        "zeek-v1-*,zeek-proxy-v1-*/_mapping?",
        '-X PUT "$es_url/_ingest/pipeline/apiary-zeek-fields"',
        '-X PUT "$es_url/_ingest/pipeline/geoip-honeypot"',
        "_index_template/zeek-events",
    ]
    places = [TEXT.index(o) for o in order]
    assert places == sorted(places)


def test_the_default_pipeline_calls_the_copy_step():
    start = TEXT.index("geoip_pipeline_body=")
    body = TEXT[start : TEXT.index("\nJSON\n", start)]
    assert '"name": "apiary-zeek-fields"' in body
    assert SCRIPT["params"]["schema"] >= 2
