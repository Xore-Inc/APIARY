#!/usr/bin/env python3
"""Regression test for #3921: every VPS Zeek record is indexed once.

The zeek-logs input reads sshfs-mounted files. sshfs changes inode numbers,
so an hourly rotation copy is read again as a new file and each record ships
twice. Filebeat cannot tell the copies apart by file identity (#2708 showed
fingerprint identity collapses rotations with a shared header), so the fix is
at the record: a deterministic _id computed from the parsed zeek object, and
an index chosen from the record's own time so copies land in one index.

This test pins those pieces of arcane/home/honeypot-elk/analysis/filebeat.yml
so an edit cannot quietly drop them. The behaviour itself was proven against
a live Filebeat 9.5.7 on a test index prefix (three live lines, one rotated
copy, one new line, one malformed line): one document per record.
"""
import pathlib
import re

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
FILEBEAT_YML = (
    REPO_ROOT / "arcane" / "home" / "honeypot-elk" / "analysis" / "filebeat.yml"
)


@pytest.fixture(scope="module")
def text() -> str:
    return FILEBEAT_YML.read_text(encoding="utf-8")


def test_zeek_documents_take_a_content_derived_id(text):
    # The id comes from the fingerprint processor into @metadata, and the
    # output names it as the document id.
    assert re.search(
        r"- fingerprint:\s*\n\s*when\.equals:\s*\n\s*logset: \"zeek\"\s*\n"
        r"\s*fields: \[\"zeek_record_key\"\]\s*\n"
        r"\s*ignore_missing: true\s*\n"
        r"\s*target_field: \"@metadata\._id\"",
        text,
    ), "the zeek fingerprint processor must write @metadata._id from zeek_record_key"
    assert 'document_id: "%{[@metadata._id]}"' in text


def test_record_key_is_serialised_with_sorted_keys(text):
    # Go maps reach the script in no fixed order; without sorting, two copies
    # of one record get different keys (found live while building this fix).
    assert "Object.keys(v).sort()" in text
    assert 'event.Get("zeek_log") + "|" + canon(z)' in text


def test_zeek_routing_uses_the_record_time(text):
    # Copies read after midnight must still land in the record's own index,
    # so the conn and monthly families are routed from @metadata, not +yyyy.
    assert 'index: "zeek-v1-conn-%{[@metadata.zeek_day]}"' in text
    assert 'index: "zeek-v1-%{[zeek_log]}-%{[@metadata.zeek_month]}.01"' in text


def test_zeek_proxy_routing_is_unchanged(text):
    # zeek-proxy shows no duplicates (local files), so it keeps read-time routing.
    assert 'index: "zeek-proxy-v1-%{[zeek_log]}-%{+yyyy.MM}.01"' in text
