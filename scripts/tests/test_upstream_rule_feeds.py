"""scripts/upstream-rule-feeds.py + sigma_feeds.py (#4339): the YARA splitter
and annotator, duplicate handling against YARA-Forge, atomic activation and
rollback, safe archive extraction, the Sigma target mapping and the freshness
status rows. The compile and false-positive steps need the scanner image's
yara and run in its container; they are exercised live, not here."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("urf", ROOT / "scripts" / "upstream-rule-feeds.py")
urf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(urf)
import sigma_feeds  # noqa: E402

SOURCE = r"""
import "pe"
// rule Commented_Out { condition: true }
/*
rule Also_Commented { condition: true }
*/
private rule Helper { condition: uint16(0) == 0x5a4d }
rule With_Meta : tag1 tag2 {
    meta:
        author = "Someone"
        description = "has a \"quoted\" word and a brace {"
    strings:
        $a = "rule fake {" ascii
        $b = { 4D 5A [2-4] ( 90 | 91 ) }
        $c = /ab\/c{2,3}/ nocase
    condition:
        Helper and any of them and filesize / 2 > 10
}
rule No_Meta { strings: $x = "}" condition: $x }
"""


def test_split_rules_skips_comments_and_respects_strings_regex_hex():
    imports, rules = urf.split_rules(SOURCE)
    assert imports == ["pe"]
    assert [r["name"] for r in rules] == ["Helper", "With_Meta", "No_Meta"]
    assert rules[0]["modifiers"] == ["private"]
    assert rules[1]["meta"]["author"] == "Someone"
    assert rules[1]["text"].rstrip().endswith("}") and "filesize / 2" in rules[1]["text"]
    assert rules[2]["text"].endswith("$x }")


def test_meta_is_added_without_touching_existing_keys():
    _, rules = urf.split_rules(SOURCE)
    annotated = urf.with_meta(
        rules[1]["text"],
        {"author": "other", "apiary_source": "elastic", "apiary_license": "Elastic License 2.0"},
    )
    meta = urf.parse_meta(annotated)
    assert meta["author"] == "Someone" and meta["apiary_source"] == "elastic"
    bare = urf.with_meta(rules[2]["text"], {"apiary_source": "reversinglabs"})
    assert urf.parse_meta(bare)["apiary_source"] == "reversinglabs"
    _, again = urf.split_rules(bare)
    assert again[0]["name"] == "No_Meta", "an annotated rule still splits"


def test_logic_hash_ignores_name_and_meta():
    a = 'rule A { meta: x = "1" strings: $s = "abc" condition: $s }'
    b = 'rule B {\n meta:\n  y = "2"\n strings:\n  $s = "abc"\n condition:\n  $s\n}'
    assert urf.logic_hash(a) == urf.logic_hash(b)
    assert urf.logic_hash(a) != urf.logic_hash('rule C { strings: $s = "abd" condition: $s }')


def test_direct_sources_defer_to_yara_forge():
    forge = urf.forge_index(
        "rule SIGNATURE_BASE_Wannacry_Ransomware { condition: true }\n",
        "- rule: SIGNATURE_BASE_Broken_Rule\n  id: E1\n  level: 4\n",
    )
    assert "shipped by yara-forge" in urf.forge_covers(
        forge, "SIGNATURE_BASE_", "WannaCry_Ransomware"
    )
    assert "level 4" in urf.forge_covers(forge, "SIGNATURE_BASE_", "Broken_Rule")
    assert urf.forge_covers(forge, "SIGNATURE_BASE_", "Brand_New_Rule") is None


def test_activation_is_atomic_and_rolls_back(tmp_path):
    root = str(tmp_path)
    for v in ("20261201T0000Z-a", "20261202T0000Z-b"):
        d = tmp_path / "yara" / "releases" / v
        d.mkdir(parents=True)
        (d / "rules.yarc").write_bytes(b"x")
        (d / "manifest.json").write_text(json.dumps({"version": v, "active_total": 10}))
    urf.activate(root, "yara", "20261201T0000Z-a")
    urf.activate(root, "yara", "20261202T0000Z-b")
    assert os.readlink(tmp_path / "yara" / "current") == "releases/20261202T0000Z-b"
    assert os.readlink(tmp_path / "yara" / "previous") == "releases/20261201T0000Z-a"
    assert urf.rollback(root, "yara") == "releases/20261201T0000Z-a"
    assert os.readlink(tmp_path / "yara" / "previous") == "releases/20261202T0000Z-b"
    with pytest.raises(ValueError):
        urf.activate(root, "yara", "../../etc")


def test_a_release_without_compiled_rules_is_never_activated(tmp_path):
    d = tmp_path / "yara" / "releases" / "v1"
    d.mkdir(parents=True)
    (d / "manifest.json").write_text("{}")
    with pytest.raises(RuntimeError):
        urf.activate(str(tmp_path), "yara", "v1")


def test_archive_extraction_keeps_only_rule_files_inside_the_tree(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:

        def add(name, data=b"rule x { condition: true }", kind=tarfile.REGTYPE):
            info = tarfile.TarInfo(name)
            info.size, info.type = len(data), kind
            tf.addfile(info, io.BytesIO(data))

        add("repo-abc/yara/apt/a.yar")
        add("repo-abc/yara/../../escape.yar")
        add("repo-abc/other/b.yar")
        add("repo-abc/LICENSE", b"MIT")
        link = tarfile.TarInfo("repo-abc/yara/link.yar")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tf.addfile(link)
    got = urf.safe_extract_rules(str(tmp_path), buf.getvalue(), str(tmp_path / "v"), "yara")
    assert got == ["yara/apt/a.yar"]
    assert (tmp_path / "v" / "rules" / "apt__a.yar").exists() and (
        tmp_path / "v" / "LICENSE"
    ).read_text() == "MIT"
    assert not (tmp_path / "escape.yar").exists()


def test_only_allowed_hosts_are_fetched():
    assert urf.checked_url(
        "https://codeload.github.com/elastic/protections-artifacts/tar.gz/" + "a" * 40
    )
    for bad in ("http://github.com/x", "https://example.org/x", "https://169.254.169.254/"):
        with pytest.raises(ValueError):
            urf.checked_url(bad)


def test_status_rows_keep_the_last_good_sync(tmp_path):
    ok = urf.write_status(
        str(tmp_path), "yara-forge", "ok", "20261129", stale_after_hours=36, schedule="daily"
    )
    bad = urf.write_status(
        str(tmp_path),
        "yara-forge",
        "failed",
        error="digest mismatch",
        stale_after_hours=36,
        schedule="daily",
    )
    assert (
        bad["synced_at"] == ok["synced_at"]
        and bad["version"] == "20261129"
        and bad["last_error"] == "digest mismatch"
    )


def test_sigma_targets_follow_the_collected_log_sources():
    assert [t["name"] for t in sigma_feeds.targets_for({"category": "webserver"})] == [
        "zeek-http",
        "traefik",
    ]
    assert [t["name"] for t in sigma_feeds.targets_for({"category": "proxy"})] == ["zeek-http"]
    assert (
        sigma_feeds.targets_for({"product": "zeek", "service": "smb_files"})[0]["prefix"] == "zeek."
    )
    assert sigma_feeds.targets_for({"product": "linux", "category": "process_creation"})[0][
        "fields"
    ] == {"CommandLine": "process.command_line"}
    assert sigma_feeds.targets_for({"product": "windows", "category": "process_creation"}) == []
    assert sigma_feeds.attack_ids(["attack.t1190", "attack.initial-access", "cve.2021-44228"]) == [
        "T1190"
    ]


def test_detection_documents_are_idempotent_per_rule_and_event():
    q = {
        "rule": {"id": "r1", "title": "t", "attack": ["T1190"]},
        "target": "zeek-http",
        "query": "zeek.uri:*x*",
    }
    hit = {
        "_index": "zeek-v1-http-2026.12.04",
        "_id": "e1",
        "_source": {
            "@timestamp": "2026-12-04T10:00:00Z",
            "zeek": {"uri": "/x", "id.orig_h": "1.2.3.4"},
            "source": {"ip": "1.2.3.4"},
            "session": {"id": "fabc"},
        },
    }
    a, doc = sigma_feeds.detection_doc(q, hit, "rel")
    b, _ = sigma_feeds.detection_doc(q, hit, "rel2")
    assert a == b, "a re-run over an overlapping window overwrites, never duplicates"
    assert (
        doc["session"]["id"] == "fabc"
        and doc["excerpt"]["zeek.uri"] == "/x"
        and doc["threat"]["technique"]["id"] == ["T1190"]
    )
    assert sigma_feeds._get({"zeek": {"id.orig_h": "1.2.3.4"}}, "zeek.id.orig_h") == "1.2.3.4"


def test_sigma_conversion_and_evaluation_when_pysigma_is_installed():
    pytest.importorskip("sigma")
    from sigma.collection import SigmaCollection

    rule = SigmaCollection.from_yaml("""
title: Test UA
id: 11111111-2222-3333-4444-555555555555
logsource: {category: webserver}
detection:
  sel:
    cs-user-agent|contains: 'sqlmap'
  condition: sel
level: high
""").rules[0]
    from sigma.backends.elasticsearch import LuceneBackend

    q = LuceneBackend(
        processing_pipeline=sigma_feeds.pipeline_for(
            sigma_feeds.targets_for({"category": "webserver"})[0]
        )
    ).convert_rule(rule)
    assert "zeek.user_agent" in q[0]
    assert sigma_feeds.rule_fires(
        rule, [{"cs-user-agent": "x SQLMap/1.7"}, {"cs-user-agent": "curl"}]
    ) == [0]
