"""#4042: a hardlink alias of an already-scanned capture costs a stat, not a yara run,
and two aliases of one new capture are scanned once."""

import importlib.util
import os
import pathlib
import types

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCANNER = ROOT / "arcane/home/honeypot-payload-analysis/analysis/yara/scanner.py"
MD5 = "d41d8cd98f00b204e9800998ecf8427e"
SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
OTHER_MD5 = "0cc175b9c0f1b6a831c399e269772661"
OTHER_SHA = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"


def load(tmp_path):
    spec = importlib.util.spec_from_file_location("yscanner", SCANNER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ROOTS = [tmp_path / "payloads" / "dionaea"]
    mod.RESULTS = tmp_path / "results.json"
    mod.ROOTS[0].mkdir(parents=True)
    (tmp_path / "rules.yar").write_text("rule x { condition: false }\n")
    mod.BAKED_RULES = tmp_path / "rules.yar"
    return mod


def rules():
    return types.SimpleNamespace(version="v1", mode="baked", detail=lambda k: {})


def test_alias_of_cached_capture_is_not_rescanned(tmp_path, monkeypatch):
    mod = load(tmp_path)
    original = mod.ROOTS[0] / MD5
    original.write_bytes(b"sample one")
    first_calls = []

    def fake_batch(_rules, paths):
        first_calls.extend(p.name for p in paths)
        return {}, {}, ""

    monkeypatch.setattr(mod, "scan_batch", fake_batch)
    mod.write_report(mod.scan_all(rules()))
    assert first_calls == [MD5]

    os.link(original, mod.ROOTS[0] / SHA)  # the re-key adds a SHA-256 name
    second_calls = []
    monkeypatch.setattr(
        mod,
        "scan_batch",
        lambda _r, paths: (second_calls.extend(p.name for p in paths), ({}, {}, ""))[1],
    )
    report = mod.scan_all(rules())
    assert second_calls == [], "the alias must reuse the cached result"
    assert set(report["samples"]) == {MD5, SHA}
    assert report["samples"][SHA]["scanned_at"] == report["samples"][MD5]["scanned_at"]


def test_two_new_aliases_of_one_capture_scan_once(tmp_path, monkeypatch):
    mod = load(tmp_path)
    original = mod.ROOTS[0] / OTHER_MD5
    original.write_bytes(b"sample two")
    os.link(original, mod.ROOTS[0] / OTHER_SHA)
    calls = []
    monkeypatch.setattr(
        mod, "scan_batch", lambda _r, paths: (calls.extend(p.name for p in paths), ({}, {}, ""))[1]
    )
    report = mod.scan_all(rules())
    assert len(calls) == 1
    assert set(report["samples"]) == {OTHER_MD5, OTHER_SHA}


def test_changed_file_is_rescanned(tmp_path, monkeypatch):
    mod = load(tmp_path)
    path = mod.ROOTS[0] / MD5
    path.write_bytes(b"v1")
    monkeypatch.setattr(mod, "scan_batch", lambda _r, paths: ({}, {}, ""))
    mod.write_report(mod.scan_all(rules()))
    path.write_bytes(b"version two, longer")
    calls = []
    monkeypatch.setattr(
        mod, "scan_batch", lambda _r, paths: (calls.extend(p.name for p in paths), ({}, {}, ""))[1]
    )
    mod.scan_all(rules())
    assert calls == [MD5]


def test_intermediate_reports_keep_every_known_name(tmp_path, monkeypatch):
    """#4882: new rules make every sample due. Until a file is rescanned, all its
    names keep their previous result in the reports written meanwhile."""
    mod = load(tmp_path)
    names = set()
    for i in range(250):
        original = mod.ROOTS[0] / f"{i:032x}"
        original.write_bytes(f"sample {i}".encode())
        os.link(original, mod.ROOTS[0] / f"{i:064x}")
        names |= {f"{i:032x}", f"{i:064x}"}
    monkeypatch.setattr(mod, "scan_batch", lambda _r, paths: ({}, {}, ""))
    mod.write_report(mod.scan_all(rules()))

    gone = mod.ROOTS[0] / f"{249:064x}"
    gone.unlink()  # a deleted capture is not carried along
    names.discard(gone.name)
    reports = []
    monkeypatch.setattr(mod, "write_report", reports.append)
    new_rules = rules()
    new_rules.version = "v2"
    final = mod.scan_all(new_rules)
    assert len(reports) == 2
    for report in [*reports, final]:
        assert set(report["samples"]) == names
    assert {s["rules_version"] for s in reports[0]["samples"].values()} == {"v1", "v2"}
    assert {s["rules_version"] for s in final["samples"].values()} == {"v2"}
