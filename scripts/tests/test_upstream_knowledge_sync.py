"""scripts/upstream-knowledge-sync.py (#4076, #4339): the parsers that turn the
official upstream lists into the knowledge rows the ingest pipeline validates
against, and the versioned layout every fetch writes."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("uks", ROOT / "scripts" / "upstream-knowledge-sync.py")
uks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(uks)


def ref(eid: str, source: str = "mitre-attack") -> list[dict]:
    return [{"source_name": source, "external_id": eid, "url": "https://attack.mitre.org/"}]


BUNDLE = {
    "type": "bundle",
    "objects": [
        {"type": "x-mitre-matrix", "id": "x-mitre-matrix--1", "tactic_refs": ["x-mitre-tactic--recon", "x-mitre-tactic--exec"]},
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--exec", "name": "Execution", "x_mitre_shortname": "execution", "external_references": ref("TA0002")},
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--recon", "name": "Reconnaissance", "x_mitre_shortname": "reconnaissance", "external_references": ref("TA0043")},
        {"type": "attack-pattern", "id": "attack-pattern--1", "name": "Command and Scripting Interpreter", "external_references": ref("T1059"),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]},
        {"type": "attack-pattern", "id": "attack-pattern--2", "name": "Unix Shell", "x_mitre_is_subtechnique": True, "external_references": ref("T1059.004"),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]},
        {"type": "attack-pattern", "id": "attack-pattern--3", "name": "PowerShell (old id)", "revoked": True, "external_references": ref("T1086"),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]},
        {"type": "attack-pattern", "id": "attack-pattern--4", "name": "Active Scanning", "external_references": ref("T1595"),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "reconnaissance"}]},
        {"type": "attack-pattern", "id": "attack-pattern--5", "name": "no ATT&CK id", "external_references": ref("CAPEC-1", "capec")},
    ],
}


def test_tactics_carry_the_matrix_order_and_techniques_their_tactics():
    tactics, techniques = uks.parse_attack_bundle(BUNDLE, "enterprise-attack")
    order = {t["id"]: t["order"] for t in tactics}
    assert order == {"TA0043": 0, "TA0002": 1}
    by_id = {t["id"]: t for t in techniques}
    assert set(by_id) == {"T1059", "T1059.004", "T1086", "T1595"}, "an object without an ATT&CK id is not a technique"
    assert by_id["T1059"]["tactic_ids"] == ["TA0002"]
    assert by_id["T1086"]["revoked"] is True, "revoked ids are kept flagged, so a lookup can refuse them"


def test_sub_techniques_are_named_with_their_parent():
    compact = uks.merge_attack([uks.parse_attack_bundle(BUNDLE, "enterprise-attack")])
    sub = compact["techniques"]["T1059.004"]
    assert sub["name"] == "Command and Scripting Interpreter: Unix Shell"
    assert sub["own_name"] == "Unix Shell"
    assert sub["parent"] == "T1059"
    docs = dict(uks.attack_docs(compact, "20.1"))
    assert docs["technique:T1086"]["current"] is False
    assert docs["technique:T1059"]["current"] is True
    assert docs["tactic:TA0002"]["attack_version"] == "20.1"


def cve_record(cid: str, state: str = "PUBLISHED") -> dict:
    return {
        "cveMetadata": {"cveId": cid, "state": state, "datePublished": "2021-12-10T00:00:00Z"},
        "containers": {"cna": {"title": "Log4Shell", "descriptions": [{"lang": "en", "value": "JNDI lookup RCE"}]}},
    }


def test_a_cvelist_release_zip_yields_every_record_with_its_state():
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("cves/2021/44xxx/CVE-2021-44228.json", json.dumps(cve_record("CVE-2021-44228")))
        z.writestr("cves/2099/0xxx/CVE-2099-0001.json", json.dumps(cve_record("CVE-2099-0001", "REJECTED")))
        z.writestr("cves/delta.json", "{}")
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as z:
        z.writestr("cves.zip", inner.getvalue())
    with zipfile.ZipFile(outer) as z:
        rows = sorted(uks.iter_cvelist_zip(z), key=lambda r: r["id"])
    assert [(r["id"], r["state"]) for r in rows] == [("CVE-2021-44228", "PUBLISHED"), ("CVE-2099-0001", "REJECTED")]
    assert rows[0]["title"] == "Log4Shell" and rows[0]["description"] == "JNDI lookup RCE"
    assert uks.cve_record_row({"cveMetadata": {"cveId": "not-a-cve"}}) is None


def test_kev_and_nvd_rows():
    kev = uks.kev_rows({"vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"}]})
    assert kev["CVE-2021-44228"]["kev"] and kev["CVE-2021-44228"]["kev_ransomware"]
    payload = {"vulnerabilities": [{"cve": {"metrics": {
        "cvssMetricV31": [{"type": "Secondary", "source": "x", "cvssData": {"baseScore": 9.0, "baseSeverity": "CRITICAL", "vectorString": "v2"}},
                          {"type": "Primary", "source": "nvd@nist.gov", "cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N"}}],
        "cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 9.3}}]}}}]}
    row = uks.nvd_cvss(payload)
    assert row["cvss_version"] == "3.1" and row["cvss_score"] == 10.0 and row["cvss_source"] == "nvd@nist.gov"
    assert uks.nvd_cvss({"vulnerabilities": []}) is None


def test_cve_docs_join_kev_and_cvss(tmp_path):
    import gzip
    path = tmp_path / "cve-index.jsonl.gz"
    with gzip.open(path, "wt") as f:
        f.write(json.dumps({"id": "CVE-2021-44228", "state": "PUBLISHED", "title": "", "description": "", "published": "", "updated": ""}) + "\n")
        f.write(json.dumps({"id": "CVE-2099-0001", "state": "REJECTED", "title": "", "description": "", "published": "", "updated": ""}) + "\n")
    docs = dict(uks.cve_docs(str(path), "cve_2026-12-04_0900Z", {"CVE-2021-44228": {"kev": True}}, "2026.12.03", {"CVE-2021-44228": {"cvss_score": 10.0}}, "2026-12-04"))
    assert docs["CVE-2021-44228"]["valid"] and docs["CVE-2021-44228"]["kev"] and docs["CVE-2021-44228"]["cvss_score"] == 10.0
    assert docs["CVE-2099-0001"]["valid"] is False, "a rejected record never validates an id"
    assert docs["CVE-2099-0001"]["kev"] is False


def test_current_moves_only_by_atomic_symlink(tmp_path):
    sdir = tmp_path / "upstream" / "mitre-attack"
    (sdir / "20.0").mkdir(parents=True)
    (sdir / "20.1").mkdir()
    uks.switch_current(str(sdir), "20.0")
    uks.switch_current(str(sdir), "20.1")
    assert os.readlink(sdir / "current") == "20.1"
    assert uks.current_dir(str(tmp_path), "mitre-attack").endswith("20.1")
    assert uks.current_dir(str(tmp_path), "nvd") is None


def test_only_allowed_upstreams_are_fetched():
    import pytest
    assert uks.checked_url("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v20.1/x.json")
    for bad in ("http://raw.githubusercontent.com/x", "https://example.com/x", "file:///etc/passwd", "https://169.254.169.254/latest"):
        with pytest.raises(ValueError):
            uks.checked_url(bad)


def test_a_current_link_outside_its_source_is_refused(tmp_path):
    import pytest
    sdir = tmp_path / "upstream" / "cvelistV5"
    sdir.mkdir(parents=True)
    (sdir / "current").symlink_to("/etc")
    with pytest.raises(ValueError):
        uks.current_dir(str(tmp_path), "cvelistV5")


def test_a_missing_knowledge_index_stops_the_load():
    import pytest, urllib.error

    class FakeEs:
        def req(self, method, path, body=None, **kw):
            raise urllib.error.HTTPError(path, 404, "missing", {}, None)

    with pytest.raises(RuntimeError, match="elasticsearch-setup"):
        uks.require_indices(FakeEs())
