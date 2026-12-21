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
spec = importlib.util.spec_from_file_location(
    "uks", ROOT / "scripts" / "upstream-knowledge-sync.py"
)
uks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(uks)


def ref(eid: str, source: str = "mitre-attack") -> list[dict]:
    return [{"source_name": source, "external_id": eid, "url": "https://attack.mitre.org/"}]


BUNDLE = {
    "type": "bundle",
    "objects": [
        {
            "type": "x-mitre-matrix",
            "id": "x-mitre-matrix--1",
            "tactic_refs": ["x-mitre-tactic--recon", "x-mitre-tactic--exec"],
        },
        {
            "type": "x-mitre-tactic",
            "id": "x-mitre-tactic--exec",
            "name": "Execution",
            "x_mitre_shortname": "execution",
            "external_references": ref("TA0002"),
        },
        {
            "type": "x-mitre-tactic",
            "id": "x-mitre-tactic--recon",
            "name": "Reconnaissance",
            "x_mitre_shortname": "reconnaissance",
            "external_references": ref("TA0043"),
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--1",
            "name": "Command and Scripting Interpreter",
            "external_references": ref("T1059"),
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--2",
            "name": "Unix Shell",
            "x_mitre_is_subtechnique": True,
            "external_references": ref("T1059.004"),
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--3",
            "name": "PowerShell (old id)",
            "revoked": True,
            "external_references": ref("T1086"),
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--4",
            "name": "Active Scanning",
            "external_references": ref("T1595"),
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "reconnaissance"}
            ],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--5",
            "name": "no ATT&CK id",
            "external_references": ref("CAPEC-1", "capec"),
        },
    ],
}


def test_tactics_carry_the_matrix_order_and_techniques_their_tactics():
    tactics, techniques = uks.parse_attack_bundle(BUNDLE, "enterprise-attack")
    order = {t["id"]: t["order"] for t in tactics}
    assert order == {"TA0043": 0, "TA0002": 1}
    by_id = {t["id"]: t for t in techniques}
    assert set(by_id) == {"T1059", "T1059.004", "T1086", "T1595"}, (
        "an object without an ATT&CK id is not a technique"
    )
    assert by_id["T1059"]["tactic_ids"] == ["TA0002"]
    assert by_id["T1086"]["revoked"] is True, (
        "revoked ids are kept flagged, so a lookup can refuse them"
    )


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
        "containers": {
            "cna": {
                "title": "Log4Shell",
                "descriptions": [{"lang": "en", "value": "JNDI lookup RCE"}],
            }
        },
    }


def test_a_cvelist_release_zip_yields_every_record_with_its_state():
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("cves/2021/44xxx/CVE-2021-44228.json", json.dumps(cve_record("CVE-2021-44228")))
        z.writestr(
            "cves/2099/0xxx/CVE-2099-0001.json", json.dumps(cve_record("CVE-2099-0001", "REJECTED"))
        )
        z.writestr("cves/delta.json", "{}")
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as z:
        z.writestr("cves.zip", inner.getvalue())
    with zipfile.ZipFile(outer) as z:
        rows = sorted(uks.iter_cvelist_zip(z), key=lambda r: r["id"])
    assert [(r["id"], r["state"]) for r in rows] == [
        ("CVE-2021-44228", "PUBLISHED"),
        ("CVE-2099-0001", "REJECTED"),
    ]
    assert rows[0]["title"] == "Log4Shell" and rows[0]["description"] == "JNDI lookup RCE"
    assert uks.cve_record_row({"cveMetadata": {"cveId": "not-a-cve"}}) is None


def test_kev_and_nvd_rows():
    kev = uks.kev_rows(
        {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2021-44228",
                    "dateAdded": "2021-12-10",
                    "knownRansomwareCampaignUse": "Known",
                }
            ]
        }
    )
    assert kev["CVE-2021-44228"]["kev"] and kev["CVE-2021-44228"]["kev_ransomware"]
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Secondary",
                                "source": "x",
                                "cvssData": {
                                    "baseScore": 9.0,
                                    "baseSeverity": "CRITICAL",
                                    "vectorString": "v2",
                                },
                            },
                            {
                                "type": "Primary",
                                "source": "nvd@nist.gov",
                                "cvssData": {
                                    "baseScore": 10.0,
                                    "baseSeverity": "CRITICAL",
                                    "vectorString": "CVSS:3.1/AV:N",
                                },
                            },
                        ],
                        "cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 9.3}}],
                    }
                }
            }
        ]
    }
    row = uks.nvd_cvss(payload)
    assert (
        row["cvss_version"] == "3.1"
        and row["cvss_score"] == 10.0
        and row["cvss_source"] == "nvd@nist.gov"
    )
    assert uks.nvd_cvss({"vulnerabilities": []}) is None


def test_cve_docs_join_kev_and_cvss(tmp_path):
    import gzip

    path = tmp_path / "cve-index.jsonl.gz"
    with gzip.open(path, "wt") as f:
        f.write(
            json.dumps(
                {
                    "id": "CVE-2021-44228",
                    "state": "PUBLISHED",
                    "title": "",
                    "description": "",
                    "published": "",
                    "updated": "",
                }
            )
            + "\n"
        )
        f.write(
            json.dumps(
                {
                    "id": "CVE-2099-0001",
                    "state": "REJECTED",
                    "title": "",
                    "description": "",
                    "published": "",
                    "updated": "",
                }
            )
            + "\n"
        )
    docs = dict(
        uks.cve_docs(
            str(path),
            "cve_2026-12-04_0900Z",
            {"CVE-2021-44228": {"kev": True}},
            "2026.12.03",
            {"CVE-2021-44228": {"cvss_score": 10.0}},
            "2026-12-04",
        )
    )
    assert (
        docs["CVE-2021-44228"]["valid"]
        and docs["CVE-2021-44228"]["kev"]
        and docs["CVE-2021-44228"]["cvss_score"] == 10.0
    )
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

    assert uks.checked_url(
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v20.1/x.json"
    )
    for bad in (
        "http://raw.githubusercontent.com/x",
        "https://example.com/x",
        "file:///etc/passwd",
        "https://169.254.169.254/latest",
    ):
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
    import urllib.error

    import pytest

    class FakeEs:
        def req(self, method, path, body=None, **kw):
            raise urllib.error.HTTPError(path, 404, "missing", {}, None)

    with pytest.raises(RuntimeError, match="elasticsearch-setup"):
        uks.require_indices(FakeEs())


# --- #4339: EPSS, abuse.ch, release digests, freshness status ---


def test_epss_csv_is_parsed_with_its_model_header():
    import pytest

    text = "#model_version:v2025.03.14,score_date:2026-12-04T12:55:00Z\ncve,epss,percentile\nCVE-2021-44228,0.94358,0.99986\nnot-a-cve,0.1,0.2\n"
    header, scores = uks.parse_epss(text)
    assert header["model_version"] == "v2025.03.14" and header["score_date"].startswith(
        "2026-12-04"
    )
    assert scores == {"CVE-2021-44228": (0.94358, 0.99986)}
    with pytest.raises(ValueError):
        uks.parse_epss("cve,epss,percentile\nCVE-2021-44228,1.5,0.2\n")
    with pytest.raises(ValueError):
        uks.parse_epss("id,score\n")


def test_cve_docs_carry_epss(tmp_path):
    import gzip

    path = tmp_path / "cve-index.jsonl.gz"
    with gzip.open(path, "wt") as f:
        f.write(
            json.dumps(
                {
                    "id": "CVE-2021-44228",
                    "state": "PUBLISHED",
                    "title": "",
                    "description": "",
                    "published": "",
                    "updated": "",
                }
            )
            + "\n"
        )
    docs = dict(
        uks.cve_docs(str(path), "v", {}, "", {}, "", {"CVE-2021-44228": (0.9, 0.99)}, "2026-12-04")
    )
    assert (
        docs["CVE-2021-44228"]["epss_score"] == 0.9
        and docs["CVE-2021-44228"]["epss_percentile"] == 0.99
    )
    assert docs["CVE-2021-44228"]["epss_version"] == "2026-12-04"


def test_abusech_exports_parse_to_iocs():
    urlhaus = '# comment\n"3412","2026-12-04 10:00:00","http://1.2.3.4/mozi.m","online","2026-12-04","malware_download","elf,Mozi","https://urlhaus.abuse.ch/url/3412/","r"\n'
    rows = uks.parse_urlhaus(urlhaus)
    assert (
        rows[0]["type"] == "url"
        and rows[0]["value"] == "http://1.2.3.4/mozi.m"
        and rows[0]["tags"] == ["elf", "Mozi"]
    )
    tf = '"2026-12-04 09:00:00", "1", "5.6.7.8:443", "ip:port", "botnet_cc", "win.cobalt", "", "Cobalt Strike", "", "75", "", "cs", "0", "r"\n'
    rows = uks.parse_threatfox(tf)
    assert (
        rows[0]["type"] == "ip:port"
        and rows[0]["malware"] == "Cobalt Strike"
        and rows[0]["confidence"] == 75
    )
    sha = "ca076102fad87da50fd422d479fd2c8f0ed5ec8466b6d4282a36c99b236b7354"
    mb = f'"2026-12-04 08:00:00", "{sha.upper()}", "m", "s", "r", "x.exe", "exe", "application/x-dosexec", "WannaCry", "", "", "", "", ""\n'
    rows = uks.parse_malwarebazaar(mb)
    assert rows[0]["value"] == sha and rows[0]["malware"] == "WannaCry"


def test_a_missing_abusech_key_disables_the_source_instead_of_failing(tmp_path):
    rc = uks.main(
        [
            "fetch",
            "--root",
            str(tmp_path),
            "--sources",
            "urlhaus",
            "--abusech-key-file",
            str(tmp_path / "none"),
        ]
    )
    assert rc == 0
    st = json.loads((tmp_path / "status" / "urlhaus.json").read_text())
    assert st["status"] == "disabled" and "Auth-Key" in st["last_error"] and "synced_at" not in st


def test_status_moves_synced_at_only_on_success(tmp_path):
    ok = uks.write_status(str(tmp_path), "cisa-kev", "ok", "2026.12.04")
    bad = uks.write_status(str(tmp_path), "cisa-kev", "failed", error="HTTP 503")
    assert bad["synced_at"] == ok["synced_at"] and bad["version"] == "2026.12.04"
    assert (
        bad["status"] == "failed"
        and bad["last_error"] == "HTTP 503"
        and bad["stale_after_hours"] == 36
    )


def test_upstream_names_and_paths_are_confined(tmp_path):
    import pytest

    for bad in ("../etc", "a/b", "", ".hidden", "x" * 200):
        with pytest.raises(ValueError):
            uks.safe_name(bad)
    assert uks.safe_name("cve_2026-12-04_0900Z") == "cve_2026-12-04_0900Z"
    with pytest.raises(ValueError):
        uks.confined_open(str(tmp_path), "/etc/hostname")


def test_release_digest_is_read_from_the_asset():
    assert uks.asset_digest({"digest": "sha256:" + "a" * 64}) == "a" * 64
    assert uks.asset_digest({"digest": "md5:abc"}) is None and uks.asset_digest({}) is None


def test_elasticsearch_is_only_reached_over_https_on_the_client_network():
    import pytest

    assert uks.checked_es_url("https://elasticsearch:9200/") == "https://elasticsearch:9200"
    for bad in (
        "http://elasticsearch:9200",
        "https://10.8.0.2:9200",
        "https://" + "user:secret" + "@elasticsearch:9200",
    ):
        with pytest.raises(ValueError):
            uks.checked_es_url(bad)


def test_meta_doc_has_the_freshness_fields():
    doc = uks.meta_doc(
        {"source": "epss", "version": "2026-12-04", "retrieved_at": "2026-12-04T13:00:00Z"},
        {"status": "ok", "synced_at": "2026-12-04T13:00:01Z", "schedule": "daily"},
        300000,
    )
    assert doc["status"] == "ok" and doc["stale_after_hours"] == 36 and doc["loaded_rows"] == 300000
    assert doc["synced_at"] == "2026-12-04T13:00:01Z" and doc["schedule"] == "daily"


def test_an_abusech_export_retries_a_502_or_a_stall_but_not_a_403(monkeypatch):
    """#4571: one HTTP 502 from the urlhaus export cost the day. A transient
    answer is retried within the run; a refused key is not."""
    import urllib.error

    pauses: list[float] = []
    monkeypatch.setattr(uks, "_sleep", pauses.append)

    def answers(seq):
        it = iter(seq)

        def get(url, timeout=600, headers=None):
            a = next(it)
            if isinstance(a, BaseException):
                raise a
            return a

        return get

    err502 = urllib.error.HTTPError("https://x.example/k", 502, "bad gateway", {}, None)
    monkeypatch.setattr(uks, "http_get", answers([err502, TimeoutError(), b"data"]))
    assert uks.http_get_retry("https://urlhaus-api.abuse.ch/x") == b"data"
    assert pauses == [uks.FEED_RETRY_PAUSE_S, 2 * uks.FEED_RETRY_PAUSE_S]

    pauses.clear()
    err403 = urllib.error.HTTPError("https://x.example/k", 403, "forbidden", {}, None)
    monkeypatch.setattr(uks, "http_get", answers([err403]))
    try:
        uks.http_get_retry("https://urlhaus-api.abuse.ch/x")
        raise AssertionError("expected HTTPError")
    except urllib.error.HTTPError as e:
        assert e.code == 403
    assert pauses == []
