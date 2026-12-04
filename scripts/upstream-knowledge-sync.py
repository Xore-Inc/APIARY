#!/usr/bin/env python3
"""Upstream knowledge sources for CVE and MITRE ATT&CK enrichment (#4076, #4339).

Every CVE and ATT&CK id the telemetry carries in `vulnerability.id` and
`threat.technique.*` / `threat.tactic.*` is checked against these lists before
it is stored (the ingest pipeline looks it up through the enrich policies this
script feeds). Nothing here is hand-maintained: the lists come from the
official sources, pinned and recorded.

Sources (licence recorded in each manifest):

  mitre-attack  mitre-attack/attack-stix-data, STIX 2.1, Enterprise + ICS +
                Mobile, pinned by --attack-version (the only allowed source of
                technique and tactic ids and names).
  cvelistV5     CVEProject/cvelistV5 release "all CVEs at midnight": every CVE
                id with its state (PUBLISHED / REJECTED), dates and title.
  cisa-kev      CISA Known Exploited Vulnerabilities catalog (CC0 1.0).
  nvd           NVD API 2.0, CVSS for the CVE ids the telemetry has actually
                seen (rate-limited public API; never the whole list).

Two modes, so the host that reaches the internet and the container that
reaches Elasticsearch never need both:

  fetch --root DIR [--sources ...]   (host with internet, no ES)
      downloads into DIR/upstream/<source>/<version>/, verifies what upstream
      offers (the release asset size, the KEV count), records source, version,
      upstream release, retrieval time, URLs, SHA-256 per file and the licence
      in manifest.json, then points DIR/upstream/<source>/current at it
      (atomic rename; rollback = point it back).
  load --root DIR                    (on the ES client network, no internet)
      bulk-loads the current version of each source into
      apiary-knowledge-attack-v1 / apiary-knowledge-cve-v1, removes rows of
      older versions, records each manifest in apiary-knowledge-meta-v1 and
      re-executes the enrich policies the ingest pipeline uses.
  observed --out FILE                (ES client network)
      writes the CVE ids the telemetry has seen (vulnerability.id), the input
      for `fetch --sources nvd --nvd-ids FILE`.

Exit status: 0 done, 2 a download or load failed (nothing is switched or
half-loaded: `current` only moves after a complete, verified fetch).
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

USER_AGENT = "apiary-upstream-knowledge-sync/1"

ATTACK_DOMAINS = ("enterprise-attack", "ics-attack", "mobile-attack")
ATTACK_SOURCE_NAMES = {"mitre-attack", "mitre-ics-attack", "mitre-mobile-attack"}
ATTACK_RAW = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v{v}/{d}/{d}-{v}.json"
ATTACK_LICENCE = {
    "name": "MITRE ATT&CK Terms of Use (royalty-free, attribution required)",
    "url": "https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt",
    "notice": "© The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.",
}
CVE_RELEASES = "https://api.github.com/repos/CVEProject/cvelistV5/releases"
CVE_LICENCE = {"name": "CVE Terms of Use", "url": "https://www.cve.org/Legal/TermsOfUse"}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_LICENCE = {"name": "CC0 1.0 Universal", "url": "https://github.com/cisagov/kev-data/blob/main/LICENSE"}
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={id}"
NVD_LICENCE = {
    "name": "NVD terms of use",
    "url": "https://nvd.nist.gov/developers/terms-of-use",
    "notice": "This product uses data from the NVD API but is not endorsed or certified by the NVD.",
}

ATTACK_INDEX = "apiary-knowledge-attack-v1"
CVE_INDEX = "apiary-knowledge-cve-v1"
META_INDEX = "apiary-knowledge-meta-v1"
ATTACK_POLICY = "apiary-attack-v1"
CVE_POLICY = "apiary-cve-v1"

CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")
TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTIC_ID = re.compile(r"^TA\d{4}$")


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# Every download goes to one of these, over HTTPS. A release asset URL comes
# from the GitHub API answer, so it is checked like any other.
ALLOWED_HOSTS = {
    "raw.githubusercontent.com",
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "www.cisa.gov",
    "services.nvd.nist.gov",
}


class _AllowlistRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        checked_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_AllowlistRedirects)


def checked_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError(f"refusing to fetch {parts.scheme}://{parts.hostname}: not an allowed upstream")
    return url


def confined(root: str, path: str) -> str:
    """`path` resolved, refused unless it lies inside `root` (resolved): a
    `current` link or a version directory cannot point the loader elsewhere."""
    base = os.path.realpath(root)
    real = os.path.realpath(path)
    if real != base and not real.startswith(base + os.sep):
        raise ValueError(f"{path} resolves outside {root}")
    return real


def http_get(url: str, timeout: int = 600, headers: dict | None = None) -> bytes:
    req = urllib.request.Request(checked_url(url), headers={"User-Agent": USER_AGENT, **(headers or {})})
    with _OPENER.open(req, timeout=timeout) as resp:
        return resp.read()


def http_get_to(url: str, path: str, timeout: int = 3600) -> tuple[str, int]:
    """Streams a large download to `path`; returns (sha256, bytes)."""
    req = urllib.request.Request(checked_url(url), headers={"User-Agent": USER_AGENT})
    digest, size = hashlib.sha256(), 0
    with _OPENER.open(req, timeout=timeout) as resp, open(path + ".part", "wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
            out.write(chunk)
    os.replace(path + ".part", path)
    return digest.hexdigest(), size


# --------------------------------------------------------------------------
# Parsing (pure functions, unit-tested)
# --------------------------------------------------------------------------

def external_id(obj: dict) -> str | None:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") in ATTACK_SOURCE_NAMES and ref.get("external_id"):
            return ref["external_id"]
    return None


def parse_attack_bundle(bundle: dict, domain: str) -> tuple[list[dict], list[dict]]:
    """(tactics, techniques) of one STIX 2.1 ATT&CK bundle.

    Tactics carry their matrix order. A technique's tactics come from its
    kill-chain phases, resolved by the tactic short name inside the same
    domain. Revoked and deprecated objects are returned flagged, not dropped,
    so the loader can refuse them as current ids and still explain why.
    """
    objects = bundle.get("objects") or []
    order: dict[str, int] = {}
    for o in objects:
        if o.get("type") == "x-mitre-matrix" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            for i, ref in enumerate(o.get("tactic_refs") or []):
                order.setdefault(ref, i)
    tactics, by_short = [], {}
    for o in objects:
        if o.get("type") != "x-mitre-tactic":
            continue
        tid = external_id(o)
        if not tid or not TACTIC_ID.match(tid):
            continue
        row = {
            "kind": "tactic",
            "id": tid,
            "name": o.get("name", ""),
            "shortname": o.get("x_mitre_shortname", ""),
            "domain": domain,
            "order": order.get(o["id"], 999),
            "revoked": bool(o.get("revoked")),
            "deprecated": bool(o.get("x_mitre_deprecated")),
        }
        tactics.append(row)
        if not row["revoked"] and not row["deprecated"]:
            by_short[row["shortname"]] = row
    techniques = []
    for o in objects:
        if o.get("type") != "attack-pattern":
            continue
        tid = external_id(o)
        if not tid or not TECHNIQUE_ID.match(tid):
            continue
        phases = [p.get("phase_name") for p in o.get("kill_chain_phases") or [] if p.get("phase_name")]
        tac = [by_short[p] for p in phases if p in by_short]
        techniques.append({
            "kind": "technique",
            "id": tid,
            "name": o.get("name", ""),
            "domain": domain,
            "subtechnique": bool(o.get("x_mitre_is_subtechnique")),
            "parent": tid.split(".")[0] if "." in tid else "",
            "tactic_ids": [t["id"] for t in tac],
            "tactic_names": [t["name"] for t in tac],
            "revoked": bool(o.get("revoked")),
            "deprecated": bool(o.get("x_mitre_deprecated")),
            "url": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/",
        })
    return tactics, techniques


def merge_attack(domains: list[tuple[list[dict], list[dict]]]) -> dict:
    """One compact table over all domains, keyed by id.

    A sub-technique's name is stored as "<parent>: <own>" when the parent is
    known, the form ATT&CK itself uses in its matrix, so a reader never sees a
    bare "Unix Shell" without "Command and Scripting Interpreter".
    """
    tactics: dict[str, dict] = {}
    techniques: dict[str, dict] = {}
    for tac, tech in domains:
        for t in tac:
            tactics.setdefault(t["id"], t)
        for t in tech:
            prev = techniques.get(t["id"])
            if prev and not (prev["revoked"] or prev["deprecated"]):
                for tid, name in zip(t["tactic_ids"], t["tactic_names"]):
                    if tid not in prev["tactic_ids"]:
                        prev["tactic_ids"].append(tid)
                        prev["tactic_names"].append(name)
                continue
            techniques[t["id"]] = dict(t)
    for t in techniques.values():
        t["own_name"] = t["name"]
        parent = techniques.get(t["parent"]) if t["parent"] else None
        if parent:
            t["name"] = f'{parent.get("own_name", parent["name"])}: {t["own_name"]}'
            # A sub-technique inherits its parent's tactics when it lists none.
            if not t["tactic_ids"]:
                t["tactic_ids"], t["tactic_names"] = list(parent["tactic_ids"]), list(parent["tactic_names"])
    return {"tactics": tactics, "techniques": techniques}


def cve_record_row(record: dict) -> dict | None:
    """The compact row of one cvelistV5 record (CVE JSON 5.x)."""
    meta = record.get("cveMetadata") or {}
    cid = (meta.get("cveId") or "").upper()
    if not CVE_ID.match(cid):
        return None
    cna = (record.get("containers") or {}).get("cna") or {}
    desc = ""
    for d in cna.get("descriptions") or []:
        if (d.get("lang") or "").lower().startswith("en"):
            desc = d.get("value") or ""
            break
    if not desc and meta.get("state") == "REJECTED":
        for d in cna.get("rejectedReasons") or []:
            desc = d.get("value") or ""
            break
    return {
        "id": cid,
        "state": meta.get("state", ""),
        "published": meta.get("datePublished", ""),
        "updated": meta.get("dateUpdated", ""),
        "title": cna.get("title", ""),
        "description": desc,
    }


def iter_cvelist_zip(zf: zipfile.ZipFile):
    """Rows of every CVE record in a cvelistV5 release zip. The release asset
    is a zip holding one zip (`cves.zip`); both shapes are accepted."""
    inner = [n for n in zf.namelist() if n.endswith(".zip")]
    if inner:
        with zf.open(inner[0]) as raw:
            data = io.BytesIO(raw.read())
        with zipfile.ZipFile(data) as z2:
            yield from iter_cvelist_zip(z2)
        return
    for name in zf.namelist():
        base = name.rsplit("/", 1)[-1]
        if not (base.startswith("CVE-") and base.endswith(".json")):
            continue
        try:
            row = cve_record_row(json.loads(zf.read(name)))
        except (ValueError, KeyError):
            continue
        if row:
            yield row


def kev_rows(catalog: dict) -> dict[str, dict]:
    out = {}
    for v in catalog.get("vulnerabilities") or []:
        cid = (v.get("cveID") or "").upper()
        if CVE_ID.match(cid):
            out[cid] = {
                "kev": True,
                "kev_date_added": v.get("dateAdded", ""),
                "kev_due_date": v.get("dueDate", ""),
                "kev_ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
                "kev_name": v.get("vulnerabilityName", ""),
                "kev_vendor": v.get("vendorProject", ""),
                "kev_product": v.get("product", ""),
            }
    return out


def nvd_cvss(payload: dict) -> dict | None:
    """The best CVSS of one NVD API 2.0 answer: v4.0, then v3.1, v3.0, v2,
    the primary (NVD) score before a secondary one."""
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return None
    metrics = (vulns[0].get("cve") or {}).get("metrics") or {}
    for key, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        rows = metrics.get(key) or []
        rows = sorted(rows, key=lambda r: 0 if r.get("type") == "Primary" else 1)
        for r in rows:
            data = r.get("cvssData") or {}
            if "baseScore" in data:
                return {
                    "cvss_version": version,
                    "cvss_score": data.get("baseScore"),
                    "cvss_severity": data.get("baseSeverity") or r.get("baseSeverity", ""),
                    "cvss_vector": data.get("vectorString", ""),
                    "cvss_source": r.get("source", ""),
                }
    return None


# --------------------------------------------------------------------------
# fetch
# --------------------------------------------------------------------------

def write_manifest(vdir: str, manifest: dict) -> None:
    with open(os.path.join(vdir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=1, sort_keys=True)


def switch_current(sdir: str, version: str) -> None:
    link = os.path.join(sdir, "current")
    tmp = link + ".tmp"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    os.symlink(version, tmp)
    os.replace(tmp, link)


def file_entry(path: str) -> dict:
    with open(path, "rb") as f:
        data = f.read()
    return {"name": os.path.basename(path), "sha256": sha256_bytes(data), "bytes": len(data)}


def fetch_attack(root: str, version: str) -> str:
    sdir = os.path.join(root, "upstream", "mitre-attack")
    vdir = os.path.join(sdir, version)
    os.makedirs(vdir, exist_ok=True)
    files, parsed, urls = [], [], []
    for domain in ATTACK_DOMAINS:
        url = ATTACK_RAW.format(v=version, d=domain)
        data = http_get(url)
        bundle = json.loads(data)
        if bundle.get("type") != "bundle":
            raise ValueError(f"{url}: not a STIX bundle")
        path = os.path.join(vdir, f"{domain}-{version}.json")
        with open(path, "wb") as f:
            f.write(data)
        files.append({"name": os.path.basename(path), "sha256": sha256_bytes(data), "bytes": len(data), "url": url})
        urls.append(url)
        parsed.append(parse_attack_bundle(bundle, domain))
    compact = merge_attack(parsed)
    cpath = os.path.join(vdir, "attack-compact.json")
    with open(cpath, "w") as f:
        json.dump(compact, f, sort_keys=True)
    files.append(file_entry(cpath))
    write_manifest(vdir, {
        "source": "mitre-attack",
        "upstream": "mitre-attack/attack-stix-data",
        "version": version,
        "upstream_release": f"v{version}",
        "retrieved_at": now(),
        "urls": urls,
        "files": files,
        "licence": ATTACK_LICENCE,
        "counts": {"tactics": len(compact["tactics"]), "techniques": len(compact["techniques"])},
    })
    switch_current(sdir, version)
    return version


def fetch_cvelist(root: str, release: str | None) -> str:
    rels = json.loads(http_get(CVE_RELEASES, headers={"Accept": "application/vnd.github+json"}))
    rel = next((r for r in rels if r.get("tag_name") == release), None) if release else rels[0]
    if not rel:
        raise ValueError(f"cvelistV5 release {release} not found")
    asset = next(a for a in rel["assets"] if a["name"].endswith("all_CVEs_at_midnight.zip.zip") or a["name"].endswith("all_CVEs_at_midnight.zip"))
    version = rel["tag_name"]
    sdir = os.path.join(root, "upstream", "cvelistV5")
    vdir = os.path.join(sdir, version)
    os.makedirs(vdir, exist_ok=True)
    zpath = os.path.join(vdir, asset["name"])
    digest, size = http_get_to(asset["browser_download_url"], zpath)
    if size != asset["size"]:
        raise ValueError(f"cvelistV5 asset size {size} != release {asset['size']}")
    rows = 0
    states: dict[str, int] = {}
    out_path = os.path.join(vdir, "cve-index.jsonl.gz")
    with zipfile.ZipFile(zpath) as zf, gzip.open(out_path + ".part", "wt") as out:
        for row in iter_cvelist_zip(zf):
            out.write(json.dumps(row, sort_keys=True) + "\n")
            rows += 1
            states[row["state"]] = states.get(row["state"], 0) + 1
    os.replace(out_path + ".part", out_path)
    if rows < 100000:
        raise ValueError(f"cvelistV5 {version}: only {rows} records, refusing")
    # The 680 MB archive is not kept: its digest and URL are, and the release
    # stays downloadable upstream for re-verification.
    os.unlink(zpath)
    write_manifest(vdir, {
        "source": "cvelistV5",
        "upstream": "CVEProject/cvelistV5",
        "version": version,
        "upstream_release": version,
        "upstream_published_at": rel.get("published_at", ""),
        "retrieved_at": now(),
        "urls": [asset["browser_download_url"]],
        "files": [{"name": asset["name"], "sha256": digest, "bytes": size, "kept": False}, file_entry(out_path)],
        "licence": CVE_LICENCE,
        "counts": {"records": rows, **{f"state_{k.lower()}": v for k, v in states.items()}},
    })
    switch_current(sdir, version)
    return version


def fetch_kev(root: str) -> str:
    data = http_get(KEV_URL)
    catalog = json.loads(data)
    version = catalog.get("catalogVersion") or dt.date.today().isoformat()
    count = catalog.get("count")
    if count is not None and count != len(catalog.get("vulnerabilities") or []):
        raise ValueError(f"KEV count {count} != {len(catalog['vulnerabilities'])} rows")
    sdir = os.path.join(root, "upstream", "cisa-kev")
    vdir = os.path.join(sdir, version)
    os.makedirs(vdir, exist_ok=True)
    path = os.path.join(vdir, "known_exploited_vulnerabilities.json")
    with open(path, "wb") as f:
        f.write(data)
    write_manifest(vdir, {
        "source": "cisa-kev",
        "upstream": "CISA Known Exploited Vulnerabilities",
        "version": version,
        "upstream_release": version,
        "upstream_published_at": catalog.get("dateReleased", ""),
        "retrieved_at": now(),
        "urls": [KEV_URL],
        "files": [{**file_entry(path), "url": KEV_URL}],
        "licence": KEV_LICENCE,
        "counts": {"vulnerabilities": len(catalog.get("vulnerabilities") or [])},
    })
    switch_current(sdir, version)
    return version


def fetch_nvd(root: str, ids_file: str, pause: float) -> str:
    ids = sorted({line.strip().upper() for line in open(ids_file) if CVE_ID.match(line.strip().upper())})
    version = dt.date.today().isoformat()
    sdir = os.path.join(root, "upstream", "nvd")
    vdir = os.path.join(sdir, version)
    os.makedirs(vdir, exist_ok=True)
    path = os.path.join(vdir, "cvss.jsonl")
    found, unavailable = 0, []
    with open(path + ".part", "w") as out:
        for i, cid in enumerate(ids):
            payload = None
            for attempt in range(4):
                try:
                    payload = json.loads(http_get(NVD_URL.format(id=cid), timeout=60))
                    break
                except urllib.error.HTTPError as e:
                    if e.code not in (403, 429, 500, 502, 503, 504):
                        raise
                except (urllib.error.URLError, TimeoutError, OSError):
                    pass  # a slow or dropped answer from the public API: retried
                time.sleep(30 * (attempt + 1))
            if payload is None:
                # One id the API would not answer is recorded, not fatal: the
                # CVE keeps its other data and the next fetch tries it again.
                unavailable.append(cid)
                continue
            row = nvd_cvss(payload)
            if row:
                found += 1
                out.write(json.dumps({"id": cid, **row}, sort_keys=True) + "\n")
            if i + 1 < len(ids):
                time.sleep(pause)
    os.replace(path + ".part", path)
    write_manifest(vdir, {
        "source": "nvd",
        "upstream": "NVD API 2.0",
        "version": version,
        "upstream_release": version,
        "retrieved_at": now(),
        "urls": [NVD_URL.replace("{id}", "<id>")],
        "files": [file_entry(path)],
        "licence": NVD_LICENCE,
        "counts": {"requested": len(ids), "with_cvss": found, "unavailable": len(unavailable)},
        "unavailable": unavailable,
    })
    switch_current(sdir, version)
    return version


# --------------------------------------------------------------------------
# Elasticsearch (load / observed)
# --------------------------------------------------------------------------

class Es:
    def __init__(self, url: str, auth: str, cafile: str | None):
        self.url = url.rstrip("/")
        self.auth = "Basic " + base64.b64encode(auth.encode()).decode()
        self.ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        if cafile:
            self.ctx.check_hostname = False

    def req(self, method: str, path: str, body=None, ndjson: str | None = None, timeout: int = 600):
        data = ndjson.encode() if ndjson is not None else (json.dumps(body).encode() if body is not None else None)
        ctype = "application/x-ndjson" if ndjson is not None else "application/json"
        r = urllib.request.Request(self.url + path, method=method, data=data, headers={"Content-Type": ctype, "Authorization": self.auth})
        with urllib.request.urlopen(r, timeout=timeout, context=self.ctx) as resp:
            return json.load(resp)

    def bulk(self, index: str, docs, batch: int = 2000) -> int:
        n, lines = 0, []

        def flush():
            nonlocal lines
            if not lines:
                return
            res = self.req("POST", f"/{index}/_bulk?refresh=false", ndjson="\n".join(lines) + "\n")
            if res.get("errors"):
                bad = [i for i in res["items"] if i.get("index", {}).get("error")]
                raise RuntimeError(f"bulk into {index}: {len(bad)} errors, first {json.dumps(bad[0])[:400]}")
            lines = []

        for doc_id, doc in docs:
            lines.append(json.dumps({"index": {"_id": doc_id}}))
            lines.append(json.dumps(doc))
            n += 1
            if len(lines) >= batch * 2:
                flush()
        flush()
        return n


# --- es decoy guard (#4012) ---
def refuse_es_decoy(url):
    """Exit if `url` answers as the multipot decoy, never as the real cluster.

    Port 9200 on the WireGuard side (and public 9200 on the VPS) belongs to the
    multipot Elasticsearch decoy: Elasticsearch 7.17.9, cluster
    `nexusai-logging-prod`. It is meant to fool attackers and it fools tools
    and agents just as well. The real cluster only answers behind the shim,
    https://elasticsearch:9243, and wants credentials. The probe sends none, so a
    secured cluster answers 401 and passes; only an open endpoint that
    announces the decoy's banner is refused. The decoy is plain HTTP, so an https
    URL is never probed (no certificate checks to bypass). Copy kept identical in every
    script that takes an ES URL (scripts/tests/test_4012_es_decoy_guard.py).
    """
    import json as _json
    import urllib.parse as _up
    import urllib.request as _rq

    parts = _up.urlsplit(url)
    if parts.scheme != "http":
        return  # the decoy is plain HTTP; the real cluster and its shim are https
    host = parts.netloc.rsplit("@", 1)[-1]  # urllib cannot carry userinfo; never log or send it
    try:
        with _rq.urlopen(f"http://{host}/", timeout=5) as resp:
            doc = _json.load(resp)
    except Exception:  # noqa: BLE001 -- unreachable, 401, not JSON: not the decoy
        return
    version = doc.get("version") if isinstance(doc, dict) else None
    number = version.get("number") if isinstance(version, dict) else None
    if number == "7.17.9" or (isinstance(doc, dict) and doc.get("cluster_name") == "nexusai-logging-prod"):
        raise SystemExit(
            f"refusing {host}: it answers as Elasticsearch 7.17.9, cluster 'nexusai-logging-prod', "
            "which is the multipot decoy (#4012), not the real cluster. The real cluster is only "
            "reached through the shim, https://elasticsearch:9243, with credentials "
            "(docs/elasticsearch-security.md)."
        )
# --- end es decoy guard ---


def es_from_env() -> Es:
    url = os.environ.get("ES_URL", "https://elasticsearch:9243")
    refuse_es_decoy(url)
    cred = os.environ.get("ES_USER", "") + ":" + os.environ.get("ES_PASS", "")
    rc = os.environ.get("ES_CURLRC")
    if rc:
        m = re.search(r'user\s*=\s*"([^"]+)"', open(rc).read())
        cred = m.group(1) if m else cred
    return Es(url, cred, os.environ.get("ES_CA") or None)


def current_dir(root: str, source: str) -> str | None:
    link = os.path.join(root, "upstream", source, "current")
    if not os.path.exists(link):
        return None
    return confined(os.path.join(root, "upstream", source), link)


def read_manifest(vdir: str) -> dict:
    with open(os.path.join(vdir, "manifest.json")) as f:
        return json.load(f)


def attack_docs(compact: dict, version: str):
    for t in compact["tactics"].values():
        yield f'tactic:{t["id"]}', {**t, "attack_version": version}
    for t in compact["techniques"].values():
        yield f'technique:{t["id"]}', {**t, "attack_version": version, "current": not (t["revoked"] or t["deprecated"])}


def cve_docs(index_path: str, version: str, kev: dict[str, dict], kev_version: str, cvss: dict[str, dict], nvd_version: str):
    with gzip.open(index_path, "rt") as f:
        for line in f:
            row = json.loads(line)
            doc = {**row, "cvelist_version": version, "valid": row["state"] == "PUBLISHED", "kev": False}
            k = kev.get(row["id"])
            if k:
                doc.update(k)
            if kev_version:
                doc["kev_version"] = kev_version
            c = cvss.get(row["id"])
            if c:
                doc.update(c)
                doc["nvd_version"] = nvd_version
            yield row["id"], doc


def require_indices(es: Es) -> None:
    """The knowledge indices are created by elasticsearch-setup.sh with fixed
    mappings (keyword ids the enrich policies match on). A bulk into a missing
    one would let Elasticsearch create it with dynamic mappings (text ids), so
    the load stops instead (seen on the first live load, 2026-12-04)."""
    for index in (ATTACK_INDEX, CVE_INDEX, META_INDEX):
        try:
            es.req("GET", f"/{index}/_mapping")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise RuntimeError(f"{index} does not exist; run elasticsearch-setup.sh (honeypot-init) first") from None
            raise


def load(root: str, es: Es) -> dict:
    require_indices(es)
    report: dict = {}
    adir = current_dir(root, "mitre-attack")
    if adir:
        man = read_manifest(adir)
        with open(os.path.join(adir, "attack-compact.json")) as f:
            compact = json.load(f)
        n = es.bulk(ATTACK_INDEX, attack_docs(compact, man["version"]))
        es.req("POST", f"/{ATTACK_INDEX}/_refresh")
        es.req("POST", f"/{ATTACK_INDEX}/_delete_by_query?refresh=true", {"query": {"bool": {"must_not": [{"term": {"attack_version": man["version"]}}]}}})
        es.req("PUT", f"/{META_INDEX}/_doc/mitre-attack?refresh=true", {**man, "loaded_at": now(), "loaded_rows": n})
        report["mitre-attack"] = {"version": man["version"], "rows": n}
    cdir = current_dir(root, "cvelistV5")
    if cdir:
        man = read_manifest(cdir)
        kev, kev_version, kdir = {}, "", current_dir(root, "cisa-kev")
        if kdir:
            kman = read_manifest(kdir)
            kev_version = kman["version"]
            with open(os.path.join(kdir, "known_exploited_vulnerabilities.json")) as f:
                kev = kev_rows(json.load(f))
            es.req("PUT", f"/{META_INDEX}/_doc/cisa-kev?refresh=true", {**kman, "loaded_at": now(), "loaded_rows": len(kev)})
            report["cisa-kev"] = {"version": kev_version, "rows": len(kev)}
        cvss, nvd_version, ndir = {}, "", current_dir(root, "nvd")
        if ndir:
            nman = read_manifest(ndir)
            nvd_version = nman["version"]
            with open(os.path.join(ndir, "cvss.jsonl")) as f:
                for line in f:
                    row = json.loads(line)
                    cvss[row.pop("id")] = row
            es.req("PUT", f"/{META_INDEX}/_doc/nvd?refresh=true", {**nman, "loaded_at": now(), "loaded_rows": len(cvss)})
            report["nvd"] = {"version": nvd_version, "rows": len(cvss)}
        n = es.bulk(CVE_INDEX, cve_docs(os.path.join(cdir, "cve-index.jsonl.gz"), man["version"], kev, kev_version, cvss, nvd_version))
        es.req("POST", f"/{CVE_INDEX}/_refresh")
        es.req("POST", f"/{CVE_INDEX}/_delete_by_query?refresh=true&conflicts=proceed", {"query": {"bool": {"must_not": [{"term": {"cvelist_version": man["version"]}}]}}}, timeout=3600)
        es.req("PUT", f"/{META_INDEX}/_doc/cvelistV5?refresh=true", {**man, "loaded_at": now(), "loaded_rows": n})
        report["cvelistV5"] = {"version": man["version"], "rows": n}
    for policy in (ATTACK_POLICY, CVE_POLICY):
        es.req("POST", f"/_enrich/policy/{policy}/_execute?wait_for_completion=true", timeout=3600)
        report.setdefault("policies", []).append(policy)
    return report


def observed(es: Es, out: str) -> int:
    body = {"size": 0, "aggs": {"v": {"terms": {"field": "vulnerability.id", "size": 10000}}}}
    res = es.req("POST", "/honeypot-v2-*,suricata-v2-*,zeek-v1-*,zeek-proxy-v1-*,huginn-v1-*,traefik-v1-*,portbridge-v2-*/_search", body)
    ids = sorted(b["key"] for b in res["aggregations"]["v"]["buckets"] if CVE_ID.match(b["key"]))
    with open(out, "w") as f:
        f.write("\n".join(ids) + ("\n" if ids else ""))
    return len(ids)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--root", required=True)
    f.add_argument("--sources", default="mitre-attack,cvelistV5,cisa-kev")
    f.add_argument("--attack-version", default="20.1")
    f.add_argument("--cve-release", default=None, help="cvelistV5 release tag; default the newest")
    f.add_argument("--nvd-ids", default=None, help="file of CVE ids for the nvd source")
    f.add_argument("--nvd-pause", type=float, default=6.5, help="seconds between NVD requests (public limit 5 per 30 s)")
    l_ = sub.add_parser("load")
    l_.add_argument("--root", required=True)
    o = sub.add_parser("observed")
    o.add_argument("--out", required=True)
    a = p.parse_args(argv)
    try:
        if a.cmd == "fetch":
            done = {}
            for source in [s.strip() for s in a.sources.split(",") if s.strip()]:
                if source == "mitre-attack":
                    done[source] = fetch_attack(a.root, a.attack_version)
                elif source == "cvelistV5":
                    done[source] = fetch_cvelist(a.root, a.cve_release)
                elif source == "cisa-kev":
                    done[source] = fetch_kev(a.root)
                elif source == "nvd":
                    if not a.nvd_ids:
                        p.error("--nvd-ids is required for the nvd source")
                    done[source] = fetch_nvd(a.root, a.nvd_ids, a.nvd_pause)
                else:
                    p.error(f"unknown source {source}")
            print(json.dumps({"fetched": done}))
        elif a.cmd == "load":
            print(json.dumps(load(a.root, es_from_env())))
        else:
            print(json.dumps({"observed": observed(es_from_env(), a.out)}))
    except (urllib.error.URLError, ValueError, RuntimeError, OSError, zipfile.BadZipFile) as e:
        print(f"upstream-knowledge-sync: {a.cmd} failed: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
