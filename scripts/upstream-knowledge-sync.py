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
  epss          FIRST EPSS daily scores (exploit probability and percentile
                per CVE), published by Empirical Security for FIRST.
  urlhaus       abuse.ch URLhaus, ThreatFox and MalwareBazaar recent exports
  threatfox     (IOC sources: URLs, IOCs, sample hashes). Since 2026-10-21
  malwarebazaar abuse.ch serves them only with an Auth-Key in the URL; the key
                is read from --abusech-key-file and never printed. Without a
                key the source is recorded as `disabled`, not failed.

Schedule (#4339, scripts/install-upstream-feeds.sh): KEV and EPSS daily,
cvelistV5 and NVD weekly, MITRE checked daily and fetched only when
attack-stix-data publishes a new release (`--attack-version latest`), abuse.ch
daily. Every fetch attempt, successful or not, writes
DIR/status/<source>.json; `load` turns those into the freshness fields of
apiary-knowledge-meta-v1 (synced_at, status, last_error, stale_after_hours),
which the backend's source health and the feed-freshness alarm read.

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
import ipaddress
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
KEV_LICENCE = {
    "name": "CC0 1.0 Universal",
    "url": "https://github.com/cisagov/kev-data/blob/main/LICENSE",
}
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={id}"
NVD_LICENCE = {
    "name": "NVD terms of use",
    "url": "https://nvd.nist.gov/developers/terms-of-use",
    "notice": "This product uses data from the NVD API but is not endorsed or certified by the NVD.",
}

ATTACK_RELEASES = "https://api.github.com/repos/mitre-attack/attack-stix-data/releases"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_LICENCE = {
    "name": "FIRST EPSS usage terms (free to use, attribution requested)",
    "url": "https://www.first.org/epss/user-guide",
    "notice": "EPSS scores by FIRST.org, https://www.first.org/epss",
}
ABUSECH_EXPORTS = {
    "urlhaus": "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
    "threatfox": "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv",
    "malwarebazaar": "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv",
}
ABUSECH_LICENCE = {
    "name": "abuse.ch terms of use (free under fair use; CC0 data)",
    "url": "https://abuse.ch/terms-of-use/",
    "notice": "IOC data by abuse.ch (URLhaus, ThreatFox, MalwareBazaar).",
}
# How old a source's last successful sync may get before it is stale: the
# schedule interval plus slack for one failed run (#4339 freshness alarm).
STALE_AFTER_HOURS = {
    "cisa-kev": 36,
    "epss": 36,
    "mitre-attack": 36,
    "cvelistV5": 204,
    "nvd": 204,
    "urlhaus": 36,
    "threatfox": 36,
    "malwarebazaar": 36,
}
SCHEDULE = {
    "cisa-kev": "daily",
    "epss": "daily",
    "mitre-attack": "daily release check",
    "cvelistV5": "weekly",
    "nvd": "weekly",
    "urlhaus": "daily",
    "threatfox": "daily",
    "malwarebazaar": "daily",
}

ATTACK_INDEX = "apiary-knowledge-attack-v1"
CVE_INDEX = "apiary-knowledge-cve-v1"
META_INDEX = "apiary-knowledge-meta-v1"
IOC_INDEX = "apiary-knowledge-ioc-v1"
ATTACK_POLICY = "apiary-attack-v1"
CVE_POLICY = "apiary-cve-v1"

CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")
TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTIC_ID = re.compile(r"^TA\d{4}$")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
ATTACK_TAG = re.compile(r"^v(\d+\.\d+)$")


def now() -> str:
    return dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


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
    "epss.empiricalsecurity.com",
    "urlhaus-api.abuse.ch",
    "threatfox-api.abuse.ch",
    "mb-api.abuse.ch",
}


class _AllowlistRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        checked_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_AllowlistRedirects)


def checked_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError(
            f"refusing to fetch {parts.scheme}://{parts.hostname}: not an allowed upstream"
        )
    return url


def confined(root: str, path: str) -> str:
    """`path` resolved, refused unless it lies inside `root` (resolved): a
    `current` link or a version directory cannot point the loader elsewhere."""
    base = os.path.realpath(root)
    real = os.path.realpath(path)
    if real != base and not real.startswith(base + os.sep):
        raise ValueError(f"{path} resolves outside {root}")
    return real


def confined_open(root: str, path: str, mode: str = "r"):
    """The only place this script opens a file: `path` is resolved and
    refused unless it lies inside `root` (the operator's --root), so neither a
    `current` link, a version name taken from an upstream answer nor a
    command-line path can make it read or write elsewhere."""
    real = confined(root, path)
    if "b" in mode:
        return open(real, mode)  # noqa: SIM115 -- the caller closes it (with)
    return open(real, mode, encoding="utf-8")  # noqa: SIM115


def safe_name(name: str) -> str:
    """A version or file name taken from an upstream answer, usable as one
    path component (no separators, no dot-dot)."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", name or "") or ".." in name:
        raise ValueError(f"refusing upstream name {name!r} as a path component")
    return name


def http_get(url: str, timeout: int = 600, headers: dict | None = None) -> bytes:
    req = urllib.request.Request(
        checked_url(url), headers={"User-Agent": USER_AGENT, **(headers or {})}
    )
    with _OPENER.open(req, timeout=timeout) as resp:
        return resp.read()


# One stalled connection or one 5xx from a CDN edge used to cost a daily feed
# the whole day and trip the freshness alarm (#4571: urlhaus, one HTTP 502;
# #4632: the same for spamhaus-drop in upstream-reputation-feeds.py). A daily
# export download is retried a few times within the run instead.
FEED_ATTEMPTS = 3
FEED_RETRY_PAUSE_S = 30
FEED_TRANSIENT_STATUS = {429, 500, 502, 503, 504}
_sleep = time.sleep


def http_get_retry(url: str, timeout: int = 120, headers: dict | None = None) -> bytes:
    """`http_get` with a bounded retry of transport errors (timeout, reset) and
    transient statuses. A 4xx other than 429 is raised at once (a bad key or a
    moved export is not transient). The error text never carries the URL."""
    for attempt in range(1, FEED_ATTEMPTS + 1):
        try:
            return http_get(url, timeout=timeout, headers=headers)
        except urllib.error.HTTPError as e:
            if e.code not in FEED_TRANSIENT_STATUS or attempt == FEED_ATTEMPTS:
                raise
            why = f"HTTP {e.code}"
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            if attempt == FEED_ATTEMPTS:
                raise
            why = type(getattr(e, "reason", e)).__name__
        print(
            f"upstream-knowledge-sync: attempt {attempt}/{FEED_ATTEMPTS} failed ({why}), retrying",
            file=sys.stderr,
        )
        _sleep(FEED_RETRY_PAUSE_S * attempt)
    raise AssertionError("unreachable")


def http_get_to(url: str, root: str, path: str, timeout: int = 3600) -> tuple[str, int]:
    """Streams a large download to `path` (inside `root`); returns (sha256, bytes)."""
    req = urllib.request.Request(checked_url(url), headers={"User-Agent": USER_AGENT})
    digest, size = hashlib.sha256(), 0
    with (
        _OPENER.open(req, timeout=timeout) as resp,
        confined_open(root, path + ".part", "wb") as out,
    ):
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
            out.write(chunk)
    os.replace(confined(root, path + ".part"), confined(root, path))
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
        if (
            o.get("type") == "x-mitre-matrix"
            and not o.get("revoked")
            and not o.get("x_mitre_deprecated")
        ):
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
        phases = [
            p.get("phase_name") for p in o.get("kill_chain_phases") or [] if p.get("phase_name")
        ]
        tac = [by_short[p] for p in phases if p in by_short]
        techniques.append(
            {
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
            }
        )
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
                for tid, name in zip(t["tactic_ids"], t["tactic_names"], strict=False):
                    if tid not in prev["tactic_ids"]:
                        prev["tactic_ids"].append(tid)
                        prev["tactic_names"].append(name)
                continue
            techniques[t["id"]] = dict(t)
    for t in techniques.values():
        t["own_name"] = t["name"]
        parent = techniques.get(t["parent"]) if t["parent"] else None
        if parent:
            t["name"] = f"{parent.get('own_name', parent['name'])}: {t['own_name']}"
            # A sub-technique inherits its parent's tactics when it lists none.
            if not t["tactic_ids"]:
                t["tactic_ids"], t["tactic_names"] = (
                    list(parent["tactic_ids"]),
                    list(parent["tactic_names"]),
                )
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
    for key, version in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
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


def write_manifest(root: str, vdir: str, manifest: dict) -> None:
    with confined_open(root, os.path.join(vdir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=1, sort_keys=True)


def write_file(root: str, path: str, data: bytes) -> dict:
    with confined_open(root, path, "wb") as f:
        f.write(data)
    return {"name": os.path.basename(path), "sha256": sha256_bytes(data), "bytes": len(data)}


def switch_current(sdir: str, version: str) -> None:
    link = os.path.join(sdir, "current")
    tmp = link + ".tmp"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    os.symlink(safe_name(version), tmp)
    os.replace(tmp, link)


def file_entry(root: str, path: str) -> dict:
    with confined_open(root, path, "rb") as f:
        data = f.read()
    return {"name": os.path.basename(path), "sha256": sha256_bytes(data), "bytes": len(data)}


def version_dir(root: str, source: str, version: str) -> tuple[str, str]:
    sdir = os.path.join(root, "upstream", source)
    vdir = os.path.join(sdir, safe_name(version))
    os.makedirs(confined(root, vdir), exist_ok=True)
    return sdir, vdir


def current_version(root: str, source: str) -> str | None:
    link = os.path.join(root, "upstream", source, "current")
    return os.readlink(link) if os.path.islink(link) else None


def write_status(
    root: str,
    source: str,
    status: str,
    version: str | None = None,
    error: str = "",
    extra: dict | None = None,
) -> dict:
    """DIR/status/<source>.json: the outcome of the last attempt. `synced_at`
    moves only on success (an unchanged upstream is a success)."""
    path = os.path.join(root, "status", f"{safe_name(source)}.json")
    os.makedirs(confined(root, os.path.dirname(path)), exist_ok=True)
    prev: dict = {}
    if os.path.exists(path):
        try:
            with confined_open(root, path) as f:
                prev = json.load(f)
        except (OSError, ValueError):
            prev = {}
    row = {
        **prev,
        "source": source,
        "status": status,
        "last_attempt_at": now(),
        "schedule": SCHEDULE.get(source, ""),
        "stale_after_hours": STALE_AFTER_HOURS.get(source, 204),
    }
    if status in ("ok", "unchanged"):
        row["synced_at"] = row["last_attempt_at"]
        row["last_error"] = ""
        if version:
            row["version"] = version
    else:
        row["last_error"] = error[:500]
    row.update(extra or {})
    with confined_open(root, path + ".tmp", "w") as f:
        json.dump(row, f, indent=1, sort_keys=True)
    os.replace(confined(root, path + ".tmp"), confined(root, path))
    return row


def github_release(api_url: str, tag: str | None) -> dict:
    rels = json.loads(http_get(api_url, headers={"Accept": "application/vnd.github+json"}))
    rels = [r for r in rels if not r.get("draft") and not r.get("prerelease")]
    rel = (
        next((r for r in rels if r.get("tag_name") == tag), None)
        if tag
        else (rels[0] if rels else None)
    )
    if not rel:
        raise ValueError(f"release {tag or 'latest'} not found at {api_url}")
    return rel


def asset_digest(asset: dict) -> str | None:
    """The SHA-256 GitHub records for a release asset (`digest`), if any."""
    d = asset.get("digest") or ""
    if d.startswith("sha256:") and SHA256_HEX.match(d[7:]):
        return d[7:]
    return None


def latest_attack_version() -> str:
    rel = github_release(ATTACK_RELEASES, None)
    m = ATTACK_TAG.match(rel.get("tag_name", ""))
    if not m:
        raise ValueError(
            f"attack-stix-data release tag {rel.get('tag_name')!r} is not vMAJOR.MINOR"
        )
    return m.group(1)


def fetch_attack(root: str, version: str, force: bool = False) -> str:
    """`version` "latest" asks GitHub for the newest attack-stix-data release
    and does nothing when that is already current (the daily release check).
    Release assets carry GitHub's SHA-256 digest; a download that does not
    match it is refused."""
    if version == "latest":
        version = latest_attack_version()
        if not force and current_version(root, "mitre-attack") == version:
            return version + " (unchanged)"
    rel = github_release(ATTACK_RELEASES, f"v{version}")
    assets = {a["name"]: a for a in rel.get("assets") or []}
    sdir, vdir = version_dir(root, "mitre-attack", version)
    files, parsed, urls = [], [], []
    for domain in ATTACK_DOMAINS:
        asset = assets.get(f"{domain}.json")
        url = asset["browser_download_url"] if asset else ATTACK_RAW.format(v=version, d=domain)
        data = http_get(url)
        want = asset_digest(asset) if asset else None
        got = sha256_bytes(data)
        if want and got != want:
            raise ValueError(f"{domain} {version}: sha256 {got} != release digest {want}")
        bundle = json.loads(data)
        if bundle.get("type") != "bundle":
            raise ValueError(f"{url}: not a STIX bundle")
        entry = write_file(root, os.path.join(vdir, f"{domain}-{version}.json"), data)
        files.append(
            {**entry, "url": url, "verified": "release-digest" if want else "none-offered"}
        )
        urls.append(url)
        parsed.append(parse_attack_bundle(bundle, domain))
    compact = merge_attack(parsed)
    cpath = os.path.join(vdir, "attack-compact.json")
    files.append(write_file(root, cpath, json.dumps(compact, sort_keys=True).encode()))
    write_manifest(
        root,
        vdir,
        {
            "source": "mitre-attack",
            "upstream": "mitre-attack/attack-stix-data",
            "version": version,
            "upstream_release": f"v{version}",
            "upstream_published_at": rel.get("published_at", ""),
            "retrieved_at": now(),
            "urls": urls,
            "files": files,
            "licence": ATTACK_LICENCE,
            "counts": {
                "tactics": len(compact["tactics"]),
                "techniques": len(compact["techniques"]),
            },
        },
    )
    switch_current(sdir, version)
    return version


def fetch_cvelist(root: str, release: str | None) -> str:
    def midnight(r: dict) -> dict | None:
        return next(
            (
                a
                for a in r.get("assets") or []
                if a["name"].endswith(("all_CVEs_at_midnight.zip.zip", "all_CVEs_at_midnight.zip"))
            ),
            None,
        )

    if release:
        rel = github_release(CVE_RELEASES, release)
    else:
        # cvelistV5 publishes hourly; only some releases carry the full
        # "all CVEs at midnight" archive: the newest one that does.
        rels = json.loads(http_get(CVE_RELEASES, headers={"Accept": "application/vnd.github+json"}))
        rel = next((r for r in rels if not r.get("draft") and midnight(r)), None)
        if not rel:
            raise ValueError("no cvelistV5 release with an all_CVEs_at_midnight asset")
    asset = midnight(rel)
    if not asset:
        raise ValueError(f"cvelistV5 {rel.get('tag_name')}: no all_CVEs_at_midnight asset")
    version = safe_name(rel["tag_name"])
    sdir, vdir = version_dir(root, "cvelistV5", version)
    zpath = os.path.join(vdir, safe_name(asset["name"]))
    digest, size = http_get_to(asset["browser_download_url"], root, zpath)
    if size != asset["size"]:
        raise ValueError(f"cvelistV5 asset size {size} != release {asset['size']}")
    want = asset_digest(asset)
    if want and digest != want:
        raise ValueError(f"cvelistV5 {version}: sha256 {digest} != release digest {want}")
    rows = 0
    states: dict[str, int] = {}
    out_path = os.path.join(vdir, "cve-index.jsonl.gz")
    with (
        zipfile.ZipFile(confined(root, zpath)) as zf,
        gzip.open(confined(root, out_path + ".part"), "wt") as out,
    ):
        for row in iter_cvelist_zip(zf):
            out.write(json.dumps(row, sort_keys=True) + "\n")
            rows += 1
            states[row["state"]] = states.get(row["state"], 0) + 1
    os.replace(confined(root, out_path + ".part"), confined(root, out_path))
    if rows < 100000:
        raise ValueError(f"cvelistV5 {version}: only {rows} records, refusing")
    # The 680 MB archive is not kept: its digest and URL are, and the release
    # stays downloadable upstream for re-verification.
    os.unlink(confined(root, zpath))
    write_manifest(
        root,
        vdir,
        {
            "source": "cvelistV5",
            "upstream": "CVEProject/cvelistV5",
            "version": version,
            "upstream_release": version,
            "upstream_published_at": rel.get("published_at", ""),
            "retrieved_at": now(),
            "urls": [asset["browser_download_url"]],
            "files": [
                {
                    "name": asset["name"],
                    "sha256": digest,
                    "bytes": size,
                    "kept": False,
                    "verified": "release-digest" if want else "release-size",
                },
                file_entry(root, out_path),
            ],
            "licence": CVE_LICENCE,
            "counts": {"records": rows, **{f"state_{k.lower()}": v for k, v in states.items()}},
        },
    )
    switch_current(sdir, version)
    return version


def fetch_kev(root: str) -> str:
    data = http_get(KEV_URL)
    catalog = json.loads(data)
    version = safe_name(catalog.get("catalogVersion") or dt.date.today().isoformat())
    count = catalog.get("count")
    if count is not None and count != len(catalog.get("vulnerabilities") or []):
        raise ValueError(f"KEV count {count} != {len(catalog['vulnerabilities'])} rows")
    sdir, vdir = version_dir(root, "cisa-kev", version)
    entry = write_file(root, os.path.join(vdir, "known_exploited_vulnerabilities.json"), data)
    write_manifest(
        root,
        vdir,
        {
            "source": "cisa-kev",
            "upstream": "CISA Known Exploited Vulnerabilities",
            "version": version,
            "upstream_release": version,
            "upstream_published_at": catalog.get("dateReleased", ""),
            "retrieved_at": now(),
            "urls": [KEV_URL],
            "files": [{**entry, "url": KEV_URL, "verified": "catalog-count"}],
            "licence": KEV_LICENCE,
            "counts": {"vulnerabilities": len(catalog.get("vulnerabilities") or [])},
        },
    )
    switch_current(sdir, version)
    return version


def parse_epss(text: str) -> tuple[dict, dict[str, tuple[float, float]]]:
    """(header, {cve: (epss, percentile)}) of the EPSS daily CSV. The first
    line is a comment `#model_version:v2025.03.14,score_date:...`, the second
    the column header `cve,epss,percentile`."""
    lines = text.splitlines()
    header: dict = {}
    if lines and lines[0].startswith("#"):
        for part in lines[0][1:].split(","):
            k, _, v = part.partition(":")
            header[k.strip()] = v.strip()
        lines = lines[1:]
    if not lines or lines[0].strip().lower() != "cve,epss,percentile":
        raise ValueError("EPSS: unexpected column header")
    scores = {}
    for line in lines[1:]:
        cid, _, rest = line.partition(",")
        epss, _, pct = rest.partition(",")
        cid = cid.strip().upper()
        if not CVE_ID.match(cid):
            continue
        e, p = float(epss), float(pct)
        if not (0.0 <= e <= 1.0 and 0.0 <= p <= 1.0):
            raise ValueError(f"EPSS: {cid} score out of range")
        scores[cid] = (e, p)
    return header, scores


def fetch_epss(root: str) -> str:
    """No checksum or signature is published for the EPSS file; its SHA-256
    is recorded, the content is parsed and range-checked before `current` moves."""
    data = http_get(EPSS_URL)
    text = gzip.decompress(data).decode("utf-8")
    header, scores = parse_epss(text)
    if len(scores) < 100000:
        raise ValueError(f"EPSS: only {len(scores)} scores, refusing")
    score_date = header.get("score_date", "")[:10] or dt.date.today().isoformat()
    version = safe_name(score_date)
    if current_version(root, "epss") == version:
        return version + " (unchanged)"
    sdir, vdir = version_dir(root, "epss", version)
    entry = write_file(root, os.path.join(vdir, "epss_scores.csv.gz"), data)
    write_manifest(
        root,
        vdir,
        {
            "source": "epss",
            "upstream": "FIRST EPSS (Empirical Security)",
            "version": version,
            "upstream_release": header.get("model_version", ""),
            "upstream_published_at": header.get("score_date", ""),
            "retrieved_at": now(),
            "urls": [EPSS_URL],
            "files": [{**entry, "url": EPSS_URL, "verified": "none-offered"}],
            "licence": EPSS_LICENCE,
            "counts": {"scores": len(scores)},
        },
    )
    switch_current(sdir, version)
    return version


def fetch_nvd(root: str, ids_file: str, pause: float) -> str:
    with confined_open(root, ids_file) as fh:
        ids = sorted({line.strip().upper() for line in fh if CVE_ID.match(line.strip().upper())})
    version = dt.date.today().isoformat()
    sdir, vdir = version_dir(root, "nvd", version)
    path = os.path.join(vdir, "cvss.jsonl")
    found, unavailable = 0, []
    with confined_open(root, path + ".part", "w") as out:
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
    os.replace(confined(root, path + ".part"), confined(root, path))
    write_manifest(
        root,
        vdir,
        {
            "source": "nvd",
            "upstream": "NVD API 2.0",
            "version": version,
            "upstream_release": version,
            "retrieved_at": now(),
            "urls": [NVD_URL.replace("{id}", "<id>")],
            "files": [file_entry(root, path)],
            "licence": NVD_LICENCE,
            "counts": {"requested": len(ids), "with_cvss": found, "unavailable": len(unavailable)},
            "unavailable": unavailable,
        },
    )
    switch_current(sdir, version)
    return version


def _csv_rows(text: str):
    import csv

    body = [line for line in text.splitlines() if line and not line.startswith("#")]
    return csv.reader(body, skipinitialspace=True)


def parse_urlhaus(text: str) -> list[dict]:
    """id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter"""
    out = []
    for r in _csv_rows(text):
        if len(r) < 8 or not r[2].startswith(("http://", "https://")):
            continue
        out.append(
            {
                "type": "url",
                "value": r[2],
                "first_seen": r[1],
                "status": r[3],
                "threat": r[5],
                "tags": [t for t in r[6].split(",") if t],
                "reference": r[7],
            }
        )
    return out


def parse_threatfox(text: str) -> list[dict]:
    """first_seen_utc,ioc_id,ioc_value,ioc_type,threat_type,fk_malware,malware_alias,
    malware_printable,last_seen_utc,confidence_level,reference,tags,anonymous,reporter"""
    kinds = {
        "ip:port": "ip:port",
        "domain": "domain",
        "url": "url",
        "md5_hash": "md5",
        "sha256_hash": "sha256",
        "sha1_hash": "sha1",
    }
    out = []
    for r in _csv_rows(text):
        if len(r) < 12 or r[3] not in kinds:
            continue
        out.append(
            {
                "type": kinds[r[3]],
                "value": r[2],
                "first_seen": r[0],
                "last_seen": r[8],
                "threat": r[4],
                "malware": r[7],
                "confidence": int(r[9]) if r[9].isdigit() else None,
                "reference": r[10],
                "tags": [t for t in r[11].split(",") if t],
            }
        )
    return out


def parse_malwarebazaar(text: str) -> list[dict]:
    """first_seen_utc,sha256_hash,md5_hash,sha1_hash,reporter,file_name,file_type_guess,
    mime_type,signature,clamav,vtpercent,imphash,ssdeep,tlsh"""
    out = []
    for r in _csv_rows(text):
        if len(r) < 9 or not SHA256_HEX.match(r[1].lower()):
            continue
        out.append(
            {
                "type": "sha256",
                "value": r[1].lower(),
                "first_seen": r[0],
                "md5": r[2],
                "file_type": r[6],
                "malware": "" if r[8] in ("n/a", "") else r[8],
                "reference": f"https://bazaar.abuse.ch/sample/{r[1].lower()}/",
            }
        )
    return out


ABUSECH_PARSERS = {
    "urlhaus": parse_urlhaus,
    "threatfox": parse_threatfox,
    "malwarebazaar": parse_malwarebazaar,
}


def read_key(path: str | None) -> str:
    """The abuse.ch Auth-Key (root 0600 file). Never printed or logged: the
    URL that carries it only appears in error messages through redact()."""
    if not path or not os.path.isfile(path):
        return ""
    with open(path, encoding="utf-8") as f:  # an operator-owned secret file, not under --root
        key = f.read().strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", key):
        raise ValueError("abuse.ch key file does not hold a key")
    return key


def fetch_abusech(root: str, feed: str, key: str) -> str:
    if not key:
        raise PermissionError("no abuse.ch Auth-Key (see docs/OPERATIONS.md, upstream feeds)")
    url = ABUSECH_EXPORTS[feed].format(key=key)
    try:
        data = http_get_retry(url, timeout=120)
    except urllib.error.HTTPError as e:
        raise ValueError(f"{feed}: HTTP {e.code} from the export") from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise OSError(f"{feed}: {type(getattr(e, 'reason', e)).__name__}") from None
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            data = zf.read(zf.namelist()[0])
    rows = ABUSECH_PARSERS[feed](data.decode("utf-8", "replace"))
    if not rows:
        raise ValueError(f"{feed}: the export holds no parseable rows")
    version = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H%MZ")
    sdir, vdir = version_dir(root, feed, version)
    entry = write_file(
        root, os.path.join(vdir, "iocs.json"), json.dumps(rows, sort_keys=True).encode()
    )
    write_manifest(
        root,
        vdir,
        {
            "source": feed,
            "upstream": f"abuse.ch {feed}",
            "version": version,
            "upstream_release": version,
            "retrieved_at": now(),
            "urls": [ABUSECH_EXPORTS[feed].replace("{key}", "<auth-key>")],
            "files": [{**entry, "raw_sha256": sha256_bytes(data), "verified": "none-offered"}],
            "licence": ABUSECH_LICENCE,
            "counts": {"iocs": len(rows)},
        },
    )
    switch_current(sdir, version)
    return version


# --------------------------------------------------------------------------
# Elasticsearch (load / observed)
# --------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, "redirect refused: Elasticsearch never redirects", headers, fp
        )


# The cluster is only reached through the shim on the internal ES client
# network (docs/elasticsearch-security.md); any other host is refused.
ES_HOSTS = {h for h in os.environ.get("ES_ALLOWED_HOSTS", "elasticsearch").split(",") if h}


def checked_es_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if (
        parts.scheme != "https"
        or parts.hostname not in ES_HOSTS
        or parts.username
        or parts.password
    ):
        raise ValueError(
            f"refusing Elasticsearch URL {parts.scheme}://{parts.hostname}: only https to {sorted(ES_HOSTS)}"
        )
    return url.rstrip("/")


class Es:
    def __init__(self, url: str, auth: str, cafile: str | None):
        self.url = checked_es_url(url)
        self.auth = "Basic " + base64.b64encode(auth.encode()).decode()
        self.ctx = (
            ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        )
        if cafile:
            self.ctx.check_hostname = False
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.ctx), _NoRedirect
        )

    def req(self, method: str, path: str, body=None, ndjson: str | None = None, timeout: int = 600):
        if not path.startswith("/") or "://" in path:
            raise ValueError(f"refusing Elasticsearch path {path[:80]!r}")
        data = (
            ndjson.encode()
            if ndjson is not None
            else (json.dumps(body).encode() if body is not None else None)
        )
        ctype = "application/x-ndjson" if ndjson is not None else "application/json"
        r = urllib.request.Request(
            self.url + path,
            method=method,
            data=data,
            headers={"Content-Type": ctype, "Authorization": self.auth},
        )
        with self.opener.open(r, timeout=timeout) as resp:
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
                raise RuntimeError(
                    f"bulk into {index}: {len(bad)} errors, first {json.dumps(bad[0])[:400]}"
                )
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
    and agents just as well. The real cluster only answers on the apiary-es overlay,
    https://elasticsearch:9200, and wants credentials. The probe sends none, so a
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
    if number == "7.17.9" or (
        isinstance(doc, dict) and doc.get("cluster_name") == "nexusai-logging-prod"
    ):
        raise SystemExit(
            f"refusing {host}: it answers as Elasticsearch 7.17.9, cluster 'nexusai-logging-prod', "
            "which is the multipot decoy (#4012), not the real cluster. The real cluster is only "
            "reached on the apiary-es overlay, https://elasticsearch:9200, with credentials "
            "(docs/elasticsearch-security.md)."
        )


# --- end es decoy guard ---


def es_from_env() -> Es:
    url = os.environ.get("ES_URL", "https://elasticsearch:9200")
    refuse_es_decoy(url)
    cred = os.environ.get("ES_USER", "") + ":" + os.environ.get("ES_PASS", "")
    rc = os.environ.get("ES_CURLRC")
    if rc:
        with open(rc, encoding="utf-8") as f:  # the operator's 0600 curl config, not data
            m = re.search(r'user\s*=\s*"([^"]+)"', f.read())
        cred = m.group(1) if m else cred
    return Es(url, cred, os.environ.get("ES_CA") or None)


def current_dir(root: str, source: str) -> str | None:
    link = os.path.join(root, "upstream", source, "current")
    if not os.path.exists(link):
        return None
    return confined(os.path.join(root, "upstream", source), link)


def read_json(root: str, path: str):
    with confined_open(root, path) as f:
        return json.load(f)


def read_manifest(root: str, vdir: str) -> dict:
    return read_json(root, os.path.join(vdir, "manifest.json"))


def attack_docs(compact: dict, version: str):
    for t in compact["tactics"].values():
        yield f"tactic:{t['id']}", {**t, "attack_version": version}
    for t in compact["techniques"].values():
        yield (
            f"technique:{t['id']}",
            {**t, "attack_version": version, "current": not (t["revoked"] or t["deprecated"])},
        )


def cve_docs(
    index_path: str,
    version: str,
    kev: dict[str, dict],
    kev_version: str,
    cvss: dict[str, dict],
    nvd_version: str,
    epss: dict[str, tuple[float, float]] | None = None,
    epss_version: str = "",
    root: str | None = None,
):
    with gzip.open(confined(root, index_path) if root else index_path, "rt") as f:
        for line in f:
            row = json.loads(line)
            doc = {
                **row,
                "cvelist_version": version,
                "valid": row["state"] == "PUBLISHED",
                "kev": False,
            }
            k = kev.get(row["id"])
            if k:
                doc.update(k)
            if kev_version:
                doc["kev_version"] = kev_version
            c = cvss.get(row["id"])
            if c:
                doc.update(c)
                doc["nvd_version"] = nvd_version
            e = (epss or {}).get(row["id"])
            if e:
                doc["epss_score"], doc["epss_percentile"] = e
                doc["epss_version"] = epss_version
            yield row["id"], doc


def ioc_index_fields(row: dict) -> dict:
    """The typed lookup keys of one indicator row (#4339 feeds-2): `network` (an
    ip_range, the match field of the range enrich policy that tags events by
    source address), `sha256`, `domain`, `ja3` and `cert_sha1`. A row without a
    matchable value (md5, a URL with an IP host) simply carries none."""
    t, v = row.get("type", ""), str(row.get("value", ""))
    out: dict = {}
    try:
        if t in ("ip", "ip:port"):
            ip = ipaddress.ip_address(
                v.rsplit(":", 1)[0] if t == "ip:port" and v.count(":") == 1 else v
            )
            out["network"] = f"{ip}/{32 if ip.version == 4 else 128}"
        elif t == "cidr":
            out["network"] = str(ipaddress.ip_network(v, strict=False))
    except ValueError:
        pass
    if t == "sha256" and SHA256_HEX.match(v.lower()):
        out["sha256"] = v.lower()
    elif t == "domain":
        out["domain"] = v.lower().strip(".")
    elif t == "url":
        try:
            host = (urllib.parse.urlsplit(v).hostname or "").lower()
        except ValueError:
            host = ""  # a captured URL can be malformed ("http://[bad/x"): no domain key, never a failed load
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if host:
                out["domain"] = host
    elif t == "ja3" and re.fullmatch(r"[0-9a-f]{32}", v.lower()):
        out["ja3"] = v.lower()
    elif t == "cert_sha1" and re.fullmatch(r"[0-9a-f]{40}", v.lower()):
        out["cert_sha1"] = v.lower()
    return out


# What a match on an abuse.ch export means for an event (the feeds-2 sources
# carry their own `verdict` per row).
ABUSECH_VERDICT = "malicious"


def ioc_docs(rows: list[dict], source: str, version: str):
    for r in rows:
        key = hashlib.sha256(
            f"{r['type']}|{r['value']}|{r.get('pulse_id', '')}".encode()
        ).hexdigest()[:32]
        yield (
            f"{source}:{key}",
            {
                "verdict": ABUSECH_VERDICT,
                **r,
                **ioc_index_fields(r),
                "source": source,
                "ioc_version": version,
            },
        )


def require_indices(es: Es, indices=(ATTACK_INDEX, CVE_INDEX, META_INDEX)) -> None:
    """The knowledge indices are created by elasticsearch-setup.sh with fixed
    mappings (keyword ids the enrich policies match on). A bulk into a missing
    one would let Elasticsearch create it with dynamic mappings (text ids), so
    the load stops instead (seen on the first live load, 2026-12-04)."""
    for index in indices:
        try:
            es.req("GET", f"/{index}/_mapping")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise RuntimeError(
                    f"{index} does not exist; run elasticsearch-setup.sh (honeypot-init) first"
                ) from None
            raise


def meta_doc(man: dict, status: dict | None, rows: int | None) -> dict:
    """One apiary-knowledge-meta-v1 row: the manifest plus the freshness fields."""
    doc = {**man}
    if rows is not None:
        doc["loaded_at"], doc["loaded_rows"] = now(), rows
    st = status or {}
    for k in (
        "status",
        "last_attempt_at",
        "synced_at",
        "last_error",
        "schedule",
        "stale_after_hours",
    ):
        if k in st:
            doc[k] = st[k]
    doc.setdefault("synced_at", man.get("retrieved_at", ""))
    doc.setdefault("status", "ok")
    doc.setdefault("stale_after_hours", STALE_AFTER_HOURS.get(man.get("source", ""), 204))
    return doc


def read_statuses(dirs: list[str]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            if name.endswith(".json"):
                try:
                    row = read_json(d, os.path.join(d, name))
                except (OSError, ValueError):
                    continue
                if isinstance(row, dict) and row.get("source"):
                    out[row["source"]] = row
    return out


def load(
    root: str, es: Es, extra_status: list[str] | None = None, status_only: bool = False
) -> dict:
    require_indices(es)
    report: dict = {}
    statuses = read_statuses([os.path.join(root, "status"), *(extra_status or [])])
    if status_only:
        push_statuses(es, statuses, report)
        return report
    adir = current_dir(root, "mitre-attack")
    if adir:
        man = read_manifest(root, adir)
        compact = read_json(root, os.path.join(adir, "attack-compact.json"))
        n = es.bulk(ATTACK_INDEX, attack_docs(compact, man["version"]))
        es.req("POST", f"/{ATTACK_INDEX}/_refresh")
        es.req(
            "POST",
            f"/{ATTACK_INDEX}/_delete_by_query?refresh=true",
            {"query": {"bool": {"must_not": [{"term": {"attack_version": man["version"]}}]}}},
        )
        es.req(
            "PUT",
            f"/{META_INDEX}/_doc/mitre-attack?refresh=true",
            meta_doc(man, statuses.get("mitre-attack"), n),
        )
        report["mitre-attack"] = {"version": man["version"], "rows": n}
    cdir = current_dir(root, "cvelistV5")
    if cdir:
        man = read_manifest(root, cdir)
        kev, kev_version, kdir = {}, "", current_dir(root, "cisa-kev")
        if kdir:
            kman = read_manifest(root, kdir)
            kev_version = kman["version"]
            kev = kev_rows(
                read_json(root, os.path.join(kdir, "known_exploited_vulnerabilities.json"))
            )
            es.req(
                "PUT",
                f"/{META_INDEX}/_doc/cisa-kev?refresh=true",
                meta_doc(kman, statuses.get("cisa-kev"), len(kev)),
            )
            report["cisa-kev"] = {"version": kev_version, "rows": len(kev)}
        cvss, nvd_version, ndir = {}, "", current_dir(root, "nvd")
        if ndir:
            nman = read_manifest(root, ndir)
            nvd_version = nman["version"]
            with confined_open(root, os.path.join(ndir, "cvss.jsonl")) as f:
                for line in f:
                    row = json.loads(line)
                    cvss[row.pop("id")] = row
            es.req(
                "PUT",
                f"/{META_INDEX}/_doc/nvd?refresh=true",
                meta_doc(nman, statuses.get("nvd"), len(cvss)),
            )
            report["nvd"] = {"version": nvd_version, "rows": len(cvss)}
        epss, epss_version, edir = {}, "", current_dir(root, "epss")
        if edir:
            eman = read_manifest(root, edir)
            epss_version = eman["version"]
            with confined_open(root, os.path.join(edir, "epss_scores.csv.gz"), "rb") as f:
                _, epss = parse_epss(gzip.decompress(f.read()).decode("utf-8"))
            es.req(
                "PUT",
                f"/{META_INDEX}/_doc/epss?refresh=true",
                meta_doc(eman, statuses.get("epss"), len(epss)),
            )
            report["epss"] = {"version": epss_version, "rows": len(epss)}
        n = es.bulk(
            CVE_INDEX,
            cve_docs(
                os.path.join(cdir, "cve-index.jsonl.gz"),
                man["version"],
                kev,
                kev_version,
                cvss,
                nvd_version,
                epss,
                epss_version,
                root=root,
            ),
        )
        es.req("POST", f"/{CVE_INDEX}/_refresh")
        es.req(
            "POST",
            f"/{CVE_INDEX}/_delete_by_query?refresh=true&conflicts=proceed",
            {"query": {"bool": {"must_not": [{"term": {"cvelist_version": man["version"]}}]}}},
            timeout=3600,
        )
        es.req(
            "PUT",
            f"/{META_INDEX}/_doc/cvelistV5?refresh=true",
            meta_doc(man, statuses.get("cvelistV5"), n),
        )
        report["cvelistV5"] = {"version": man["version"], "rows": n}
    ioc_ready = True
    try:
        require_indices(es, (IOC_INDEX,))
    except RuntimeError:
        ioc_ready = False  # an older honeypot-init: CVE/ATT&CK still load
    for feed in ABUSECH_EXPORTS:
        fdir = current_dir(root, feed)
        if not (fdir and ioc_ready):
            continue
        fman = read_manifest(root, fdir)
        rows = read_json(root, os.path.join(fdir, "iocs.json"))
        n = es.bulk(IOC_INDEX, ioc_docs(rows, feed, fman["version"]))
        es.req("POST", f"/{IOC_INDEX}/_refresh")
        es.req(
            "POST",
            f"/{IOC_INDEX}/_delete_by_query?refresh=true&conflicts=proceed",
            {
                "query": {
                    "bool": {
                        "filter": [{"term": {"source": feed}}],
                        "must_not": [{"term": {"ioc_version": fman["version"]}}],
                    }
                }
            },
        )
        es.req(
            "PUT", f"/{META_INDEX}/_doc/{feed}?refresh=true", meta_doc(fman, statuses.get(feed), n)
        )
        report[feed] = {"version": fman["version"], "rows": n}
    push_statuses(es, statuses, report)
    for policy in (ATTACK_POLICY, CVE_POLICY):
        es.req("POST", f"/_enrich/policy/{policy}/_execute?wait_for_completion=true", timeout=3600)
        report.setdefault("policies", []).append(policy)
    return report


STATUS_FIELDS = (
    "source",
    "status",
    "last_attempt_at",
    "synced_at",
    "last_error",
    "schedule",
    "stale_after_hours",
    "version",
    "upstream",
    "upstream_release",
    "upstream_published_at",
    "retrieved_at",
    "licence",
    "counts",
    "kind",
    "quota",
)


def push_statuses(es: Es, statuses: dict[str, dict], report: dict) -> None:
    """Freshness of every source with a status file that the data load above
    did not already write (failed or disabled fetches, the rule feeds, the
    Sigma run, the VPS Suricata rules): merged into its meta row, so a failure
    shows next to the version still loaded."""
    for source, st in statuses.items():
        if source in report or st.get("owner") == "reputation":
            continue  # the reputation feeds and lookup services load their own rows (upstream-reputation-feeds.py load)
        fields = {k: v for k, v in st.items() if k in STATUS_FIELDS}
        if source in STALE_AFTER_HOURS and "version" in fields:
            fields.pop("version")  # the loaded version is the manifest's, written by the data load
        es.req(
            "POST",
            f"/{META_INDEX}/_update/{urllib.parse.quote(safe_name(source), safe='')}?refresh=true",
            {"doc": fields, "doc_as_upsert": True},
        )
        report[source] = {"status": st.get("status")}


def observed(es: Es, root: str, out: str) -> int:
    body = {"size": 0, "aggs": {"v": {"terms": {"field": "vulnerability.id", "size": 10000}}}}
    res = es.req(
        "POST",
        "/honeypot-v2-*,suricata-v2-*,zeek-v1-*,zeek-proxy-v1-*,huginn-v1-*,traefik-v1-*,portbridge-v2-*/_search",
        body,
    )
    ids = sorted(b["key"] for b in res["aggregations"]["v"]["buckets"] if CVE_ID.match(b["key"]))
    with confined_open(root, os.path.join(root, out) if not os.path.isabs(out) else out, "w") as f:
        f.write("\n".join(ids) + ("\n" if ids else ""))
    return len(ids)


def redact(text: str, key: str) -> str:
    return text.replace(key, "<auth-key>") if key else text


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--root", required=True)
    f.add_argument("--sources", default="mitre-attack,cvelistV5,cisa-kev")
    f.add_argument(
        "--attack-version",
        default="20.1",
        help='an attack-stix-data version, or "latest" (fetch only on a new release)',
    )
    f.add_argument(
        "--force",
        action="store_true",
        help="fetch even when the upstream version is already current",
    )
    f.add_argument("--cve-release", default=None, help="cvelistV5 release tag; default the newest")
    f.add_argument(
        "--nvd-ids", default=None, help="file of CVE ids for the nvd source (inside --root)"
    )
    f.add_argument(
        "--nvd-pause",
        type=float,
        default=6.5,
        help="seconds between NVD requests (public limit 5 per 30 s)",
    )
    f.add_argument("--abusech-key-file", default="/etc/apiary/abusech-auth-key")
    l_ = sub.add_parser("load")
    l_.add_argument("--root", required=True)
    l_.add_argument(
        "--extra-status", action="append", default=[], help="another status directory (rule feeds)"
    )
    l_.add_argument(
        "--status-only",
        action="store_true",
        help="only push the freshness rows (after a fetch or a Sigma run)",
    )
    o = sub.add_parser("observed")
    o.add_argument("--root", required=True)
    o.add_argument("--out", required=True, help="output file inside --root")
    a = p.parse_args(argv)
    key = ""
    failed = False
    try:
        if a.cmd == "fetch":
            done = {}
            for source in [s.strip() for s in a.sources.split(",") if s.strip()]:
                try:
                    if source == "mitre-attack":
                        version = fetch_attack(a.root, a.attack_version, a.force)
                    elif source == "cvelistV5":
                        version = fetch_cvelist(a.root, a.cve_release)
                    elif source == "cisa-kev":
                        version = fetch_kev(a.root)
                    elif source == "epss":
                        version = fetch_epss(a.root)
                    elif source == "nvd":
                        if not a.nvd_ids:
                            p.error("--nvd-ids is required for the nvd source")
                        version = fetch_nvd(a.root, a.nvd_ids, a.nvd_pause)
                    elif source in ABUSECH_EXPORTS:
                        key = key or read_key(a.abusech_key_file)
                        version = fetch_abusech(a.root, source, key)
                    else:
                        p.error(f"unknown source {source}")
                except PermissionError as e:
                    write_status(a.root, source, "disabled", error=str(e))
                    done[source] = "disabled"
                    continue
                except (
                    urllib.error.URLError,
                    ValueError,
                    RuntimeError,
                    OSError,
                    zipfile.BadZipFile,
                    KeyError,
                    StopIteration,
                ) as e:
                    msg = redact(str(e), key)
                    write_status(a.root, source, "failed", error=msg)
                    print(f"upstream-knowledge-sync: fetch {source} failed: {msg}", file=sys.stderr)
                    done[source] = "failed"
                    failed = True
                    continue
                unchanged = version.endswith(" (unchanged)")
                write_status(
                    a.root,
                    source,
                    "unchanged" if unchanged else "ok",
                    version.replace(" (unchanged)", ""),
                )
                done[source] = version
            print(json.dumps({"fetched": done}))
        elif a.cmd == "load":
            print(json.dumps(load(a.root, es_from_env(), a.extra_status, a.status_only)))
        else:
            print(json.dumps({"observed": observed(es_from_env(), a.root, a.out)}))
    except (urllib.error.URLError, ValueError, RuntimeError, OSError, zipfile.BadZipFile) as e:
        print(f"upstream-knowledge-sync: {a.cmd} failed: {redact(str(e), key)}", file=sys.stderr)
        return 2
    return 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
