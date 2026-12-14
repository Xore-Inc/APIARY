#!/usr/bin/env python3
"""Reputation feeds and lookup services (#4339 follow-up, "feeds-2").

Builds on scripts/upstream-knowledge-sync.py (same versioned store
`DIR/upstream/<source>/<version>/`, manifests, status files, ES helpers) and
adds two kinds of upstream source:

  feeds     downloads, one version per change: abuse.ch Feodo Tracker and
            SSLBL (with the abuse.ch Auth-Key), Spamhaus DROP/EDROP, FireHOL
            level1, ET compromised IPs, blocklist.de, CINS Army, the Tor exit
            list, DShield, OpenPhish community, and the CIRCL and Botvrij.eu
            MISP OSINT feeds. Each is parsed into indicator rows
            (ip / cidr / domain / url / sha256 / ja3 / cert_sha1) that
            `load` puts in apiary-knowledge-ioc-v1, the table the ingest
            pipeline `apiary-reputation-enrich` matches events against.
  lookups   per-indicator reputation from AbuseIPDB, AlienVault OTX, CrowdSec
            CTI, GreyNoise Community, VirusTotal (public), Hybrid Analysis,
            MalShare, Pulsedive, URLScan and Shodan InternetDB.

Lookup rules (enforced here, not by convention):

  * only IP addresses, SHA-256 hashes and (where the service is lookup-only)
    domain names are ever sent. There is no code path that uploads a file or
    submits a URL for scanning: only the read endpoints below are called
    (VirusTotal GET /ip_addresses|files|domains, URLScan GET /search, Hybrid
    Analysis GET /overview, Pulsedive indicator.php, MalShare details, ...);
  * never the fleet's own addresses, private / reserved ranges, or the fleet's
    own domains (`lookupable_*`), checked again at the moment of the call;
  * results are cached in SQLite with a TTL per source (a shorter one for
    "not found"); a fresh cache entry is never looked up again;
  * a persistent queue per provider with a daily (or weekly) budget, a pacing
    interval, exponential backoff on 429 / 5xx / timeouts (Retry-After
    honoured) and a stop on a rejected key until the key file changes;
  * keys are read from root 0600 files, only ever placed in a request header
    or, for the two providers that accept nothing else (MalShare, Pulsedive),
    in the query string of one HTTPS request; never in argv, logs, status
    files or error text (messages are built without the URL).

Commands:

  validate  [--key-dir D]            one harmless call per key, valid / invalid
                                     / rate-limited, no key in the output
  fetch     --root R [--sources ..]  feeds into R/upstream/<source>/<version>/
  candidates --out FILE              (ES client network) public source IPs,
                                     payload hashes and DNS-decoy domains seen
  lookup    --root R --candidates F  (host with internet) queue pass, writes
                                     R/reputation/export/*.jsonl + status files
  load      --root R                 (ES client network) feeds -> ioc index,
                                     lookups -> reputation index, meta rows,
                                     enrich policies executed

Exit status: 0 done, 2 a fetch / load step failed.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def _sibling():
    spec = importlib.util.spec_from_file_location(
        "upstream_knowledge_sync", os.path.join(HERE, "upstream-knowledge-sync.py")
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules["upstream_knowledge_sync"] = mod
    spec.loader.exec_module(mod)
    return mod


K = _sibling()

USER_AGENT = "apiary-reputation-feeds/1"
KEY_DIR = "/etc/apiary"
IOC_INDEX = K.IOC_INDEX
REP_INDEX = "apiary-knowledge-reputation-v1"
META_INDEX = K.META_INDEX
POLICIES = (
    "apiary-ioc-ip-v1",
    "apiary-ioc-sha256-v1",
    "apiary-ioc-ja3-v1",
    "apiary-ioc-certsha1-v1",
    "apiary-reputation-v1",
)
KEEP_VERSIONS = 5
MAX_DOWNLOAD = 160 << 20

# ---------------------------------------------------------------------------
# Feeds (downloads)
# ---------------------------------------------------------------------------

ABUSECH_LICENCE = {
    "name": "abuse.ch terms of use (CC0 data, fair use)",
    "url": "https://abuse.ch/terms-of-use/",
    "notice": "IOC data by abuse.ch.",
}

# source -> definition. `verdict` is what a match means for an event; `urls`
# are fetched in order; `stale` is the window in hours (daily feeds 36).
FEEDS: dict[str, dict] = {
    "feodo-tracker": {
        "upstream": "abuse.ch Feodo Tracker botnet C2 IP blocklist",
        "verdict": "malicious",
        "stale": 36,
        "auth": "abusech",
        "urls": ["https://feodotracker.abuse.ch/downloads/ipblocklist.json"],
        "parser": "feodo",
        "min_rows": 0,
        "licence": {**ABUSECH_LICENCE, "notice": "Feodo Tracker by abuse.ch."},
    },
    "sslbl": {
        "upstream": "abuse.ch SSL Blacklist (JA3 fingerprints, certificate SHA-1, botnet C2 IPs)",
        "verdict": "malicious",
        "stale": 36,
        "auth": "abusech",
        "urls": [
            "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv",
            "https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
            "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
        ],
        "parser": "sslbl",
        "min_rows": 10,
        "licence": {**ABUSECH_LICENCE, "notice": "SSLBL by abuse.ch."},
    },
    "spamhaus-drop": {
        "upstream": "Spamhaus DROP (EDROP is merged into DROP since 2024)",
        "verdict": "malicious",
        "stale": 36,
        "urls": [
            "https://www.spamhaus.org/drop/drop_v4.json",
            "https://www.spamhaus.org/drop/drop_v6.json",
            "https://www.spamhaus.org/drop/edrop.txt",
        ],
        "parser": "spamhaus",
        "min_rows": 100,
        "licence": {
            "name": "Spamhaus DROP terms (free to use to protect your own networks; no redistribution)",
            "url": "https://www.spamhaus.org/drop/",
            "notice": "The Spamhaus Project SLU, DROP list.",
        },
    },
    "firehol-level1": {
        "upstream": "FireHOL level1 netset (dshield, feodo, fullbogons, spamhaus_drop)",
        "verdict": "malicious",
        "stale": 36,
        "urls": [
            "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
        ],
        "parser": "netset",
        "min_rows": 500,
        "licence": {
            "name": "FireHOL blocklist-ipsets (each list keeps the terms of its sources)",
            "url": "https://github.com/firehol/blocklist-ipsets",
            "notice": "FireHOL IP lists, http://iplists.firehol.org/",
        },
    },
    "et-compromised": {
        "upstream": "Emerging Threats compromised IPs",
        "verdict": "malicious",
        "stale": 36,
        "urls": ["https://rules.emergingthreats.net/blockrules/compromised-ips.txt"],
        "parser": "iplist",
        "min_rows": 50,
        "licence": {
            "name": "Emerging Threats Open (BSD)",
            "url": "https://rules.emergingthreats.net/OPEN_download_instructions.html",
            "notice": "Proofpoint Emerging Threats Open.",
        },
    },
    "blocklist-de": {
        "upstream": "blocklist.de all attacker IPs (last 48 h)",
        "verdict": "suspicious",
        "stale": 36,
        "urls": ["https://lists.blocklist.de/lists/all.txt"],
        "parser": "iplist",
        "min_rows": 1000,
        "licence": {
            "name": "blocklist.de export terms (free use, no abuse of the service)",
            "url": "https://www.blocklist.de/en/export.html",
            "notice": "blocklist.de",
        },
    },
    "cins-army": {
        "upstream": "CINS Army list (CI Army bad guys)",
        "verdict": "suspicious",
        "stale": 36,
        "urls": ["https://cinsscore.com/list/ci-badguys.txt"],
        "parser": "iplist",
        "min_rows": 1000,
        "licence": {
            "name": "CINS Score free list (free use)",
            "url": "https://cinsscore.com/",
            "notice": "Collective Intelligence Network Security.",
        },
    },
    "tor-exit": {
        "upstream": "Tor Project bulk exit list",
        "verdict": "suspicious",
        "stale": 36,
        "urls": ["https://check.torproject.org/torbulkexitlist"],
        "parser": "iplist",
        "min_rows": 200,
        "tags": ["tor-exit", "anonymizer"],
        "licence": {
            "name": "Tor Project public relay data (CC0 1.0)",
            "url": "https://metrics.torproject.org/",
            "notice": "The Tor Project.",
        },
    },
    "dshield": {
        "upstream": "DShield / SANS ISC recommended block list",
        "verdict": "suspicious",
        "stale": 36,
        "urls": ["https://feeds.dshield.org/block.txt"],
        "parser": "dshield",
        "min_rows": 5,
        "licence": {
            "name": "DShield data, CC BY-NC-SA 2.5 (attribution, non-commercial)",
            "url": "https://isc.sans.edu/dshield/license.html",
            "notice": "DShield.org / SANS Internet Storm Center.",
        },
    },
    "openphish": {
        "upstream": "OpenPhish community phishing URLs",
        "verdict": "malicious",
        "stale": 36,
        "urls": ["https://openphish.com/feed.txt"],
        "parser": "openphish",
        "min_rows": 10,
        "tags": ["phishing"],
        "licence": {
            "name": "OpenPhish community feed (free, non-commercial use)",
            "url": "https://openphish.com/phishing_feeds.html",
            "notice": "OpenPhish community feed.",
        },
    },
    "misp-circl": {
        "upstream": "CIRCL OSINT feed (MISP)",
        "verdict": "suspicious",
        "stale": 36,
        "misp": "https://www.circl.lu/doc/misp/feed-osint/",
        "urls": [],
        "parser": "misp",
        "min_rows": 100,
        "licence": {
            "name": "CIRCL OSINT feed (TLP:CLEAR / white events, attribution to CIRCL and the event authors)",
            "url": "https://www.circl.lu/doc/misp/feed-osint/",
            "notice": "CIRCL OSINT feed, https://www.circl.lu/",
        },
    },
    "misp-botvrij": {
        "upstream": "Botvrij.eu OSINT feed (MISP)",
        "verdict": "suspicious",
        "stale": 36,
        "misp": "https://www.botvrij.eu/data/feed-osint/",
        "urls": [],
        "parser": "misp",
        "min_rows": 50,
        "licence": {
            "name": "Botvrij.eu terms (free to use, no resale of the data)",
            "url": "https://www.botvrij.eu/",
            "notice": "Copyright cudeso.be, Botvrij.eu.",
        },
    },
}
FEED_SCHEDULE = dict.fromkeys(FEEDS, "daily")
MISP_RECENT_DAYS = 900
MISP_MAX_EVENTS = 500
# One run downloads for at most this long; what it fetched stays in the event
# cache, so a slow server only delays the first complete version by a few runs.
MISP_BUDGET_S = 600
# An event with more indicators than this is a bulk list (one CIRCL event holds
# 270k domains), not an incident: it is recorded as skipped, not loaded.
MISP_MAX_EVENT_ROWS = 20000

LOOKUP_HOSTS = {
    "api.abuseipdb.com",
    "otx.alienvault.com",
    "cti.api.crowdsec.net",
    "api.greynoise.io",
    "www.virustotal.com",
    "hybrid-analysis.com",
    "malshare.com",
    "pulsedive.com",
    "urlscan.io",
    "internetdb.shodan.io",
    "feodotracker.abuse.ch",
    "sslbl.abuse.ch",
    "www.spamhaus.org",
    "rules.emergingthreats.net",
    "lists.blocklist.de",
    "cinsscore.com",
    "check.torproject.org",
    "feeds.dshield.org",
    "openphish.com",
    "www.circl.lu",
    "www.botvrij.eu",
}
K.ALLOWED_HOSTS.update(LOOKUP_HOSTS)


def now_s() -> str:
    return K.now()


def parse_ts(text: str) -> float:
    try:
        return dt.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError):
        return 0.0


def iso(ts: float) -> str:
    return (
        dt.datetime.fromtimestamp(ts, dt.UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


# ---- tiny HTTP layer ------------------------------------------------------


class Resp:
    def __init__(self, status: int, headers: dict, body: bytes):
        self.status, self.headers, self.body = status, headers, body

    def json(self):
        return json.loads(self.body.decode("utf-8", "replace"))


class _Refuse(urllib.request.HTTPRedirectHandler):
    """Keyed calls never follow a redirect: a key must not leave for another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


_KEYED = urllib.request.build_opener(_Refuse)


def http(
    url: str,
    headers: dict | None = None,
    timeout: int = 60,
    keyed: bool = False,
    data: bytes | None = None,
    limit: int = MAX_DOWNLOAD,
) -> Resp:
    """One HTTPS request; a 4xx/5xx answer is returned, not raised. A transport
    problem raises a URLError/OSError whose text never contains the URL."""
    K.checked_url(url)
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, **(headers or {})}, data=data
    )
    opener = _KEYED if keyed else K._OPENER
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(limit + 1)
            if len(body) > limit:
                raise OSError("download larger than the allowed size")
            return Resp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, body)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(1 << 20)
        except OSError:
            body = b""
        return Resp(e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, body)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        reason = getattr(e, "reason", e)
        raise OSError(f"{type(reason).__name__}") from None


# A feed download is one request a day. One stalled connection or one 5xx
# from a CDN edge used to cost the whole day and tripped the freshness alarm
# (#4632: spamhaus-drop, a 300 s read timeout; #4571: urlhaus, one 502).
# So a feed download is retried a few times within the run, each attempt with
# a shorter timeout. Lookups keep their own queue backoff and never use this.
FEED_ATTEMPTS = 3
FEED_TIMEOUT_S = 120
FEED_RETRY_PAUSE_S = 30
FEED_TRANSIENT_STATUS = {429, 500, 502, 503, 504}
_sleep = time.sleep


def http_feed(url: str, headers: dict | None = None, timeout: int = FEED_TIMEOUT_S) -> Resp:
    """`http()` for a feed download: a transport error (timeout, reset) or a
    transient status is retried up to FEED_ATTEMPTS times with a growing pause.
    Returns the last answer, or raises the last transport error."""
    last_err: OSError | None = None
    for attempt in range(1, FEED_ATTEMPTS + 1):
        try:
            r = http(url, headers=headers, timeout=timeout)
        except OSError as e:
            last_err, r = e, None
        if r is not None and r.status not in FEED_TRANSIENT_STATUS:
            return r
        if attempt == FEED_ATTEMPTS:
            break
        why = f"HTTP {r.status}" if r is not None else str(last_err)
        print(
            f"upstream-reputation-feeds: {os.path.basename(urllib.parse.urlsplit(url).path)}"
            f" attempt {attempt}/{FEED_ATTEMPTS} failed ({why}), retrying",
            file=sys.stderr,
        )
        _sleep(FEED_RETRY_PAUSE_S * attempt)
    if r is not None:
        return r
    raise last_err or OSError("no answer")


# ---- address rules --------------------------------------------------------

_NON_PUBLIC = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
        "2001:db8::/32",
        "64:ff9b::/96",
        "::ffff:0:0/96",
    )
]


def own_addresses(extra: str = "") -> set[str]:
    """The fleet's own addresses: HONEYPOT_SELF_IPS / ES_HOME_NET / PUBLIC_IP /
    APIARY_OWN_IPS (comma separated), /etc/apiary/feeds-own-ips and .extra."""
    raw = (
        ",".join(
            os.environ.get(k, "")
            for k in ("HONEYPOT_SELF_IPS", "ES_HOME_NET", "PUBLIC_IP", "APIARY_OWN_IPS")
        )
        + ","
        + extra
    )
    # feeds-own-ips is written by install-upstream-feeds.sh (stacks' .env + this
    # host's addresses); feeds-own-ips.extra is the operator's own list (the VPS's
    # public addresses, ...) and is never overwritten.
    for name in ("feeds-own-ips", "feeds-own-ips.extra"):
        try:
            with open(os.path.join(KEY_DIR, name), encoding="utf-8") as f:  # operator files
                raw += "," + f.read().replace("\n", ",")
        except OSError:
            pass
    out = set()
    for part in raw.split(","):
        part = part.strip().split("/")[0]
        try:
            out.add(str(ipaddress.ip_address(part)))
        except ValueError:
            continue
    return out


def own_domains() -> set[str]:
    raw = os.environ.get("APIARY_OWN_DOMAINS", "")
    try:
        with open(
            os.path.join(KEY_DIR, "feeds-own-domains"), encoding="utf-8"
        ) as f:  # operator file
            raw += "," + f.read().replace("\n", ",")
    except OSError:
        pass
    return {d.strip().lower().strip(".") for d in raw.split(",") if d.strip()}


def lookupable_ip(text: str, own: set[str]) -> bool:
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        return False
    if str(ip) in own or ip.is_multicast or ip.is_unspecified:
        return False
    return not any(ip in net for net in _NON_PUBLIC if net.version == ip.version)


SHA256 = re.compile(r"^[0-9a-f]{64}$")
DOMAIN = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}$"
)
INTERNAL_TLDS = {
    "local",
    "localhost",
    "internal",
    "lan",
    "home",
    "corp",
    "intranet",
    "arpa",
    "invalid",
    "test",
    "example",
    "onion",
}


def lookupable_domain(text: str, owns: set[str]) -> bool:
    d = text.strip().lower().strip(".")
    if not DOMAIN.match(d) or d.rsplit(".", 1)[-1] in INTERNAL_TLDS:
        return False
    try:
        ipaddress.ip_address(d)
        return False
    except ValueError:
        pass
    return not any(d == o or d.endswith("." + o) for o in owns)


def lookupable(itype: str, value: str, own: set[str], domains: set[str]) -> bool:
    if itype == "ip":
        return lookupable_ip(value, own)
    if itype == "sha256":
        return bool(SHA256.match(value))
    if itype == "domain":
        return lookupable_domain(value, domains)
    return False


def read_key(name: str, key_dir: str = KEY_DIR) -> str | None:
    """The key in /etc/apiary/<name>, or None. Refuses anything that is not one
    printable token (a newline or space would be header injection)."""
    try:
        with K.confined_open(
            key_dir, os.path.join(key_dir, os.path.basename(name))
        ) as f:  # operator-owned 0600 secret, confined to the key directory
            key = f.read().strip()
    except (OSError, ValueError):
        return None
    if not key or not re.fullmatch(r"[\x21-\x7e]{8,512}", key):
        return None
    return key


def key_fingerprint(name: str, key_dir: str = KEY_DIR) -> str:
    """Changes when the key file does; reveals nothing of the key."""
    try:
        st = os.stat(os.path.join(key_dir, name))
    except OSError:
        return ""
    return f"{int(st.st_mtime)}:{st.st_size}"


# ---- parsers (pure) -------------------------------------------------------


def _clean_lines(text: str):
    for raw in text.splitlines():
        line = raw.strip()
        if line and not line.startswith(("#", ";", "//")):
            yield line


def net_row(token: str, **extra) -> dict | None:
    token = token.strip()
    try:
        if "/" in token:
            net = ipaddress.ip_network(token, strict=False)
            if net.num_addresses == 1:
                return {"type": "ip", "value": str(net.network_address), **extra}
            return {"type": "cidr", "value": str(net), **extra}
        return {"type": "ip", "value": str(ipaddress.ip_address(token)), **extra}
    except ValueError:
        return None


def parse_iplist(text: str) -> list[dict]:
    rows = []
    for line in _clean_lines(text):
        row = net_row(re.split(r"[\s;,#]", line, maxsplit=1)[0])
        if row:
            rows.append(row)
    return rows


def parse_dshield(text: str) -> list[dict]:
    rows = []
    for line in _clean_lines(text):
        f = line.split("\t")
        if len(f) < 4 or not f[2].isdigit():
            continue
        row = net_row(
            f"{f[0]}/{f[2]}",
            reference="https://isc.sans.edu/",
            threat="attacks",
            tags=[f"attacks:{f[3]}"] + ([f"as:{f[4]}"] if len(f) > 4 and f[4] != "-" else []),
        )
        if row:
            rows.append(row)
    return rows


def parse_spamhaus(text: str) -> list[dict]:
    rows = []
    for line in _clean_lines(text):
        if line.startswith("{"):
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if not isinstance(d, dict) or "cidr" not in d:
                continue
            row = net_row(
                d["cidr"],
                reference=f"https://www.spamhaus.org/sbl/query/{d.get('sblid', '')}",
                threat="hijacked netblock",
                tags=[t for t in (d.get("sblid"), d.get("rir")) if t],
            )
        else:
            tok, _, sbl = line.partition(";")
            row = net_row(
                tok,
                reference=f"https://www.spamhaus.org/sbl/query/{sbl.strip()}",
                threat="hijacked netblock",
                tags=[sbl.strip()] if sbl.strip() else [],
            )
        if row:
            rows.append(row)
    return rows


def parse_feodo(text: str) -> list[dict]:
    data = json.loads(text)
    rows = []
    for d in data if isinstance(data, list) else []:
        row = net_row(
            str(d.get("ip_address", "")),
            malware=d.get("malware") or "",
            threat="botnet C2",
            first_seen=d.get("first_seen") or "",
            last_seen=d.get("last_online") or "",
            status=d.get("status") or "",
            reference=f"https://feodotracker.abuse.ch/browse/host/{d.get('ip_address')}/",
            tags=[
                t
                for t in (
                    f"port:{d.get('port')}" if d.get("port") else "",
                    f"as:{d.get('as_name')}" if d.get("as_name") else "",
                )
                if t
            ],
        )
        if row:
            rows.append(row)
    return rows


def parse_sslbl(ja3: str, certs: str, ips: str) -> list[dict]:
    rows = []
    for r in csv.reader(_clean_lines(ja3), skipinitialspace=True):
        if len(r) >= 4 and re.fullmatch(r"[0-9a-f]{32}", r[0].lower()):
            rows.append(
                {
                    "type": "ja3",
                    "value": r[0].lower(),
                    "first_seen": r[1],
                    "last_seen": r[2],
                    "malware": r[3],
                    "threat": "malicious TLS client",
                    "reference": f"https://sslbl.abuse.ch/ja3-fingerprints/{r[0].lower()}/",
                }
            )
    for r in csv.reader(_clean_lines(certs), skipinitialspace=True):
        if len(r) >= 3 and re.fullmatch(r"[0-9a-f]{40}", r[1].lower()):
            rows.append(
                {
                    "type": "cert_sha1",
                    "value": r[1].lower(),
                    "first_seen": r[0],
                    "malware": r[2],
                    "threat": "botnet C2 certificate",
                    "reference": f"https://sslbl.abuse.ch/ssl-certificates/sha1/{r[1].lower()}/",
                }
            )
    for r in csv.reader(_clean_lines(ips), skipinitialspace=True):
        if len(r) >= 3:
            row = net_row(
                r[1],
                first_seen=r[0],
                threat="botnet C2",
                tags=[f"port:{r[2]}"],
                reference="https://sslbl.abuse.ch/ssl-certificates/",
            )
            if row:
                rows.append(row)
    return rows


def parse_openphish(text: str) -> list[dict]:
    rows, seen = [], set()
    for line in _clean_lines(text):
        if not line.startswith(("http://", "https://")):
            continue
        rows.append(
            {
                "type": "url",
                "value": line[:2000],
                "threat": "phishing",
                "tags": ["phishing"],
                "reference": "https://openphish.com/",
            }
        )
        host = (urllib.parse.urlsplit(line).hostname or "").lower()
        if host and host not in seen and DOMAIN.match(host):
            seen.add(host)
            rows.append(
                {
                    "type": "domain",
                    "value": host,
                    "threat": "phishing",
                    "tags": ["phishing"],
                    "reference": "https://openphish.com/",
                }
            )
    return rows


MISP_TYPES = {
    "ip-src": "ip",
    "ip-dst": "ip",
    "ip-src|port": "ip",
    "ip-dst|port": "ip",
    "domain": "domain",
    "hostname": "domain",
    "domain|ip": "domain",
    "url": "url",
    "sha256": "sha256",
    "ja3-fingerprint-md5": "ja3",
    "x509-fingerprint-sha1": "cert_sha1",
}


def misp_rows(event: dict, base: str) -> list[dict]:
    """Detection-worthy (to_ids) indicators of one MISP event, each linked to the
    event as its "pulse": id, title, author, link."""
    e = event.get("Event", event)
    uuid, info = e.get("uuid", ""), (e.get("info") or "")[:300]
    orgc = ((e.get("Orgc") or {}).get("name") or "")[:120]
    tags = [
        t.get("name", "")[:80]
        for t in (e.get("Tag") or [])
        if t.get("name") and not t["name"].startswith("tlp:")
    ][:8]
    attrs = list(e.get("Attribute") or [])
    for o in e.get("Object") or []:
        attrs.extend(o.get("Attribute") or [])
    rows = []
    for a in attrs:
        t = MISP_TYPES.get(a.get("type", ""))
        if not t or not a.get("to_ids") or a.get("deleted"):
            continue
        value = str(a.get("value", "")).strip()
        if "|" in value:
            value = value.split("|")[0]
        value = value.lower() if t in ("domain", "sha256", "ja3", "cert_sha1") else value
        common = {
            "first_seen": e.get("date", ""),
            "pulse_id": uuid,
            "pulse_name": info,
            "pulse_author": orgc,
            "pulse_url": f"{base}{uuid}.json",
            "reference": f"{base}{uuid}.json",
            "tags": tags,
            "threat": (a.get("category") or "")[:80],
        }
        if t == "ip":
            row = net_row(value, **common)
        elif t == "domain" and DOMAIN.match(value):
            row = {"type": "domain", "value": value, **common}
        elif t == "sha256" and SHA256.match(value):
            row = {"type": "sha256", "value": value, **common}
        elif t == "url" and value.startswith(("http://", "https://")):
            row = {"type": "url", "value": value[:2000], **common}
        elif t == "ja3" and re.fullmatch(r"[0-9a-f]{32}", value):
            row = {"type": "ja3", "value": value, **common}
        elif t == "cert_sha1" and re.fullmatch(r"[0-9a-f]{40}", value):
            row = {"type": "cert_sha1", "value": value, **common}
        else:
            row = None
        if row:
            rows.append(row)
    return rows


def dedupe(rows: list[dict]) -> list[dict]:
    out, seen = [], set()
    for r in rows:
        k = (r["type"], r["value"], r.get("pulse_id", ""))
        if k not in seen:
            seen.add(k)
            out.append(r)
    return out


def private_overlap(row: dict, own: set[str]) -> bool:
    """A feed row that covers a private range or one of the fleet's own
    addresses is dropped: it would mark the fleet itself."""
    if row["type"] not in ("ip", "cidr"):
        return False
    try:
        net = ipaddress.ip_network(row["value"], strict=False)
    except ValueError:
        return True
    if any(net.overlaps(p) for p in _NON_PUBLIC if p.version == net.version):
        return True
    return any(
        ipaddress.ip_address(a) in net
        for a in own
        if ipaddress.ip_address(a).version == net.version
    )


# ---- fetch ------------------------------------------------------------------


def abusech_headers(path: str) -> dict:
    key = read_key(os.path.basename(path), os.path.dirname(path) or KEY_DIR)
    return {"Auth-Key": key} if key else {}


def fetch_misp(root: str, source: str, d: dict) -> tuple[list[dict], list[dict], str]:
    """The MISP feed's manifest and its recent events. Event files are cached under
    upstream/<source>/_events (by uuid and timestamp) so a daily run downloads only
    what changed."""
    base = d["misp"]
    mresp = http_feed(base + "manifest.json", timeout=300)
    if mresp.status != 200:
        raise ValueError(f"manifest HTTP {mresp.status}")
    manifest = mresp.json()
    cutoff = time.time() - MISP_RECENT_DAYS * 86400
    recent = sorted(
        (
            (int(v.get("timestamp", 0)), k)
            for k, v in manifest.items()
            if int(v.get("timestamp", 0)) >= cutoff
        ),
        reverse=True,
    )[:MISP_MAX_EVENTS]
    cache = os.path.join(root, "upstream", source, "_events")
    os.makedirs(K.confined(root, cache), exist_ok=True)
    rows, files, fetched, skipped, oversized = [], [], 0, 0, []
    started = time.time()
    for ts, uuid in recent:
        K.safe_name(uuid)
        path = os.path.join(cache, f"{uuid}.{ts}.json")
        if os.path.exists(K.confined(root, path)):
            with K.confined_open(root, path, "rb") as fh:
                data = fh.read()
        else:
            if time.time() - started > MISP_BUDGET_S:
                skipped += 1
                continue
            try:
                r = http(f"{base}{uuid}.json", timeout=45)
            except OSError:
                skipped += 1
                continue
            if r.status != 200:
                skipped += 1
                continue
            data = r.body
            with K.confined_open(root, path, "wb") as f:
                f.write(data)
            fetched += 1
            for old in os.listdir(K.confined(root, cache)):
                if old.startswith(uuid + ".") and old != os.path.basename(path):
                    os.unlink(K.confined(root, os.path.join(cache, old)))
        try:
            event_rows = misp_rows(json.loads(data), base)
        except ValueError:
            continue
        files.append((uuid, ts, K.sha256_bytes(data)))
        if len(event_rows) > MISP_MAX_EVENT_ROWS:
            oversized.append(uuid)
            continue
        rows.extend(event_rows)
    keep = {f"{u}.{t}.json" for u, t, _ in files}
    for old in os.listdir(K.confined(root, cache)):
        if old not in keep:
            os.unlink(K.confined(root, os.path.join(cache, old)))
    digest = hashlib.sha256(
        "\n".join(f"{u} {t} {h}" for u, t, h in sorted(files)).encode()
    ).hexdigest()
    manifest_entry = {
        "name": "manifest.json",
        "sha256": K.sha256_bytes(mresp.body),
        "bytes": len(mresp.body),
        "url": base + "manifest.json",
        "verified": "none-offered",
    }
    events_entry = {
        "name": "events",
        "sha256": digest,
        "events": len(files),
        "downloaded_this_run": fetched,
        "not_yet_downloaded": skipped,
        "skipped_oversized": oversized,
        "url": base + "<uuid>.json",
        "verified": "none-offered",
    }
    return dedupe(rows), [manifest_entry, events_entry], digest


def fetch_feed(root: str, source: str, own: set[str], abusech_key_path: str) -> str:
    d = FEEDS[source]
    raws: list[tuple[str, Resp]] = []
    published = ""
    if d.get("misp"):
        rows, files, content_hash = fetch_misp(root, source, d)
        urls = [d["misp"] + "manifest.json"]
    else:
        headers = abusech_headers(abusech_key_path) if d.get("auth") == "abusech" else {}
        for url in d["urls"]:
            r = http_feed(url, headers=headers)
            if r.status != 200:
                raise ValueError(
                    f"{os.path.basename(urllib.parse.urlsplit(url).path)}: HTTP {r.status}"
                )
            raws.append((url, r))
            published = published or r.headers.get("last-modified", "")
        texts = [r.body.decode("utf-8", "replace") for _, r in raws]
        p = d["parser"]
        if p == "iplist":
            rows = parse_iplist(texts[0])
        elif p == "netset":
            rows = parse_iplist(texts[0])
        elif p == "dshield":
            rows = parse_dshield(texts[0])
        elif p == "spamhaus":
            rows = parse_spamhaus("\n".join(texts))
        elif p == "feodo":
            rows = parse_feodo(texts[0])
        elif p == "sslbl":
            rows = parse_sslbl(*texts)
        elif p == "openphish":
            rows = parse_openphish(texts[0])
        else:
            raise ValueError(f"no parser {p}")
        rows = dedupe(rows)
        urls = [u for u, _ in raws]
        files = [
            {
                "name": os.path.basename(urllib.parse.urlsplit(u).path) or "feed",
                "sha256": K.sha256_bytes(r.body),
                "bytes": len(r.body),
                "url": u,
                "verified": "none-offered",
            }
            for u, r in raws
        ]
        content_hash = hashlib.sha256("".join(f["sha256"] for f in files).encode()).hexdigest()
    dropped = [r for r in rows if private_overlap(r, own)]
    rows = [r for r in rows if not private_overlap(r, own)]
    for r in rows:
        r.setdefault("verdict", d["verdict"])
        if d.get("tags"):
            r["tags"] = sorted(set(r.get("tags") or []) | set(d["tags"]))
    if len(rows) < d["min_rows"]:
        raise ValueError(
            f"only {len(rows)} usable rows (expected at least {d['min_rows']}), refusing"
        )
    cur = K.current_version(root, source)
    if cur:
        try:
            prev = K.read_manifest(root, os.path.join(root, "upstream", source, cur))
        except (OSError, ValueError):
            prev = {}
        if prev.get("content_sha256") == content_hash:
            return cur + " (unchanged)"
    version = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H%MZ")
    sdir, vdir = K.version_dir(root, source, version)
    for (_u, r), f in zip(
        raws, [x for x in files if "bytes" in x and x.get("name") != "events"], strict=False
    ):
        if len(r.body) <= 8 << 20:
            K.write_file(root, os.path.join(vdir, "raw-" + K.safe_name(f["name"])), r.body)
    entry = K.write_file(
        root, os.path.join(vdir, "iocs.json"), json.dumps(rows, sort_keys=True).encode()
    )
    kinds: dict[str, int] = {}
    for r in rows:
        kinds[r["type"]] = kinds.get(r["type"], 0) + 1
    K.write_manifest(
        root,
        vdir,
        {
            "source": source,
            "kind": "ioc",
            "upstream": d["upstream"],
            "version": version,
            "upstream_release": version,
            "upstream_published_at": published,
            "retrieved_at": now_s(),
            "urls": urls,
            "files": [*files, {**entry, "verified": "parsed"}],
            "content_sha256": content_hash,
            "licence": d["licence"],
            "verdict": d["verdict"],
            "counts": {
                "iocs": len(rows),
                "dropped_private_or_own": len(dropped),
                **{f"type_{k}": v for k, v in sorted(kinds.items())},
            },
        },
    )
    K.switch_current(sdir, version)
    prune(root, source)
    return version


def prune(root: str, source: str) -> None:
    sdir = os.path.join(root, "upstream", source)
    cur = K.current_version(root, source)
    versions = sorted(
        v for v in os.listdir(K.confined(root, sdir)) if re.match(r"^\d{4}-\d\d-\d\dT\d{4}Z$", v)
    )
    for v in versions[:-KEEP_VERSIONS]:
        if v == cur:
            continue
        vdir = K.confined(root, os.path.join(sdir, v))
        for name in os.listdir(vdir):
            os.unlink(os.path.join(vdir, name))
        os.rmdir(vdir)


def write_status(
    root: str,
    source: str,
    status: str,
    version: str | None = None,
    error: str = "",
    extra: dict | None = None,
) -> dict:
    info = FEEDS.get(source) or {}
    K.STALE_AFTER_HOURS.setdefault(source, info.get("stale", 36))
    K.SCHEDULE.setdefault(source, FEED_SCHEDULE.get(source, ""))
    return K.write_status(
        root, source, status, version, error, {"owner": "reputation", **(extra or {})}
    )


def cmd_fetch(a) -> int:
    own = own_addresses()
    sources = (
        [s.strip() for s in a.sources.split(",") if s.strip()]
        if a.sources != "all"
        else list(FEEDS)
    )
    failed, done = False, {}
    for source in sources:
        if source not in FEEDS:
            print(f"unknown feed {source}", file=sys.stderr)
            return 2
        try:
            version = fetch_feed(a.root, source, own, a.abusech_key_file)
        except (ValueError, OSError, KeyError, json.JSONDecodeError, urllib.error.URLError) as e:
            write_status(a.root, source, "failed", error=f"{type(e).__name__}: {e}"[:300])
            print(
                f"upstream-reputation-feeds: fetch {source} failed: {type(e).__name__}: {e}",
                file=sys.stderr,
            )
            done[source], failed = "failed", True
            continue
        unchanged = version.endswith(" (unchanged)")
        write_status(
            a.root,
            source,
            "unchanged" if unchanged else "ok",
            version.replace(" (unchanged)", ""),
            extra={"kind": "ioc"},
        )
        done[source] = version
    print(json.dumps({"fetched": done}))
    return 2 if failed else 0


# ---------------------------------------------------------------------------
# Lookup providers
# ---------------------------------------------------------------------------


def _clip(text, n=300):
    return str(text or "")[:n]


def _verdict_from_counts(mal: int, susp: int, harmless: int) -> str:
    if mal >= 5:
        return "malicious"
    if mal >= 1 or susp >= 2:
        return "suspicious"
    return "benign" if harmless > 0 else "unknown"


def _doc(
    found: bool,
    verdict: str,
    score=None,
    summary: str = "",
    tags=None,
    malware=None,
    pulses=None,
    ports=None,
    cves=None,
    reference: str = "",
    details=None,
) -> dict:
    return {
        "found": found,
        "verdict": verdict,
        "score": score,
        "summary": _clip(summary, 480),
        "tags": sorted({str(t)[:60] for t in (tags or [])})[:20],
        "malware": sorted({str(t)[:80] for t in (malware or [])})[:10],
        "pulses": (pulses or [])[:10],
        "ports": ports or [],
        "cves": (cves or [])[:30],
        "reference": reference,
        "details": details or {},
    }


def p_abuseipdb(itype, value, r: Resp):
    d = r.json().get("data", {})
    score = d.get("abuseConfidenceScore", 0)
    verdict = (
        "benign"
        if d.get("isWhitelisted")
        else "malicious"
        if score >= 75
        else "suspicious"
        if score >= 25
        else "benign"
    )
    return _doc(
        True,
        verdict,
        score,
        f"{score}% abuse confidence, {d.get('totalReports', 0)} reports from {d.get('numDistinctUsers', 0)} users",
        tags=[d.get("usageType") or "", "tor" if d.get("isTor") else ""],
        reference=f"https://www.abuseipdb.com/check/{value}",
        details={
            "reports": d.get("totalReports"),
            "distinct_users": d.get("numDistinctUsers"),
            "last_reported_at": d.get("lastReportedAt"),
            "isp": _clip(d.get("isp"), 120),
            "country": d.get("countryCode"),
            "usage_type": d.get("usageType"),
            "max_age_days": 90,
        },
    )


def p_otx(itype, value, r: Resp):
    j = r.json()
    info = j.get("pulse_info") or {}
    count = int(info.get("count") or 0)
    pulses = [
        {
            "id": p.get("id", ""),
            "name": _clip(p.get("name"), 160),
            "author": _clip(
                (p.get("author") or {}).get("username")
                if isinstance(p.get("author"), dict)
                else p.get("author_name"),
                60,
            ),
            "url": f"https://otx.alienvault.com/pulse/{p.get('id', '')}",
        }
        for p in (info.get("pulses") or [])[:10]
    ]
    fam = [
        m
        for p in (info.get("pulses") or [])
        for m in (p.get("malware_families") or [])
        if isinstance(m, str)
    ] + [
        (m.get("display_name") or m.get("id") or "")
        for p in (info.get("pulses") or [])
        for m in (p.get("malware_families") or [])
        if isinstance(m, dict)
    ]
    tags = [t for p in (info.get("pulses") or [])[:5] for t in (p.get("tags") or [])]
    verdict = "malicious" if count >= 5 else "suspicious" if count >= 1 else "unknown"
    kind = {"ip": "IPv4", "sha256": "file", "domain": "domain"}[itype]
    return _doc(
        True,
        verdict,
        min(100, count * 10) if count else 0,
        f"member of {count} OTX pulse(s)",
        tags=tags,
        malware=fam,
        pulses=pulses,
        reference=f"https://otx.alienvault.com/indicator/{'ip' if itype == 'ip' else 'file' if itype == 'sha256' else 'domain'}/{value}",
        details={
            "pulse_count": count,
            "reputation": j.get("reputation"),
            "country": j.get("country_code"),
            "asn": _clip(j.get("asn"), 80),
            "indicator_kind": kind,
        },
    )


def p_crowdsec(itype, value, r: Resp):
    if r.status == 404:
        return _doc(
            False,
            "unknown",
            summary="not known to CrowdSec CTI",
            reference=f"https://app.crowdsec.net/cti/{value}",
        )
    j = r.json()
    rep = (j.get("reputation") or "unknown").lower()
    verdict = {
        "malicious": "malicious",
        "suspicious": "suspicious",
        "safe": "benign",
        "known": "benign",
    }.get(rep, "unknown")
    overall = (j.get("scores") or {}).get("overall") or {}
    behaviors = [
        b.get("label") or b.get("name") for b in (j.get("behaviors") or []) if isinstance(b, dict)
    ]
    cls = [
        c.get("label") or c.get("name")
        for c in ((j.get("classifications") or {}).get("classifications") or [])
        if isinstance(c, dict)
    ]
    return _doc(
        True,
        verdict,
        (overall.get("total") or 0) * 20 if overall.get("total") is not None else None,
        f"CrowdSec reputation {rep}, background noise {j.get('background_noise_score', 0)}/10",
        tags=behaviors + cls,
        cves=j.get("cves") or [],
        reference=f"https://app.crowdsec.net/cti/{value}",
        details={
            "reputation": rep,
            "scores_overall": overall,
            "background_noise_score": j.get("background_noise_score"),
            "mitre_techniques": [
                m.get("name") for m in (j.get("mitre_techniques") or []) if isinstance(m, dict)
            ][:10],
            "first_seen": ((j.get("history") or {}).get("first_seen")),
            "last_seen": ((j.get("history") or {}).get("last_seen")),
        },
    )


def p_greynoise(itype, value, r: Resp):
    if r.status == 404:
        return _doc(
            False,
            "unknown",
            summary="not observed scanning, not in RIOT",
            reference=f"https://viz.greynoise.io/ip/{value}",
        )
    j = r.json()
    cls = (j.get("classification") or "unknown").lower()
    if j.get("riot"):
        verdict = "benign"
    elif cls == "malicious":
        verdict = "malicious"
    elif cls == "benign":
        verdict = "benign"
    else:
        verdict = "suspicious" if j.get("noise") else "unknown"
    return _doc(
        True,
        verdict,
        None,
        f"GreyNoise {cls}{', internet scanner' if j.get('noise') else ''}{', RIOT: ' + _clip(j.get('name'), 60) if j.get('riot') else ''}",
        tags=(["noise"] if j.get("noise") else []) + (["riot"] if j.get("riot") else []),
        reference=j.get("link") or f"https://viz.greynoise.io/ip/{value}",
        details={
            "classification": cls,
            "noise": j.get("noise"),
            "riot": j.get("riot"),
            "name": _clip(j.get("name"), 120),
            "last_seen": j.get("last_seen"),
        },
    )


def p_virustotal(itype, value, r: Resp):
    base = {"ip": "ip-address", "sha256": "file", "domain": "domain"}[itype]
    ref = f"https://www.virustotal.com/gui/{base}/{value}"
    if r.status == 404:
        return _doc(False, "unknown", summary="not known to VirusTotal", reference=ref)
    a = (r.json().get("data") or {}).get("attributes") or {}
    st = a.get("last_analysis_stats") or {}
    mal, susp, harm = (
        int(st.get("malicious", 0)),
        int(st.get("suspicious", 0)),
        int(st.get("harmless", 0)),
    )
    total = sum(int(v) for v in st.values()) or 0
    ptc = a.get("popular_threat_classification") or {}
    names = [x.get("value") for x in (ptc.get("popular_threat_name") or []) if isinstance(x, dict)]
    return _doc(
        True,
        _verdict_from_counts(mal, susp, harm),
        round(100 * mal / total) if total else None,
        f"{mal} of {total} engines flag it malicious ({susp} suspicious)",
        tags=(a.get("tags") or []) + [ptc.get("suggested_threat_label") or ""],
        malware=names,
        reference=ref,
        details={
            "malicious": mal,
            "suspicious": susp,
            "harmless": harm,
            "undetected": st.get("undetected"),
            "reputation": a.get("reputation"),
            "as_owner": _clip(a.get("as_owner"), 100),
            "type": a.get("type_description"),
            "last_analysis_date": a.get("last_analysis_date"),
        },
    )


def p_hybrid(itype, value, r: Resp):
    ref = f"https://www.hybrid-analysis.com/sample/{value}"
    if r.status == 404:
        return _doc(False, "unknown", summary="no Hybrid Analysis report", reference=ref)
    j = r.json()
    v = (j.get("verdict") or "").lower()
    verdict = (
        "malicious"
        if v == "malicious"
        else "suspicious"
        if v == "suspicious"
        else "benign"
        if v in ("whitelisted", "no specific threat")
        else "unknown"
    )
    return _doc(
        True,
        verdict,
        j.get("threat_score"),
        f"Hybrid Analysis verdict '{v or 'none'}', threat score {j.get('threat_score')}",
        tags=j.get("tags") or [],
        malware=[j.get("vx_family") or ""],
        reference=ref,
        details={
            "verdict": v,
            "threat_score": j.get("threat_score"),
            "av_detect": j.get("av_detect"),
            "type": _clip(j.get("type_short") or j.get("type"), 60),
            "last_multi_scan": j.get("last_multi_scan"),
        },
    )


def p_malshare(itype, value, r: Resp):
    ref = f"https://malshare.com/sample.php?action=detail&hash={value}"
    try:
        j = r.json()
    except ValueError:
        j = {}
    if r.status != 200 or not isinstance(j, dict) or not j.get("SHA256"):
        return _doc(False, "unknown", summary="not in MalShare", reference=ref)
    return _doc(
        True,
        "malicious",
        100,
        f"collected malware sample ({_clip(j.get('F_TYPE'), 60)})",
        reference=ref,
        details={
            "file_type": _clip(j.get("F_TYPE"), 60),
            "sources": len(j.get("SOURCES") or []) if isinstance(j.get("SOURCES"), list) else None,
        },
    )


def p_pulsedive(itype, value, r: Resp):
    ref = f"https://pulsedive.com/indicator/?ioc={urllib.parse.quote(value)}"
    if r.status == 404:
        return _doc(False, "unknown", summary="not known to Pulsedive", reference=ref)
    j = r.json()
    risk = (j.get("risk") or "unknown").lower()
    verdict = {
        "critical": "malicious",
        "high": "malicious",
        "medium": "suspicious",
        "low": "benign",
        "none": "benign",
    }.get(risk, "unknown")
    threats = [t.get("name") for t in (j.get("threats") or []) if isinstance(t, dict)]
    feeds = [f.get("name") for f in (j.get("feeds") or []) if isinstance(f, dict)]
    return _doc(
        True,
        verdict,
        {"critical": 100, "high": 80, "medium": 50, "low": 20, "none": 0}.get(risk),
        f"Pulsedive risk {risk}",
        tags=feeds,
        malware=threats,
        reference=ref,
        details={
            "risk": risk,
            "risk_recommended": j.get("risk_recommended"),
            "threats": threats[:10],
            "feeds": feeds[:10],
            "seen": j.get("stamp_seen"),
        },
    )


def p_urlscan(itype, value, r: Resp):
    j = r.json()
    res = j.get("results") or []
    bad = [x for x in res if ((x.get("verdicts") or {}).get("overall") or {}).get("malicious")]
    q = {"ip": f'ip:"{value}"', "domain": f'domain:"{value}"'}[itype]
    return _doc(
        bool(res),
        "malicious" if bad else "unknown",
        min(100, 25 * len(bad)) if bad else None,
        f"{j.get('total', len(res))} public scans, {len(bad)} flagged malicious",
        reference="https://urlscan.io/search/#" + urllib.parse.quote(q),
        tags=[
            t
            for x in res[:5]
            for t in (((x.get("verdicts") or {}).get("overall") or {}).get("tags") or [])
        ],
        details={
            "total": j.get("total"),
            "malicious": len(bad),
            "latest": (res[0].get("task") or {}).get("time") if res else None,
        },
    )


def p_internetdb(itype, value, r: Resp):
    ref = f"https://www.shodan.io/host/{value}"
    if r.status == 404:
        return _doc(False, "unknown", summary="no Shodan InternetDB data", reference=ref)
    j = r.json()
    tags = j.get("tags") or []
    verdict = (
        "malicious"
        if "malware" in tags
        else "suspicious"
        if set(tags) & {"compromised", "scanner", "honeypot", "c2", "doublepulsar"}
        else "unknown"
    )
    ports = [int(p) for p in (j.get("ports") or []) if isinstance(p, int)]
    return _doc(
        True,
        verdict,
        None,
        f"{len(ports)} open ports, {len(j.get('vulns') or [])} known CVEs",
        tags=tags,
        ports=sorted(ports),
        cves=sorted(j.get("vulns") or []),
        reference=ref,
        details={"hostnames": (j.get("hostnames") or [])[:10], "cpes": (j.get("cpes") or [])[:10]},
    )


# name -> provider spec. `request(itype, value, key) -> (url, headers, keyed_in_url)`; `validate` is the one harmless call.
# `limit`/`window` are the budget we allow ourselves (below the provider's own free limit), `interval` the pacing in seconds.
PROVIDERS: dict[str, dict] = {
    "abuseipdb": {
        "key": "abuseipdb-api-key",
        "types": ("ip",),
        "interval": 1.5,
        "limit": 500,
        "window": "day",
        "ttl": 3 * 86400,
        "neg_ttl": 3 * 86400,
        "api": "v2",
        "upstream": "AbuseIPDB (check API, free plan 1000 checks/day)",
        "parse": p_abuseipdb,
        "licence": {
            "name": "AbuseIPDB API terms (non-commercial use of the free plan, attribution)",
            "url": "https://www.abuseipdb.com/terms",
        },
        "request": lambda t, v, k: (
            f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(v)}&maxAgeInDays=90",
            {"Key": k, "Accept": "application/json"},
        ),
        "validate": ("ip", "8.8.8.8"),
    },
    "otx": {
        "key": "alienvault-api-key",
        "types": ("ip", "sha256", "domain"),
        "interval": 1.2,
        "limit": 1500,
        "window": "day",
        "ttl": 3 * 86400,
        "neg_ttl": 2 * 86400,
        "api": "v1",
        "upstream": "AlienVault OTX (indicator general API, pulses)",
        "parse": p_otx,
        "licence": {
            "name": "AlienVault OTX terms of use",
            "url": "https://otx.alienvault.com/assets/static/external_api.html",
        },
        "request": lambda t, v, k: (
            f"https://otx.alienvault.com/api/v1/indicators/{ {'ip': 'IPv4', 'sha256': 'file', 'domain': 'domain'}[t] }/{urllib.parse.quote(v)}/general",
            {"X-OTX-API-KEY": k, "Accept": "application/json"},
        ),
        "validate_url": "https://otx.alienvault.com/api/v1/users/me",
        "validate_header": "X-OTX-API-KEY",
    },
    "crowdsec": {
        "key": "crowdsec-api-key",
        "types": ("ip",),
        "interval": 2.0,
        # #4468: the free key is 120 lookups a MONTH (docs.crowdsec.net/u/cti_api/intro;
        # an older plan was 50 a day). The 25/day this carried spent the month in
        # five days and then drew a 429 on every attempt for three weeks. The
        # budget is monthly and below the quota (headroom for `validate`), and
        # day_cap spreads it so the top of the queue is looked up every day
        # rather than all of it on the first.
        "limit": 100,
        "window": "month",
        "day_cap": 4,
        "ttl": 5 * 86400,
        "neg_ttl": 3 * 86400,
        "api": "v2",
        "upstream": "CrowdSec CTI (smoke API, free plan)",
        "parse": p_crowdsec,
        "licence": {
            "name": "CrowdSec CTI terms (free plan: non-commercial, attribution)",
            "url": "https://www.crowdsec.net/terms-and-conditions",
        },
        "request": lambda t, v, k: (
            f"https://cti.api.crowdsec.net/v2/smoke/{urllib.parse.quote(v)}",
            {"x-api-key": k, "Accept": "application/json"},
        ),
        "validate": ("ip", "8.8.8.8"),
        "not_found_ok": True,
    },
    "greynoise": {
        "key": "greynoise-api-key",
        "types": ("ip",),
        "interval": 3.0,
        "limit": 40,
        "window": "week",
        "ttl": 7 * 86400,
        "neg_ttl": 7 * 86400,
        "api": "v3",
        "upstream": "GreyNoise Community (50 lookups per week)",
        "parse": p_greynoise,
        "licence": {
            "name": "GreyNoise Community API terms (non-commercial)",
            "url": "https://www.greynoise.io/terms",
        },
        "request": lambda t, v, k: (
            f"https://api.greynoise.io/v3/community/{urllib.parse.quote(v)}",
            {"key": k, "Accept": "application/json"},
        ),
        "validate_url": "https://api.greynoise.io/ping",
        "validate_header": "key",
        "not_found_ok": True,
    },
    "virustotal": {
        "key": "virustotal-api-key",
        "types": ("ip", "sha256", "domain"),
        "interval": 15.5,
        "limit": 480,
        "window": "day",
        "ttl": 7 * 86400,
        "neg_ttl": 2 * 86400,
        "api": "v3",
        "upstream": "VirusTotal public API (4 requests/min, 500/day; lookups only)",
        "parse": p_virustotal,
        "licence": {
            "name": "VirusTotal API terms (public API: non-commercial, no automated bulk submission)",
            "url": "https://docs.virustotal.com/docs/terms-of-service",
        },
        "request": lambda t, v, k: (
            f"https://www.virustotal.com/api/v3/{ {'ip': 'ip_addresses', 'sha256': 'files', 'domain': 'domains'}[t] }/{urllib.parse.quote(v)}",
            {"x-apikey": k, "Accept": "application/json"},
        ),
        "validate": ("ip", "8.8.8.8"),
        "not_found_ok": True,
    },
    "hybrid-analysis": {
        "key": "hybrid-api-key",
        "types": ("sha256",),
        "interval": 3.0,
        "limit": 200,
        "window": "day",
        "ttl": 14 * 86400,
        "neg_ttl": 2 * 86400,
        "api": "v2",
        "upstream": "Hybrid Analysis (overview by hash; nothing is submitted)",
        "parse": p_hybrid,
        "licence": {
            "name": "Hybrid Analysis API terms (non-commercial use)",
            "url": "https://www.hybrid-analysis.com/terms",
        },
        "request": lambda t, v, k: (
            f"https://hybrid-analysis.com/api/v2/overview/{urllib.parse.quote(v)}",
            {"api-key": k, "User-Agent": "Falcon Sandbox", "Accept": "application/json"},
        ),
        "validate_url": "https://hybrid-analysis.com/api/v2/key/current",
        "validate_header": "api-key",
        "validate_ua": "Falcon Sandbox",
        "not_found_ok": True,
    },
    "malshare": {
        "key": "malshare-api-key",
        "types": ("sha256",),
        "interval": 1.5,
        "limit": 400,
        "window": "day",
        "ttl": 14 * 86400,
        "neg_ttl": 2 * 86400,
        "api": "api.php",
        "upstream": "MalShare (details by hash; no sample is downloaded)",
        "parse": p_malshare,
        "licence": {
            "name": "MalShare API terms (free API key, 2000 requests/day)",
            "url": "https://malshare.com/doc.php",
        },
        "request": lambda t, v, k: (
            f"https://malshare.com/api.php?api_key={urllib.parse.quote(k)}&action=details&hash={urllib.parse.quote(v)}",
            {"Accept": "application/json"},
        ),
        "validate_url": "https://malshare.com/api.php?api_key={key}&action=getlimit",
        "key_in_url": True,
        "not_found_ok": True,
    },
    "pulsedive": {
        "key": "pulsedrive-api-key",
        "types": ("ip", "domain"),
        "interval": 3.0,
        "limit": 40,
        "window": "day",
        "ttl": 7 * 86400,
        "neg_ttl": 3 * 86400,
        "api": "indicator.php",
        "upstream": "Pulsedive (indicator lookup; analyze is never called)",
        "parse": p_pulsedive,
        "licence": {
            "name": "Pulsedive API terms (free plan: non-commercial)",
            "url": "https://pulsedive.com/legal/terms",
        },
        "request": lambda t, v, k: (
            f"https://pulsedive.com/api/indicator.php?indicator={urllib.parse.quote(v)}&key={urllib.parse.quote(k)}",
            {"Accept": "application/json"},
        ),
        "validate_url": "https://pulsedive.com/api/indicator.php?indicator=8.8.8.8&key={key}",
        "key_in_url": True,
        "not_found_ok": True,
    },
    "urlscan": {
        "key": "urlscan-api-key",
        "types": ("ip", "domain"),
        "interval": 2.5,
        "limit": 150,
        "window": "day",
        "ttl": 7 * 86400,
        "neg_ttl": 3 * 86400,
        "api": "v1",
        "upstream": "URLScan.io (search API only; nothing is ever scanned or submitted)",
        "parse": p_urlscan,
        "licence": {
            "name": "urlscan.io terms (free plan, public results)",
            "url": "https://urlscan.io/terms/",
        },
        "request": lambda t, v, k: (
            "https://urlscan.io/api/v1/search/?size=20&q="
            + urllib.parse.quote({"ip": f'ip:"{v}"', "domain": f'domain:"{v}"'}[t]),
            {"API-Key": k, "Accept": "application/json"},
        ),
        "validate_url": "https://urlscan.io/user/quotas/",
        "validate_header": "API-Key",
    },
    "internetdb": {
        "key": None,
        "types": ("ip",),
        "interval": 1.2,
        "limit": 1000,
        "window": "day",
        "ttl": 2 * 86400,
        "neg_ttl": 2 * 86400,
        "api": "v1",
        "upstream": "Shodan InternetDB (open ports, CVEs, tags per IP; no key)",
        "parse": p_internetdb,
        "licence": {
            "name": "Shodan InternetDB (free, non-commercial use)",
            "url": "https://internetdb.shodan.io/",
        },
        "request": lambda t, v, k: (
            f"https://internetdb.shodan.io/{urllib.parse.quote(v)}",
            {"Accept": "application/json"},
        ),
    },
}
LOOKUP_STALE_HOURS = 6


def prepared(name: str, itype: str, value: str, key: str | None) -> tuple[str, dict]:
    """The one request a lookup makes. Only these read endpoints exist."""
    spec = PROVIDERS[name]
    if itype not in spec["types"]:
        raise ValueError(f"{name} does not look up {itype}")
    return spec["request"](itype, value, key)


# ---- validate ---------------------------------------------------------------


def rejected_key(name: str, r: Resp) -> bool:
    """MalShare answers an unknown key with HTTP 400 and a plain sentence."""
    return name == "malshare" and r.status == 400 and b"does not exist" in r.body[:300]


def rate_info(headers: dict) -> dict:
    return {
        k: v[:40]
        for k, v in headers.items()
        if re.search(r"ratelimit|rate-limit|retry-after|x-api-quota|quota", k)
    }


def validate_one(name: str, key_dir: str) -> dict:
    spec = PROVIDERS[name]
    if spec["key"] is None:
        return {"provider": name, "result": "no-key-needed"}
    key = read_key(spec["key"], key_dir)
    if key is None:
        return {
            "provider": name,
            "result": "missing",
            "detail": f"no usable key file {spec['key']}",
        }
    if "validate_url" in spec:
        url = spec["validate_url"].replace("{key}", urllib.parse.quote(key))
        headers = {"Accept": "application/json"}
        if spec.get("validate_header"):
            headers[spec["validate_header"]] = key
        if spec.get("validate_ua"):
            headers["User-Agent"] = spec["validate_ua"]
    else:
        itype, value = spec["validate"]
        url, headers = prepared(name, itype, value, key)
    try:
        r = http(url, headers=headers, timeout=45, keyed=True)
    except OSError as e:
        return {"provider": name, "result": "error", "detail": f"transport {e}"}
    out = {"provider": name, "http": r.status, "rate": rate_info(r.headers)}
    if r.status == 200 or (r.status == 404 and spec.get("not_found_ok")):
        out["result"] = "valid"
        try:
            j = r.json() if r.status == 200 else {}
        except ValueError:
            j = {}
        if name == "urlscan" and isinstance(j, dict):
            lim = {}
            for scope, acts in (j.get("limits") or {}).items():
                if isinstance(acts, dict) and scope in ("search", "public"):
                    lim[scope] = {k: v for k, v in acts.items() if isinstance(v, dict)}
            out["quota"] = {
                k: {kk: vv for kk, vv in v.items() if kk in ("day", "hour", "minute")}
                for k, v in lim.items()
                if k == "search"
            } or None
        if name == "malshare" and isinstance(j, dict):
            out["quota"] = {"limit": j.get("LIMIT"), "remaining": j.get("REMAINING")}
        if name == "hybrid-analysis" and isinstance(j, dict):
            out["quota"] = {"auth_level": j.get("auth_level_name"), "limits": j.get("limits")}
        if name == "otx" and isinstance(j, dict):
            out["quota"] = {"account": "ok"}
    elif r.status in (401, 403) or rejected_key(name, r):
        out["result"] = "invalid"
        if r.status == 400:
            out["detail"] = "provider: no such API user"
    elif r.status == 429:
        out["result"] = "rate-limited"
    elif r.status == 402:
        out["result"] = "rate-limited"
        out["detail"] = "payment/quota exhausted"
    else:
        out["result"] = "error"
    return out


def cmd_validate(a) -> int:
    rows = [validate_one(n, a.key_dir) for n in PROVIDERS if not a.only or n in a.only.split(",")]
    for row in rows:
        quota = f" quota={json.dumps(row['quota'], sort_keys=True)}" if row.get("quota") else ""
        rate = f" rate={json.dumps(row['rate'], sort_keys=True)}" if row.get("rate") else ""
        print(
            f"{row['provider']:16s} {row['result']:13s} http={row.get('http', '-')}{rate}{quota} {row.get('detail', '')}".rstrip()
        )
    if a.json:
        out = os.path.abspath(a.json)
        with K.confined_open(os.path.dirname(out), out, "w") as f:  # operator-chosen evidence file
            json.dump({"checked_at": now_s(), "keys": rows}, f, indent=1, sort_keys=True)
    return 0


# ---------------------------------------------------------------------------
# Lookup pass: cache, queue, budgets, backoff
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS cache(source TEXT, indicator TEXT, itype TEXT, looked_up_at REAL, expires_at REAL, found INTEGER, verdict TEXT, doc TEXT, PRIMARY KEY(source, indicator));
CREATE TABLE IF NOT EXISTS usage(source TEXT, day TEXT, n INTEGER, PRIMARY KEY(source, day));
CREATE TABLE IF NOT EXISTS state(source TEXT PRIMARY KEY, backoff_until REAL DEFAULT 0, fails INTEGER DEFAULT 0, key_fp TEXT DEFAULT '', key_status TEXT DEFAULT '', last_error TEXT DEFAULT '', last_ok REAL DEFAULT 0, last_pass REAL DEFAULT 0, exhausted_day TEXT DEFAULT '', rate TEXT DEFAULT '{}', lookups_total INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS queue(source TEXT, indicator TEXT, itype TEXT, priority REAL, queued_at REAL, attempts INTEGER DEFAULT 0, next_try REAL DEFAULT 0, PRIMARY KEY(source, indicator));
"""


def open_db(root: str) -> sqlite3.Connection:
    d = os.path.join(root, "reputation")
    os.makedirs(K.confined(root, d), exist_ok=True)
    db = sqlite3.connect(K.confined(root, os.path.join(d, "lookups.sqlite")), timeout=60)
    db.executescript(SCHEMA)
    return db


def day_of(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.UTC).strftime("%Y-%m-%d")


def used(db, source: str, window: str, ts: float) -> int:
    if window == "month":
        # Calendar month, UTC. A provider whose cycle is anniversary-based would
        # answer 429 a little early or late; that is handled as an exhausted day.
        row = db.execute(
            "SELECT COALESCE(SUM(n), 0) FROM usage WHERE source=? AND day LIKE ?",
            (source, day_of(ts)[:8] + "%"),
        ).fetchone()
        return int(row[0])
    total = 0
    for i in range(7 if window == "week" else 1):
        row = db.execute(
            "SELECT n FROM usage WHERE source=? AND day=?", (source, day_of(ts - i * 86400))
        ).fetchone()
        total += int(row[0]) if row else 0
    return total


def bump(db, source: str, ts: float) -> None:
    db.execute(
        "INSERT INTO usage(source, day, n) VALUES(?,?,1) ON CONFLICT(source, day) DO UPDATE SET n=n+1",
        (source, day_of(ts)),
    )


STATE_COLUMNS = (
    "backoff_until",
    "fails",
    "key_fp",
    "key_status",
    "last_error",
    "last_ok",
    "last_pass",
    "exhausted_day",
    "rate",
    "lookups_total",
)


def set_state(db, source: str, **kw) -> None:
    db.execute("INSERT OR IGNORE INTO state(source) VALUES(?)", (source,))
    for k, v in kw.items():
        if k not in STATE_COLUMNS:
            raise ValueError(f"no state column {k}")
        db.execute(f"UPDATE state SET {k}=? WHERE source=?", (v, source))  # noqa: S608 - k is checked against STATE_COLUMNS above


def get_state(db, source: str) -> dict:
    db.execute("INSERT OR IGNORE INTO state(source) VALUES(?)", (source,))
    cur = db.execute("SELECT * FROM state WHERE source=?", (source,))
    return dict(zip([c[0] for c in cur.description], cur.fetchone(), strict=False))


def read_candidates(path: str) -> list[dict]:
    with K.confined_open(
        os.path.dirname(os.path.abspath(path)), os.path.abspath(path)
    ) as f:  # the candidates step's own output
        data = json.load(f)
    return [
        c
        for c in data.get("candidates", [])
        if c.get("type") in ("ip", "sha256", "domain") and c.get("value")
    ]


def enqueue(
    db, candidates: list[dict], ts: float, own: set[str], domains: set[str], only: set[str] | None
) -> int:
    """Puts every uncached (provider, indicator) pair a provider can look up in
    the queue. A candidate that is not lookupable is never queued."""
    n = 0
    for name, spec in PROVIDERS.items():
        if only and name not in only:
            continue
        for c in candidates:
            t, v = (
                c["type"],
                c["value"].strip().lower() if c["type"] != "ip" else c["value"].strip(),
            )
            if t not in spec["types"] or not lookupable(t, v, own, domains):
                continue
            hit = db.execute(
                "SELECT expires_at FROM cache WHERE source=? AND indicator=?", (name, v)
            ).fetchone()
            if hit and hit[0] > ts:
                continue
            db.execute(
                "INSERT INTO queue(source, indicator, itype, priority, queued_at, next_try) VALUES(?,?,?,?,?,0) "
                "ON CONFLICT(source, indicator) DO UPDATE SET priority=excluded.priority",
                (name, v, t, float(c.get("priority", 1)), ts),
            )
            n += 1
    db.execute("DELETE FROM queue WHERE queued_at < ?", (ts - 7 * 86400,))
    db.commit()
    return n


def quota_exhausted(db, name: str, ts: float) -> bool:
    """Out of budget for now: the window's limit is spent, or the provider said so today."""
    spec = PROVIDERS[name]
    return used(db, name, spec["window"], ts) >= spec["limit"] or get_state(db, name)[
        "exhausted_day"
    ] == day_of(ts)


def resumes(spec: dict, ts: float) -> str:
    """When an exhausted budget is next available (UTC date)."""
    if spec["window"] == "month":
        d = dt.datetime.fromtimestamp(ts, dt.UTC)
        first = (d.replace(day=1) + dt.timedelta(days=32)).replace(day=1)
        return first.strftime("%Y-%m-%d")
    return day_of(ts + 86400)


def quota_row(db, name: str, ts: float) -> dict:
    spec = PROVIDERS[name]
    st = get_state(db, name)
    u = used(db, name, spec["window"], ts)
    try:
        rate = json.loads(st["rate"] or "{}")
    except ValueError:
        rate = {}
    return {
        "window": spec["window"],
        "limit": spec["limit"],
        **({"day_cap": spec["day_cap"]} if spec.get("day_cap") else {}),
        "used": u,
        "remaining": max(0, spec["limit"] - u),
        "interval_s": spec["interval"],
        "provider_limit": rate or None,
        "backoff_until": iso(st["backoff_until"]) if st["backoff_until"] > ts else None,
    }


def do_lookup(
    db,
    name: str,
    itype: str,
    value: str,
    key: str | None,
    ts: float,
    own: set[str],
    domains: set[str],
) -> tuple[str, dict | None, Resp | None]:
    """One lookup. Returns (outcome, doc, response): ok, rate, auth, retry, skip."""
    spec = PROVIDERS[name]
    if not lookupable(itype, value, own, domains):
        return (
            "skip",
            None,
            None,
        )  # checked again here: never the fleet, private ranges or our own domains
    url, headers = prepared(name, itype, value, key)
    bump(db, name, ts)  # counted when sent, not when answered
    try:
        r = http(url, headers=headers, timeout=45, keyed=True)
    except OSError:
        return "retry", None, None
    if r.status in (401, 403) or rejected_key(name, r):
        return "auth", None, r
    if r.status in (429, 402) or (
        r.status == 200
        and name == "malshare"
        and b"limit" in r.body[:200].lower()
        and b"SHA256" not in r.body[:400]
    ):
        return "rate", None, r
    if r.status >= 500:
        return "retry", None, r
    if r.status == 404 or r.status == 200:
        try:
            doc = spec["parse"](itype, value, r)
        except (ValueError, KeyError, TypeError, AttributeError):
            return "retry", None, r
        return "ok", doc, r
    return "retry", None, r


def lookup_pass(
    root: str,
    candidates_path: str | None,
    max_seconds: float,
    only: set[str] | None,
    key_dir: str = KEY_DIR,
    sleep=time.sleep,
    clock=time.time,
) -> dict:
    db = open_db(root)
    own, domains = own_addresses(), own_domains()
    t0 = clock()
    if candidates_path and os.path.exists(candidates_path):
        enqueue(db, read_candidates(candidates_path), t0, own, domains, only)
    deadline = t0 + max_seconds
    active: dict[str, str | None] = {}
    report: dict = {}
    for name, spec in PROVIDERS.items():
        if only and name not in only:
            continue
        st = get_state(db, name)
        if spec["key"] is None:
            active[name] = None
            continue
        fp = key_fingerprint(spec["key"], key_dir)
        key = read_key(spec["key"], key_dir)
        if key is None:
            set_state(
                db,
                name,
                key_status="missing",
                last_error=f"no key file {spec['key']}",
                last_pass=t0,
            )
            report[name] = "disabled"
            continue
        if st["key_status"] == "invalid" and st["key_fp"] == fp:
            report[name] = "key rejected earlier, waiting for a new key file"
            set_state(db, name, last_pass=t0)
            continue
        if st["key_fp"] != fp:
            set_state(db, name, key_fp=fp, key_status="", fails=0)
        active[name] = key
    done = dict.fromkeys(active, 0)
    next_ok = dict.fromkeys(active, 0.0)
    while True:
        ts = clock()
        if ts >= deadline:
            break
        pick = None
        wait = None
        for name in active:
            spec = PROVIDERS[name]
            st = get_state(db, name)
            if st["backoff_until"] > ts:
                continue
            if used(db, name, spec["window"], ts) >= spec["limit"] or st["exhausted_day"] == day_of(
                ts
            ):
                continue
            if spec.get("day_cap") and used(db, name, "day", ts) >= spec["day_cap"]:
                continue
            row = db.execute(
                "SELECT indicator, itype, priority FROM queue WHERE source=? AND next_try<=? ORDER BY priority DESC, queued_at ASC LIMIT 1",
                (name, ts),
            ).fetchone()
            if not row:
                continue
            due = next_ok[name]
            if due <= ts:
                pick = (name, row)
                break
            wait = due if wait is None else min(wait, due)
        if not pick:
            if wait is None or wait >= deadline:
                break
            sleep(max(0.0, wait - ts))
            continue
        name, (value, itype, _) = pick
        spec = PROVIDERS[name]
        hit = db.execute(
            "SELECT expires_at FROM cache WHERE source=? AND indicator=?", (name, value)
        ).fetchone()
        if hit and hit[0] > ts:
            db.execute("DELETE FROM queue WHERE source=? AND indicator=?", (name, value))
            db.commit()
            continue
        outcome, doc, resp = do_lookup(db, name, itype, value, active[name], ts, own, domains)
        next_ok[name] = clock() + spec["interval"]
        if resp is not None:
            ri = rate_info(resp.headers)
            if ri:
                set_state(db, name, rate=json.dumps(ri, sort_keys=True))
        if outcome == "ok":
            ttl = spec["ttl"] if doc["found"] else spec["neg_ttl"]
            db.execute(
                "INSERT OR REPLACE INTO cache VALUES(?,?,?,?,?,?,?,?)",
                (
                    name,
                    value,
                    itype,
                    ts,
                    ts + ttl,
                    1 if doc["found"] else 0,
                    doc["verdict"],
                    json.dumps(doc, sort_keys=True),
                ),
            )
            db.execute("DELETE FROM queue WHERE source=? AND indicator=?", (name, value))
            set_state(
                db,
                name,
                fails=0,
                last_ok=ts,
                last_error="",
                key_status="valid" if active[name] else "",
            )
            db.execute("UPDATE state SET lookups_total=lookups_total+1 WHERE source=?", (name,))
            done[name] += 1
        elif outcome == "skip":
            db.execute("DELETE FROM queue WHERE source=? AND indicator=?", (name, value))
        elif outcome == "auth":
            set_state(
                db, name, key_status="invalid", last_error=f"key rejected (HTTP {resp.status})"
            )
            active.pop(name)
        elif outcome == "rate":
            st = get_state(db, name)
            fails = st["fails"] + 1
            ra = resp.headers.get("retry-after", "") if resp is not None else ""
            wait_s = int(ra) if ra.isdigit() else min(6 * 3600, 60 * 2**fails)
            if wait_s >= 3600 * 3 or resp is not None and resp.status == 402:
                set_state(db, name, exhausted_day=day_of(ts))
            set_state(
                db,
                name,
                fails=fails,
                backoff_until=ts + wait_s,
                last_error=f"rate limited (HTTP {resp.status if resp is not None else '?'}), backing off {wait_s}s",
            )
        else:  # retry: this indicator or the provider failed for now
            st = get_state(db, name)
            fails = st["fails"] + 1
            q = db.execute(
                "SELECT attempts FROM queue WHERE source=? AND indicator=?", (name, value)
            ).fetchone()
            attempts = (q[0] if q else 0) + 1
            if attempts >= 6:
                db.execute("DELETE FROM queue WHERE source=? AND indicator=?", (name, value))
            else:
                db.execute(
                    "UPDATE queue SET attempts=?, next_try=? WHERE source=? AND indicator=?",
                    (attempts, ts + min(6 * 3600, 600 * 2**attempts), name, value),
                )
            code = resp.status if resp is not None else "transport"
            set_state(
                db,
                name,
                fails=fails,
                backoff_until=ts + min(3600, 30 * 2 ** min(fails, 7)),
                last_error=f"HTTP {code}, backing off",
            )
        db.commit()
    for name in active:
        set_state(db, name, last_pass=clock())
    db.commit()
    try:
        return finish_pass(root, db, report, done, clock())
    finally:
        db.commit()
        db.close()


def export_cache(root: str, db, ts: float) -> dict[str, int]:
    out = os.path.join(root, "reputation", "export")
    os.makedirs(K.confined(root, out), exist_ok=True)
    counts: dict[str, int] = {}
    for name, spec in PROVIDERS.items():
        path = os.path.join(out, f"{name}.jsonl")
        n = 0
        with K.confined_open(root, path + ".tmp", "w") as f:
            for value, itype, looked, expires, doc in db.execute(
                "SELECT indicator, itype, looked_up_at, expires_at, doc FROM cache WHERE source=? AND expires_at > ?",
                (name, ts - 30 * 86400),
            ):
                d = json.loads(doc)
                d.update(
                    {
                        "source": name,
                        "indicator": value,
                        "indicator_type": itype,
                        "looked_up_at": iso(looked),
                        "expires_at": iso(expires),
                        "source_version": spec["api"],
                        "pulse_ids": [x["id"] for x in d.get("pulses") or []],
                        "pulse_names": [x.get("name", "") for x in d.get("pulses") or []],
                    }
                )
                f.write(json.dumps(d, sort_keys=True) + "\n")
                n += 1
        os.replace(K.confined(root, path + ".tmp"), K.confined(root, path))
        counts[name] = n
    return counts


def finish_pass(root: str, db, report: dict, done: dict, ts: float) -> dict:
    exported = export_cache(root, db, ts)
    for name, spec in PROVIDERS.items():
        st = get_state(db, name)
        has_key = spec["key"] is None or st["key_status"] != "missing"
        queue_n = db.execute("SELECT COUNT(*) FROM queue WHERE source=?", (name,)).fetchone()[0]
        quota = quota_row(db, name, ts)
        if not has_key:
            status, err = "disabled", st["last_error"]
        elif st["key_status"] == "invalid":
            status, err = "failed", st["last_error"]
        elif st["fails"] >= 3 and quota_exhausted(db, name, ts):
            # #4468: repeated 429s on a spent budget are the provider working as
            # limited, not a failure. The pass had nothing it was allowed to
            # fetch ("unchanged"), so the freshness alarm stays quiet; the note
            # says why and until when. Any other run of failures is still "failed".
            status = "unchanged"
            err = f"quota used up ({quota['used']}/{quota['limit']} per {spec['window']}); lookups resume {resumes(spec, ts)}"
        elif st["fails"] >= 3:
            status, err = "failed", st["last_error"]
        else:
            status, err = "ok", ""
        row = {
            "owner": "reputation",
            "kind": "lookup",
            "source": name,
            "upstream": spec["upstream"],
            "version": spec["api"],
            "upstream_release": spec["api"],
            "schedule": "queue pass every 15 min",
            "stale_after_hours": LOOKUP_STALE_HOURS,
            "licence": spec["licence"],
            "status": status,
            "last_attempt_at": iso(ts),
            "last_error": err[:300],
            "quota": quota,
            "counts": {
                "cached": exported.get(name, 0),
                "queued": queue_n,
                "looked_up_total": st["lookups_total"],
                "looked_up_this_pass": done.get(name, 0),
            },
            "ttl_hours": round(spec["ttl"] / 3600),
            "types": list(spec["types"]),
        }
        if status in ("ok", "unchanged"):
            row["synced_at"] = iso(ts)
        write_lookup_status(root, name, row)
    return {"looked_up": done, "providers": report, "exported": exported}


def write_lookup_status(root: str, name: str, row: dict) -> None:
    path = os.path.join(root, "status", f"{K.safe_name(name)}.json")
    os.makedirs(K.confined(root, os.path.dirname(path)), exist_ok=True)
    prev: dict = {}
    if os.path.exists(K.confined(root, path)):
        try:
            with K.confined_open(root, path) as f:
                prev = json.load(f)
        except (OSError, ValueError):
            prev = {}
    if "synced_at" not in row and prev.get("synced_at"):
        row["synced_at"] = prev["synced_at"]  # moves only on a successful pass
    with K.confined_open(root, path + ".tmp", "w") as f:
        json.dump({**prev, **row}, f, indent=1, sort_keys=True)
    os.replace(K.confined(root, path + ".tmp"), K.confined(root, path))


def cmd_lookup(a) -> int:
    only = set(a.only.split(",")) if a.only else None
    rep = lookup_pass(a.root, a.candidates, a.max_seconds, only, a.key_dir)
    print(json.dumps(rep, sort_keys=True))
    return 0


# ---------------------------------------------------------------------------
# Elasticsearch side: candidates and load
# ---------------------------------------------------------------------------

EVENT_INDICES = (
    "honeypot-v2-*,suricata-v2-*,zeek-v1-*,zeek-proxy-v1-*,huginn-v1-*,traefik-v1-*,portbridge-v2-*"
)


def cmd_candidates(a) -> int:
    es = K.es_from_env()
    own, domains = own_addresses(), own_domains()
    base = {
        "size": 0,
        "query": {
            "bool": {
                "filter": [{"range": {"@timestamp": {"gte": "now-7d"}}}],
                "must_not": [{"term": {"honeypot.internal_probe": True}}],
            }
        },
    }
    ips = es.req(
        "POST",
        f"/{EVENT_INDICES}/_search",
        {**base, "aggs": {"v": {"terms": {"field": "source.ip", "size": a.ips}}}},
    )
    hashes = es.req(
        "POST",
        f"/{EVENT_INDICES},extracted-files-v1-*/_search",
        {
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": "now-30d"}}},
            "aggs": {"v": {"terms": {"field": "file.hash.sha256", "size": a.hashes}}},
        },
    )
    dom = es.req(
        "POST",
        "/honeypot-v2-*/_search",
        {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": "now-7d"}}},
                        {"term": {"event.sensor": "dns-honeypot"}},
                    ]
                }
            },
            "aggs": {"v": {"terms": {"field": "honeypot.query", "size": a.domains}}},
        },
    )
    cands = []
    for b in ips["aggregations"]["v"]["buckets"]:
        if lookupable_ip(str(b["key"]), own):
            cands.append({"type": "ip", "value": str(b["key"]), "priority": b["doc_count"]})
    for b in hashes["aggregations"]["v"]["buckets"]:
        v = str(b["key"]).lower()
        if SHA256.match(v):
            cands.append(
                {"type": "sha256", "value": v, "priority": b["doc_count"] * 50}
            )  # a captured payload outranks a scanner
    for b in dom.get("aggregations", {}).get("v", {}).get("buckets", []):
        v = str(b["key"]).lower().strip(".")
        if lookupable_domain(v, domains):
            cands.append({"type": "domain", "value": v, "priority": b["doc_count"]})
    out = {"generated_at": now_s(), "candidates": cands}
    with K.confined_open(a.root, a.out, "w") as f:
        json.dump(out, f)
    print(
        json.dumps(
            {
                "candidates": {
                    t: sum(1 for c in cands if c["type"] == t) for t in ("ip", "sha256", "domain")
                }
            }
        )
    )
    return 0


def require(es, indices) -> bool:
    try:
        K.require_indices(es, indices)
        return True
    except RuntimeError:
        return False


def load(root: str, es, mode: str = "all") -> dict:
    """mode: all, feeds (the indicator catalog), lookups (the lookup results) or
    status (freshness rows only). Enrich policies are executed for what changed."""
    report: dict = {}
    statuses = {
        s: st
        for s, st in K.read_statuses([os.path.join(root, "status")]).items()
        if st.get("owner") == "reputation"
    }
    ioc_ok = mode in ("all", "feeds") and require(es, (IOC_INDEX,))
    rep_ok = mode in ("all", "lookups") and require(es, (REP_INDEX,))
    if mode != "status":
        for source in FEEDS:
            fdir = K.current_dir(root, source)
            if not (fdir and ioc_ok):
                continue
            man = K.read_manifest(root, fdir)
            rows = K.read_json(root, os.path.join(fdir, "iocs.json"))
            n = es.bulk(IOC_INDEX, K.ioc_docs(rows, source, man["version"]))
            es.req("POST", f"/{IOC_INDEX}/_refresh")
            es.req(
                "POST",
                f"/{IOC_INDEX}/_delete_by_query?refresh=true&conflicts=proceed",
                {
                    "query": {
                        "bool": {
                            "filter": [{"term": {"source": source}}],
                            "must_not": [{"term": {"ioc_version": man["version"]}}],
                        }
                    }
                },
                timeout=1800,
            )
            es.req(
                "PUT",
                f"/{META_INDEX}/_doc/{source}?refresh=true",
                K.meta_doc(man, statuses.get(source), n),
            )
            report[source] = {"version": man["version"], "rows": n}
        exdir = os.path.join(root, "reputation", "export")
        if rep_ok and os.path.isdir(K.confined(root, exdir)):
            for name in PROVIDERS:
                path = os.path.join(exdir, f"{name}.jsonl")
                if not os.path.exists(K.confined(root, path)):
                    continue
                with K.confined_open(root, path) as f:
                    docs = [
                        (f"{name}:{json.loads(ln)['indicator']}", json.loads(ln))
                        for ln in f
                        if ln.strip()
                    ]
                n = es.bulk(REP_INDEX, iter(docs))
                es.req("POST", f"/{REP_INDEX}/_refresh")
                es.req(
                    "POST",
                    f"/{REP_INDEX}/_delete_by_query?refresh=true&conflicts=proceed",
                    {
                        "query": {
                            "bool": {
                                "filter": [
                                    {"term": {"source": name}},
                                    {"range": {"expires_at": {"lt": "now-30d"}}},
                                ]
                            }
                        }
                    },
                )
                report[f"lookup:{name}"] = {"rows": n}
    for source, st in statuses.items():
        fields = {
            k: v
            for k, v in st.items()
            if k in K.STATUS_FIELDS or k in ("quota", "ttl_hours", "types", "owner")
        }
        if source in report:
            fields.pop("version", None)
            fields = {
                k: v
                for k, v in fields.items()
                if k
                in (
                    "status",
                    "last_attempt_at",
                    "synced_at",
                    "last_error",
                    "schedule",
                    "stale_after_hours",
                )
            }
        es.req(
            "POST",
            f"/{META_INDEX}/_update/{urllib.parse.quote(K.safe_name(source), safe='')}?refresh=true",
            {"doc": fields, "doc_as_upsert": True},
        )
    if mode != "status":
        feeds_changed = any(not k.startswith("lookup:") and k != "policies" for k in report)
        lookups_changed = any(k.startswith("lookup:") and v.get("rows") for k, v in report.items())
        for policy in POLICIES:
            if (policy == "apiary-reputation-v1" and not lookups_changed) or (
                policy != "apiary-reputation-v1" and not feeds_changed
            ):
                continue
            try:
                es.req(
                    "POST",
                    f"/_enrich/policy/{policy}/_execute?wait_for_completion=true",
                    timeout=1800,
                )
                report.setdefault("policies", []).append(policy)
            except urllib.error.HTTPError as e:
                report.setdefault("policy_errors", []).append(f"{policy}: HTTP {e.code}")
    return report


def cmd_load(a) -> int:
    print(json.dumps(load(a.root, K.es_from_env(), a.mode), sort_keys=True))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate")
    v.add_argument("--key-dir", default=KEY_DIR)
    v.add_argument("--only", default="")
    v.add_argument("--json", default="")
    f = sub.add_parser("fetch")
    f.add_argument("--root", required=True)
    f.add_argument("--sources", default="all")
    f.add_argument("--abusech-key-file", default=os.path.join(KEY_DIR, "abusech-auth-key"))
    c = sub.add_parser("candidates")
    c.add_argument("--root", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--ips", type=int, default=1500)
    c.add_argument("--hashes", type=int, default=500)
    c.add_argument("--domains", type=int, default=150)
    lk = sub.add_parser("lookup")
    lk.add_argument("--root", required=True)
    lk.add_argument("--candidates", default="")
    lk.add_argument("--max-seconds", type=float, default=840)
    lk.add_argument("--only", default="")
    lk.add_argument("--key-dir", default=KEY_DIR)
    ld = sub.add_parser("load")
    ld.add_argument("--root", required=True)
    ld.add_argument("--mode", choices=("all", "feeds", "lookups", "status"), default="all")
    a = p.parse_args(argv)
    try:
        return {
            "validate": cmd_validate,
            "fetch": cmd_fetch,
            "candidates": cmd_candidates,
            "lookup": cmd_lookup,
            "load": cmd_load,
        }[a.cmd](a)
    except (urllib.error.URLError, ValueError, RuntimeError, OSError, sqlite3.Error) as e:
        print(
            f"upstream-reputation-feeds: {a.cmd} failed: {type(e).__name__}: {e}", file=sys.stderr
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
