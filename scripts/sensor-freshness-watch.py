#!/usr/bin/env python3
"""Passive liveness for honeypot sensors that have steady traffic (#4183).

A sensor that answers requests but stops writing events is invisible to
the dashboard when its traffic is sparse. This check looks only at events
that reached Elasticsearch: for each sensor in STEADY_SENSORS it reads the
newest @timestamp in honeypot-v2-* and fails when that is older than
MAX_SILENCE_MIN, or when the sensor has no event in the last day at all.

STEADY_SENSORS are the sensors with an event in every hour of a 7-day
window (measured 2026-12-01: 169 of 168 hours each). beelzebub is not in
the list: its MCP persona logs tool calls only, and its HTTP/SSH/LDAP
personas see sparse traffic (106 of 168 hours), so a silence there is normal.
Nothing is written to any index; the check only reads.

Exit status: 0 all steady sensors fresh; 1 at least one stale or missing
sensor, or Elasticsearch could not be read (a run that could not read the
data must not look like a clean run). Each finding is printed to stdout.

Usage: ELASTICSEARCH_URL=http://elasticsearch:9200 python3 -I scripts/sensor-freshness-watch.py
"""
from __future__ import annotations

import base64
import json
import os
import ssl
import sys
import urllib.request
from datetime import datetime, timedelta, timezone

ES_URL = os.environ.get("ELASTICSEARCH_URL", "http://elasticsearch:9200").rstrip("/")
MAX_SILENCE_MIN = 120
STEADY_SENSORS = [
    "cowrie",
    "dionaea",
    "cisco-asa-honeypot",
    "multipot",
    "sentrypeer",
    "conpot",
    "conpot-iec104",
    "conpot-guardian",
    "conpot-kamstrup",
    "conpot-s7-1200",
    "conpot-s7-1500",
    "http-honeypot",
    "hellpot",
]



def _es_auth_header() -> str:
    """#3981: ES_USERNAME with ES_PASSWORD or ES_PASSWORD_FILE, or a curl
    config file (ES_CURL_CONFIG, `user = "name:password"`). Empty = anonymous."""
    user = os.environ.get("ES_USERNAME", "").strip()
    password = os.environ.get("ES_PASSWORD", "").strip()
    password_file = os.environ.get("ES_PASSWORD_FILE", "").strip()
    config = os.environ.get("ES_CURL_CONFIG", "").strip()
    if not password and password_file:
        with open(password_file, encoding="utf-8") as fh:
            password = fh.read().strip()
    if not user and config and os.path.isfile(config):
        with open(config, encoding="utf-8") as fh:
            for line in fh:
                key, _, value = line.partition("=")
                if key.strip() == "user":
                    user, _, password = value.strip().strip('"').partition(":")
    if not (user and password):
        return ""
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def _es_ssl_context(url: str):
    """The APIARY CA (ES_CA_CERT) for an https ES URL, TLS 1.2 minimum."""
    if not url.startswith("https:"):
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ca = os.environ.get("ES_CA_CERT", "").strip()
    if ca:
        ctx.load_verify_locations(cafile=ca)
    else:
        ctx.load_default_certs()
    return ctx


def newest_per_sensor() -> dict[str, str]:
    body = {
        "size": 0,
        "query": {"range": {"@timestamp": {"gte": "now-1d"}}},
        "aggs": {
            "s": {
                "terms": {"field": "event.sensor", "size": 200},
                "aggs": {"newest": {"max": {"field": "@timestamp"}}},
            }
        },
    }
    req = urllib.request.Request(
        f"{ES_URL}/honeypot-v2-*/_search",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    auth = _es_auth_header()
    if auth:
        req.add_header("Authorization", auth)
    with urllib.request.urlopen(req, timeout=60, context=_es_ssl_context(ES_URL)) as resp:
        data = json.load(resp)
    out: dict[str, str] = {}
    for bucket in data["aggregations"]["s"]["buckets"]:
        out[bucket["key"]] = bucket["newest"]["value_as_string"]
    return out


def main() -> int:
    try:
        newest = newest_per_sensor()
    except Exception as exc:  # noqa: BLE001 -- surfaced as a failure, never a clean run
        print(f"sensor-freshness-watch: FAILED: cannot read Elasticsearch: {exc}")
        return 1

    now = datetime.now(timezone.utc)
    limit = timedelta(minutes=MAX_SILENCE_MIN)
    stale: list[str] = []
    for sensor in STEADY_SENSORS:
        stamp = newest.get(sensor)
        if stamp is None:
            stale.append(f"{sensor}: no event in the last 24 h")
            continue
        seen = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        silence = now - seen
        if silence > limit:
            stale.append(f"{sensor}: last event {stamp} ({int(silence.total_seconds() // 60)} min ago)")
    if stale:
        print(f"sensor-freshness-watch: FAILED: {len(stale)} steady sensor(s) silent for more than {MAX_SILENCE_MIN} min")
        for line in stale:
            print(f"  - {line}")
        return 1
    print(f"sensor-freshness-watch: all {len(STEADY_SENSORS)} steady sensors wrote within {MAX_SILENCE_MIN} min")
    return 0


if __name__ == "__main__":
    sys.exit(main())
