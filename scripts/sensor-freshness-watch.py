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

A sensor can keep writing while one of its logs has stopped for good (#5222:
ten Zeek logs for three days, no alarm). So each kind of event of the sources
in KIND_SOURCES is judged on its own. Its limit is learned from the 14 days
before its last event: KIND_GAP_FACTOR times the longest silence it had then,
at least KIND_MIN_SILENCE_H hours. The single longest silence is left out, so an
outage that is over does not teach the watch to sit through the next one. A
kind with fewer than KIND_MIN_ACTIVE_HOURS hours of events in those days is too
rare to learn from and is not judged. Zeek also says itself when a log writer
dies; such a line in the last day is a finding at once.

It also watches the dashboard's page snapshots (`page-rollup-v1`, #5000): the
backend worker rewrites every one each 5 minutes, and a page whose snapshot
stops being renewed fails quietly, with a warning in the worker's log and an
ever older or slower page. A snapshot older than MAX_SNAPSHOT_AGE_MIN is a
finding. The worker removes the documents of pages it no longer has (#5132),
so what is reported here is a page it still should be writing. The list of
attack sources has a document per address instead (`dashboard-sources-v1`,
#5013); the time of its summary counts like a snapshot's.

Exit status: 0 all fresh; 1 at least one stale or missing
sensor or snapshot, or Elasticsearch could not be read (a run that could not read the
data must not look like a clean run). Each finding is printed to stdout.

Usage: ELASTICSEARCH_URL=http://elasticsearch:9200 python3 -I scripts/sensor-freshness-watch.py
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import ssl
import sys
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path


def _load_watch_outcome():
    """lib/watch_outcome.py in a checkout, beside this file where it is installed."""
    here = Path(__file__).resolve().parent
    places = (here / "lib" / "watch_outcome.py", here / "watch_outcome.py")
    path = next((p for p in places if p.is_file()), places[0])
    spec = importlib.util.spec_from_file_location("watch_outcome", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


watch_outcome = _load_watch_outcome()

ES_URL = os.environ.get("ELASTICSEARCH_URL", "http://elasticsearch:9200").rstrip("/")
MAX_SILENCE_MIN = 120
SNAPSHOT_INDEX = "page-rollup-v1"
SOURCE_INDEX = "dashboard-sources-v1"
MAX_SNAPSHOT_AGE_MIN = 30
# #3478: what apiary-decoy-check.py asked each decoy and got. Absent until the
# sender is configured; its events are in a family of their own.
DECOY_STATE = os.environ.get("DECOY_CHECK_STATE", "/state/state.json")
DECOY_INDEX = "decoy-check-v1-*"
DECOY_EVENT_MIN = 10  # how long an event may take to arrive
DECOY_SENDER_MAX_H = 3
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


# Per kind of event (#5222): (index patterns, field that names the kind).
KIND_SOURCES = (
    ("zeek-v1-*,zeek-proxy-v1-*", "event.category"),
    ("suricata-v2-*", "event.category"),
    ("huginn-v1-*", "huginn.kind"),
    ("honeypot-v2-*", "event.category"),
)
# The HTTP honeypots have also written attack classes ("scan", "wordpress") to
# that field; those come and go with the attackers. Only these name what a
# honeypot writes.
HONEYPOT_KINDS = ["authentication", "file", "network", "process", "web"]
KIND_WINDOW_DAYS = 30
KIND_LEARN_HOURS = 14 * 24
KIND_MIN_ACTIVE_HOURS = 24
KIND_MIN_SILENCE_H = 4
KIND_GAP_FACTOR = 3

ZEEK_REPORTER_INDICES = "zeek-v1-reporter-*,zeek-proxy-v1-reporter-*"
ZEEK_WRITER_LINES = ("terminating thread", "failed to rename")
ZEEK_ERROR_HOURS = 24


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


def es_search(index: str, body: dict) -> dict:
    req = urllib.request.Request(
        # Part of an answer would read as silence, so it is an error instead.
        f"{ES_URL}/{index}/_search?allow_partial_search_results=false",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    auth = _es_auth_header()
    if auth:
        req.add_header("Authorization", auth)
    with urllib.request.urlopen(req, timeout=60, context=_es_ssl_context(ES_URL)) as resp:
        return json.load(resp)


def read_time(value: object) -> datetime | None:
    """A stored time is a text with an explicit offset; anything else is not read
    as a time (a missing zone is never taken for this host's or for UTC)."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.utcoffset() is not None else None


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
    data = es_search("honeypot-v2-*", body)
    out: dict[str, str] = {}
    for bucket in data["aggregations"]["s"]["buckets"]:
        out[bucket["key"]] = bucket["newest"]["value_as_string"]
    return out


def page_snapshots() -> dict[str, str]:
    """Page id -> when its snapshot was made. Never fetches the answers."""
    data = es_search(
        SNAPSHOT_INDEX, {"size": 200, "_source": ["generated_at"], "query": {"match_all": {}}}
    )
    made = {hit["_id"]: hit["_source"].get("generated_at", "") for hit in data["hits"]["hits"]}
    # A pattern: the index is there once a backend that writes it has run. A
    # backend before that has the list as the page snapshot `sources`.
    rows = es_search(
        f"{SOURCE_INDEX}*", {"_source": ["as_of"], "query": {"term": {"kind": "summary"}}}
    )
    for hit in rows["hits"]["hits"]:
        made["sources"] = hit["_source"].get("as_of", "")
    return made


def stale_snapshots(
    made: dict[str, str], now: datetime, gaps: list[str] | None = None
) -> list[str]:
    """Findings per page; a page whose time cannot be read is also added to `gaps`."""
    if not made:
        return [f"{SNAPSHOT_INDEX}: holds no page snapshot"]
    out = []
    if "sources" not in made:
        out.append(f"{SOURCE_INDEX}: holds no list of attack sources")
    for page, stamp in sorted(made.items()):
        made_at = read_time(stamp)
        if made_at is None:
            out.append(f"page snapshot {page}: no readable time")
            if gaps is not None:
                gaps.append(out[-1])
            continue
        age = now - made_at
        if age > timedelta(minutes=MAX_SNAPSHOT_AGE_MIN):
            out.append(
                f"page snapshot {page}: last renewed {stamp} ({int(age.total_seconds() // 60)} min ago); "
                "the reason is in the backend-workers_worker log (`page rollup`, `source rows`)"
            )
    return out


def kind_hours(index: str, field: str) -> dict[tuple[str, str], list[int]]:
    """(sensor, kind) -> the hours since the epoch in which it wrote, ascending."""
    query: list[dict] = [{"range": {"@timestamp": {"gte": f"now-{KIND_WINDOW_DAYS}d/h"}}}]
    if index.startswith("honeypot-"):
        query.append({"terms": {"event.category": HONEYPOT_KINDS}})
    composite: dict = {
        "size": 5000,
        "sources": [
            {"sensor": {"terms": {"field": "event.sensor"}}},
            {"kind": {"terms": {"field": field}}},
            {"hour": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h"}}},
        ],
    }
    out: dict[tuple[str, str], list[int]] = {}
    while True:
        data = es_search(
            index,
            {
                "size": 0,
                "query": {"bool": {"filter": query}},
                "aggs": {"k": {"composite": composite}},
            },
        )
        page = data.get("aggregations", {}).get("k", {})
        for bucket in page.get("buckets", []):
            key = bucket["key"]
            out.setdefault((key["sensor"], key["kind"]), []).append(key["hour"] // 3_600_000)
        if not page.get("after_key"):
            return {name: sorted(hours) for name, hours in out.items()}
        composite["after"] = page["after_key"]


def kind_limit(hours: list[int]) -> int | None:
    """Hours of silence after which a kind is missing; None if it is too rare to say."""
    history = [h for h in hours if h > hours[-1] - KIND_LEARN_HOURS]
    if len(history) < KIND_MIN_ACTIVE_HOURS:
        return None
    gaps = sorted((b - a - 1 for a, b in zip(history, history[1:], strict=False)), reverse=True)
    usual = gaps[1] if len(gaps) > 1 else 0
    return max(KIND_MIN_SILENCE_H, KIND_GAP_FACTOR * (usual + 1))


def silent_kinds(hours: dict[tuple[str, str], list[int]], now: datetime) -> tuple[list[str], int]:
    """(findings, how many kinds were judged)."""
    now_hour = int(now.timestamp()) // 3600
    findings, judged = [], 0
    for (sensor, kind), active in sorted(hours.items()):
        limit = kind_limit(active)
        if limit is None:
            continue
        judged += 1
        silent = now_hour - active[-1] - 1  # whole hours without an event
        if silent >= limit:
            last = datetime.fromtimestamp(active[-1] * 3600, UTC).strftime("%Y-%m-%d %H:00Z")
            findings.append(
                f"{sensor} {kind}: no event for {silent} h, its limit is {limit} h "
                f"(last in the hour of {last})"
            )
    return findings, judged


def zeek_errors() -> list[dict]:
    data = es_search(
        ZEEK_REPORTER_INDICES,
        {
            "size": 1000,
            "sort": [{"@timestamp": "desc"}],
            "_source": ["@timestamp", "zeek.message", "event.sensor"],
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"zeek.level": "Reporter::ERROR"}},
                        {"range": {"@timestamp": {"gte": f"now-{ZEEK_ERROR_HOURS}h"}}},
                    ]
                }
            },
        },
    )
    return [hit["_source"] for hit in data["hits"]["hits"]]


def dead_writers(errors: list[dict]) -> list[str]:
    """One finding per sensor and message about a Zeek log writer, newest first."""
    found: dict[tuple[str, str], str] = {}
    for doc in errors:
        message = doc.get("zeek", {}).get("message", "")
        if any(line in message for line in ZEEK_WRITER_LINES):
            sensor = doc.get("event", {}).get("sensor", "zeek")
            found.setdefault((sensor, message), doc.get("@timestamp", ""))
    return [f"{sensor} at {stamp}: {message}" for (sensor, message), stamp in found.items()]


def decoy_state() -> dict:
    try:
        with open(DECOY_STATE, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {}


def decoy_event_arrived(check: dict, sent: datetime) -> bool:
    query: list[dict] = [
        {"term": {"event.sensor": check["sensor"]}},
        {
            "range": {
                "@timestamp": {
                    "gte": (sent - timedelta(minutes=2)).isoformat(),
                    "lte": (sent + timedelta(minutes=DECOY_EVENT_MIN)).isoformat(),
                }
            }
        },
    ]
    ports = [check[key] for key in ("event_port", "proxy_event_port") if check.get(key)]
    if ports:
        query.append({"terms": {"destination.port": ports}})
    data = es_search(
        DECOY_INDEX,
        {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": query}}},
    )
    return data["hits"]["total"]["value"] > 0


def old_enough(sends: list[dict], now: datetime) -> list[dict]:
    """The sends whose event has had its time to arrive."""
    limit = timedelta(minutes=DECOY_EVENT_MIN)
    return [s for s in sends if now - datetime.fromisoformat(s["at"]) >= limit]


def unrecorded(state: dict, now: datetime) -> list[str]:
    """The decoy of every answer since the last one that left an event.

    Not the UDP ones: their source address is joined less reliably (dns: 10 of
    66 relayed events without one in a day), so a miss there says little.
    """
    answered = [
        (send["at"], name)
        for name, check in state.get("decoys", {}).items()
        if not check.get("udp")
        for send in old_enough(check["sends"], now)
        if send["ok"]
    ]
    names: list[str] = []
    for at, name in sorted(answered, reverse=True):
        if decoy_event_arrived(state["decoys"][name], datetime.fromisoformat(at)):
            break
        names.append(name)
    return names


def decoy_findings(now: datetime) -> list[str]:
    """What the decoy check has to report; stops the sender if our events get lost.

    Two answers with no event since the last one that left an event, from two
    different decoys, most likely mean our public address changed: the pipeline
    would then count our own requests as a visitor's. With a single TCP decoy
    enabled it is two answers of that one. A `hold` file stops the sender until
    somebody looks and removes it. UDP decoys alone never set it.
    """
    hold = os.path.join(os.path.dirname(DECOY_STATE), "hold")
    if not os.path.exists(hold):
        state = decoy_state()
        lost = unrecorded(state, now)
        askable = sum(not c.get("udp") for c in state.get("decoys", {}).values())
        if len(lost) < 2 or len(set(lost)) < min(2, askable):
            return missed_decoys(state, now)
        with open(hold, "w", encoding="utf-8") as fh:
            fh.write(
                f"{now.isoformat(timespec='seconds')}: {', '.join(sorted(set(lost)))} answered, "
                f"but no event in {DECOY_INDEX}\n"
            )
    with open(hold, encoding="utf-8") as fh:
        return [f"decoy check: on hold, nothing is sent: {fh.read().strip()}"]


def missed_decoys(state: dict, now: datetime) -> list[str]:
    """One finding per decoy whose last two checks both failed, in either way."""
    if not state:
        return []
    updated = datetime.fromisoformat(state["updated"])
    if now - updated > timedelta(hours=DECOY_SENDER_MAX_H):
        return [f"decoy check: the sender has not run since {state['updated']}"]
    findings = []
    for name, check in sorted(state["decoys"].items()):
        misses = []
        for send in reversed(old_enough(check["sends"], now)[-2:]):
            if not send["ok"]:
                misses.append(f"expected {check['expected']}, got {send['got']} at {send['at']}")
            elif not decoy_event_arrived(check, datetime.fromisoformat(send["at"])):
                misses.append(
                    f"answered at {send['at']}, but no event of {check['sensor']} in {DECOY_INDEX} "
                    f"within {DECOY_EVENT_MIN} min"
                )
            else:
                break
        if len(misses) == 2:
            findings.append(f"decoy check {name}, port {check['port']}: {misses[0]}")
    return findings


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


def main() -> int:
    refuse_es_decoy(ES_URL)
    try:
        newest = newest_per_sensor()
        snapshots = page_snapshots()
        kinds = [(index, kind_hours(index, field)) for index, field in KIND_SOURCES]
        writers = dead_writers(zeek_errors())
    except Exception as exc:  # noqa: BLE001 -- surfaced as a failure, never a clean run
        print(f"sensor-freshness-watch: FAILED: cannot read Elasticsearch: {exc}")
        return 1
    try:
        missed = decoy_findings(datetime.now(UTC))
    except Exception as exc:  # noqa: BLE001 -- its own finding, the others still count
        missed = [f"decoy check: could not be judged: {exc}"]

    now = datetime.now(UTC)
    limit = timedelta(minutes=MAX_SILENCE_MIN)
    stale: list[str] = []
    unread: list[str] = []
    for sensor in STEADY_SENSORS:
        stamp = newest.get(sensor)
        if stamp is None:
            stale.append(f"{sensor}: no event in the last 24 h")
            continue
        seen = read_time(stamp)
        if seen is None:
            stale.append(f"{sensor}: no readable time")
            unread.append(stale[-1])
            continue
        silence = now - seen
        if silence > limit:
            stale.append(
                f"{sensor}: last event {stamp} ({int(silence.total_seconds() // 60)} min ago)"
            )
    old_pages = stale_snapshots(snapshots, now, unread)
    silent: list[str] = []
    judged = 0
    for index, hours in kinds:
        if not hours:
            silent.append(f"{index}: no event of any kind in {KIND_WINDOW_DAYS} days")
        found, count = silent_kinds(hours, now)
        silent += found
        judged += count
    if stale:
        print(
            f"sensor-freshness-watch: FAILED: {len(stale)} steady sensor(s) silent for more than {MAX_SILENCE_MIN} min or unreadable"
        )
    if old_pages:
        print(
            f"sensor-freshness-watch: FAILED: {len(old_pages)} dashboard page snapshot(s) not renewed for more than {MAX_SNAPSHOT_AGE_MIN} min or unreadable"
        )
    if silent:
        print(f"sensor-freshness-watch: FAILED: {len(silent)} kind(s) of event have stopped")
    if writers:
        print(
            f"sensor-freshness-watch: FAILED: {len(writers)} Zeek log writer message(s) in the last "
            f"{ZEEK_ERROR_HOURS} h; a writer that ended does not start again before Zeek restarts"
        )
    if missed:
        print(f"sensor-freshness-watch: FAILED: {len(missed)} decoy check finding(s)")
    findings = stale + old_pages + silent + writers + missed
    if watch_outcome.outcome(findings, unread) != watch_outcome.OK:
        for line in findings:
            print(f"  - {line}")
        return 1
    print(
        f"sensor-freshness-watch: all {len(STEADY_SENSORS)} steady sensors wrote within {MAX_SILENCE_MIN} min, "
        f"all {len(snapshots)} page snapshots are younger than {MAX_SNAPSHOT_AGE_MIN} min, "
        f"all {judged} judged kinds of event are within their limits"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
