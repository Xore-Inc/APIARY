#!/usr/bin/env python3
"""backfill-tunnel-attribution.py -- attribute historical tunnelled honeypot
events to the client portbridge relayed (#3573).

Attacker connections reach the homeserver sensors through the VPS portbridge
over WireGuard, so a sensor that does not speak PROXY protocol records the
tunnel peer as its client. The ip-enrichment worker joins each such line to
portbridge's connection log at ingest time. From the 2026-09 rebuild until
#3573 it could not read that log at all (sshfs `default_permissions` against
root:root 0640), so every tunnelled event since then reached Elasticsearch
with only the tunnel peer, and none has `source.ip`.

This script repeats the worker's join over what is already indexed:
`honeypot-v2-*` documents without `source.ip` against `portbridge-v2-*`.
The rule is the worker's rule (backend-service ip_enrichment/viamap.rs
`resolve`), constant for constant:

* The join key is the sensor-observed source port, which is portbridge's
  `via_port`, and the time the *connection* started -- the earliest line of
  the session for sensors that name sessions (cowrie `session`, conpot TCP `session_id`,
  mailoney `src_port` + `session_id`, dionaea's connection `id`), otherwise the line's own time.
* A dial matches when it was stamped up to DIAL_LEAD_SECONDS (galah:
  GALAH_DIAL_LEAD_SECONDS) before that start or CLOCK_SKEW_SECONDS after it, on a compatible transport, and on the
  same target port where the sensor's listen port is known to equal it.
* TCP: every matching dial must name the same client, or the document is
  AMBIGUOUS. Where the sensor does not say which port portbridge dialled, a
  different client on the port in the RIVAL_LOOKBACK_SECONDS before the line
  also makes it AMBIGUOUS. UDP: the newest dial up to UDP_SESSION_MAX_AGE_SECONDS back is
  the session, unless a rival sits too close to the line to order.
* conpot UDP (#5101): the port is that of the client that opened the session.
  A later line of the session is AMBIGUOUS when another client was on the same
  service from UDP_RELAY_IDLE_SECONDS before the session to the line.
* Backfill only: a window that overlaps a gap in portbridge-v2 (no dial at all
  for more than GAP_SECONDS) is NO_COVERAGE, never attributed -- the dial that
  would have made it ambiguous may be in the gap.

Nothing is guessed. Every document lands in exactly one outcome:

  attributed    exactly one client fits; --apply writes it
  ambiguous     two or more clients fit
  unmatched     no dial fits (the right one was never logged or indexed)
  no_coverage   portbridge-v2 has a gap over the window
  no_port       the document carries no tunnel-side source port
  no_time       the document carries no usable sensor time
  proxied       arrived through Traefik, not portbridge (galah 8890,
                hellpot 8090) -- not this join's to answer
  loopback      the sensor's own healthcheck (127.0.0.1/::1), never an attacker
  other         no tunnel address at all (another fleet address, or none)

A dionaea incident with several tunnel connections takes the worst outcome of
them, in the order above, and is attributed only when all of them are.

Writes (--apply only): one throttled `_update_by_query` per batch on the
document's own backing index, through the `geoip-honeypot` pipeline, so
`source.ip` and geo/ASN are derived exactly as at ingest. The script sets the
sensor's own address fields as the worker would have, plus
`honeypot.fleet_peer`, `honeypot.tunnel_attribution` and
`honeypot.tunnel_attribution_by: backfill`. --save-before keeps the documents
as they were, --restore puts them back. Each field is only written while it still holds the tunnel value and while `source.ip` is still
absent, so a re-run or a concurrent writer is never clobbered. With
--mark-unattributed, ambiguous/unmatched/no_coverage documents get only
`honeypot.tunnel_attribution`, so they stay countable in Elasticsearch.

Elasticsearch has no host-published port and wants a login, so run it from a
throwaway container on its network. docs/TUNNEL-ATTRIBUTION.md has the command.

Env:
    ES_URL   Elasticsearch base URL (default: http://elasticsearch:9200)
    ES_CURL_CONFIG, ES_CA_CERT   login and CA (scripts/es_login.py)
"""

from __future__ import annotations

import argparse
import bisect
import collections
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

import es_login

# -- the join rule; keep in step with backend-service ip_enrichment/viamap.rs
TUNNEL_PEER_IP = "10.8.0.1"
LOOPBACK_IPS = ("127.0.0.1", "::1")
CLOCK_SKEW_SECONDS = 2
DIAL_LEAD_SECONDS = 4
# galah stamps its line when the LLM answer is finished, up to its 100 s
# WriteTimeout after the connection opened (#4994).
GALAH_DIAL_LEAD_SECONDS = 100 + DIAL_LEAD_SECONDS
UDP_SESSION_MAX_AGE_SECONDS = 3600
# mailoney names its connections by src_port + a session counter that restarts
# with the container (#3815); a session start older than this is not trusted.
MAILONEY_SESSION_TTL_SECONDS = 15 * 60
RIVAL_LOOKBACK_SECONDS = 600
# backfill only: silence in portbridge-v2 longer than this is a gap
GAP_SECONDS = 300

HONEYPOT_INDEX = "honeypot-v2-*"
PORTBRIDGE_INDEX = "portbridge-v2-*"
PIPELINE = "geoip-honeypot"

ATTRIBUTED, AMBIGUOUS, UNMATCHED = "attributed", "ambiguous", "unmatched"
NO_COVERAGE, NO_PORT, NO_TIME = "no_coverage", "no_port", "no_time"
PROXIED, LOOPBACK, OTHER = "proxied", "loopback", "other"
OUTCOMES = (
    ATTRIBUTED,
    AMBIGUOUS,
    UNMATCHED,
    NO_COVERAGE,
    NO_PORT,
    NO_TIME,
    PROXIED,
    LOOPBACK,
    OTHER,
)
# Severity order for combining several joins in one document (worst last).
_SEVERITY = {
    o: i for i, o in enumerate((ATTRIBUTED, NO_TIME, NO_PORT, NO_COVERAGE, UNMATCHED, AMBIGUOUS))
}
# What the worker writes into tunnel_attribution for each joined outcome.
LABELS = {
    ATTRIBUTED: "portbridge",
    AMBIGUOUS: "ambiguous",
    UNMATCHED: "unmatched",
    NO_COVERAGE: "unmatched",
    NO_PORT: "unmatched",
    NO_TIME: "unmatched",
}

# honeypot.tunnel_attribution_by: tells a corrected event from one the worker
# attributed while it was indexed.
CORRECTED_BY = "backfill"

TCP, UDP, UNKNOWN = "tcp", "udp", ""

# Sensors whose listen port equals portbridge's target port (live RULES,
# 2026-10-09). A wrong entry can only cost a match, never create one: two TCP
# connections to one target cannot share a source port at the same time.
WANT_PORT_FIELD = {
    "dionaea": "dst_port",
    "mailoney": "dst_port",
    "dns-honeypot": "port",
    "cisco-asa-honeypot": "port",
}
# cowrie's compose publishes 19022 -> 2222 and 19023 -> 2223.
COWRIE_TARGETS = {2222: 19022, 2223: 19023}
# elasticpot's compose publishes 9201 -> 9200, and portbridge dials 9201 (#3811).
ELASTICPOT_TARGETS = {9200: 9201}
CONPOT_UDP_KINDS = ("snmp", "bacnet", "ipmi", "tftp")
CONPOT_UDP_PORTS = (161, 623, 47808, 69)
# What portbridge dials for a conpot UDP service.
CONPOT_UDP_TARGETS = {161: 19161, 623: 623, 47808: 47808}
# Until #5101 conpot kept one UDP session for every client behind the relay,
# and logged all of them with the port of the first. Only the datagram that
# opened the session surely has the right port; for a later line no other
# client may have been on that service. portbridge forgets a UDP client two
# minutes after its last reply (udpReplyWindow).
CONPOT_SESSION_OPENING_SECONDS = 0.05
UDP_RELAY_IDLE_SECONDS = 120
GALAH_PROXIED_PORT = "8890"
HELLPOT_PROXIED_PORT = "8090"

_TIME_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*(Z|[+-]\d{2}:?\d{2})?"
)


def parse_time(raw) -> float:
    """Epoch seconds for any stamp a sensor writes; 0 when unusable.

    Mirrors sensors.rs parse_sensor_time: RFC 3339 with Z or an offset,
    space-separated date and time, galah's Go form ("... +0200 CEST m=+...")
    and naive stamps, which the sensors write in UTC.
    """
    if not isinstance(raw, str) or not raw:
        return 0
    m = _TIME_RE.match(raw.strip())
    if not m:
        return 0
    y, mo, d, h, mi, s, frac, tz = m.groups()
    try:
        base = dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), tzinfo=dt.UTC)
    except ValueError:
        return 0
    seconds = base.timestamp() + (float("0." + frac) if frac else 0.0)
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        seconds -= sign * (int(digits[:2]) * 3600 + int(digits[2:4]) * 60)
    return seconds


def transport_of(raw) -> str:
    value = str(raw or "").strip().lower()
    return value if value in (TCP, UDP) else UNKNOWN


def as_port(raw) -> int:
    """A port from an int, a numeric string, or an "addr:port" string."""
    if isinstance(raw, bool):
        return 0
    if isinstance(raw, (int, float)):
        return int(raw)
    if isinstance(raw, str):
        tail = raw.rsplit(":", 1)[-1].strip()
        return int(tail) if tail.isdigit() else 0
    return 0


def split_host_port(addr) -> tuple[str, str] | None:
    if not isinstance(addr, str) or not addr:
        return None
    if addr.startswith("["):
        host, sep, port = addr[1:].partition("]:")
        return (host, port) if sep and host and port else None
    host, sep, port = addr.rpartition(":")
    return (host, port) if sep and host and port else None


# -- portbridge-v2 ------------------------------------------------------------


@dataclass(frozen=True)
class Dial:
    at: int
    ip: str
    target_port: int
    transport: str


@dataclass
class Portbridge:
    """via_port -> dials, plus where portbridge-v2 has no data at all."""

    by_port: dict = field(default_factory=lambda: collections.defaultdict(list))
    # every dial to one of CONPOT_UDP_TARGETS, by target port
    conpot_udp: dict = field(default_factory=lambda: collections.defaultdict(list))
    times: list = field(default_factory=list)
    gaps: list = field(default_factory=list)  # (start, end): no dial strictly between
    _gap_starts: list = field(default_factory=list)
    _seen: set = field(default_factory=set)

    def add(self, source: dict) -> None:
        pb = source.get("portbridge") or {}
        ip = pb.get("src_ip")
        via = as_port(pb.get("via_port"))
        at = int(parse_time(pb.get("time")))
        if not ip or not via or not at:
            return
        target = pb.get("target")
        target_port = as_port(target) if isinstance(target, str) and ":" in target else 0
        key = (via, at, ip, target_port)
        if key in self._seen:  # #1776 shipped some lines twice
            return
        self._seen.add(key)
        dial = Dial(at, ip, target_port, transport_of(pb.get("proto")))
        self.by_port[via].append(dial)
        if dial.transport == UDP and target_port in CONPOT_UDP_TARGETS.values():
            self.conpot_udp[target_port].append(dial)
        self.times.append(at)

    def finish(self, gap_seconds: int = GAP_SECONDS) -> None:
        self._seen = set()
        self.times.sort()
        self.gaps = [
            (a, b) for a, b in zip(self.times, self.times[1:], strict=False) if b - a > gap_seconds
        ]
        self._gap_starts = [a for a, _ in self.gaps]

    def covered(self, lo: float, hi: float) -> bool:
        """Whether portbridge-v2 has data throughout [lo, hi]."""
        if not self.times or lo < self.times[0] or hi > self.times[-1]:
            return False
        # Gaps are disjoint and sorted, so the last one starting before `hi`
        # is the only one that can still reach past `lo`.
        i = bisect.bisect_left(self._gap_starts, hi)
        return not (i > 0 and self.gaps[i - 1][1] > lo)


def resolve(
    pb: Portbridge,
    via_port: int,
    at: float,
    want_port: int = 0,
    transport: str = UNKNOWN,
    tcp_lead: int = DIAL_LEAD_SECONDS,
) -> tuple[str, str | None, int | None]:
    """The worker's join (viamap.rs `resolve`). Returns (outcome, client, dial time)."""
    if not via_port:
        return NO_PORT, None, None
    if not at:
        return NO_TIME, None, None
    lead = UDP_SESSION_MAX_AGE_SECONDS if transport == UDP else tcp_lead
    lo, hi = at - lead, at + CLOCK_SKEW_SECONDS

    def fits(d: Dial) -> bool:
        return (
            lo <= d.at <= hi
            and (not want_port or not d.target_port or d.target_port == want_port)
            and (not transport or not d.transport or d.transport == transport)
        )

    candidates = [d for d in pb.by_port.get(via_port, ()) if fits(d)]
    if not candidates:
        return (UNMATCHED if pb.covered(lo, hi) else NO_COVERAGE), None, None
    newest = max(candidates, key=lambda d: d.at)
    if transport == UDP:
        rival = any(
            d.ip != newest.ip and (d.at >= at - DIAL_LEAD_SECONDS or d.at == newest.at)
            for d in candidates
        )
        window = (newest.at, hi)
    elif not want_port:
        look = at - RIVAL_LOOKBACK_SECONDS
        rival = any(
            d.ip != newest.ip
            and look <= d.at <= hi
            and (not transport or not d.transport or d.transport == transport)
            for d in pb.by_port.get(via_port, ())
        )
        window = (look, hi)
    else:
        rival = any(d.ip != newest.ip for d in candidates)
        window = (lo, hi)
    if rival:
        return AMBIGUOUS, None, None
    if not pb.covered(*window):
        return NO_COVERAGE, None, None
    return ATTRIBUTED, newest.ip, newest.at


# -- honeypot-v2 documents ----------------------------------------------------


@dataclass
class Need:
    """One tunnel address in a document that the join has to answer."""

    via_port: int
    line_at: float
    session: tuple | None
    want_port: int
    transport: str
    # (honeypot-relative path, value it must still hold, new value with {ip})
    writes: tuple = ()
    lead: int = DIAL_LEAD_SECONDS
    # conpot UDP: the line's own time, when its session may have been shared
    shared_until: float = 0


def sensor_of(source: dict) -> str:
    return str(
        (source.get("event") or {}).get("sensor")
        or (source.get("honeypot") or {}).get("sensor")
        or ""
    )


def _peer(ip) -> str | None:
    """Terminal outcome for a sensor-observed address that is not the tunnel."""
    if ip in LOOPBACK_IPS:
        return LOOPBACK
    if ip != TUNNEL_PEER_IP:
        return OTHER
    return None


def classify(source: dict) -> tuple[str | None, list]:
    """Either a terminal outcome, or the joins this document needs.

    One branch per sensor shape the worker has a bespoke enricher for
    (sensors.rs), then the generic flat src_ip/src_port shape, then
    dionaea_incident.json's nested connections.
    """
    h = source.get("honeypot") or {}
    sensor = sensor_of(source)

    if "REMOTE_ADDR" in h:  # hellpot
        hp = split_host_port(h.get("REMOTE_ADDR"))
        if not hp:
            return OTHER, []
        ip, port = hp
        if (done := _peer(ip)) is not None:
            return done, []
        if str(h.get("DST_PORT")) == HELLPOT_PROXIED_PORT:
            return PROXIED, []
        writes = (
            ("src_ip", TUNNEL_PEER_IP, "{ip}"),
            ("REMOTE_ADDR", h["REMOTE_ADDR"], "{ip}:" + port),
        )
        return None, [
            Need(
                as_port(port),
                parse_time(h.get("time")),
                None,
                as_port(h.get("DST_PORT")),
                TCP,
                writes,
            )
        ]

    if "source_ip" in h and ("sip_message" in h or sensor == "sentrypeer"):  # sentrypeer
        hp = split_host_port(h.get("source_ip"))
        if not hp:
            return OTHER, []
        ip, port = hp
        if (done := _peer(ip)) is not None:
            return done, []
        writes = (("src_ip", TUNNEL_PEER_IP, "{ip}"), ("source_ip", h["source_ip"], "{ip}:" + port))
        return None, [
            Need(
                as_port(port),
                parse_time(h.get("event_timestamp")),
                None,
                0,
                transport_of(h.get("transport_type")),
                writes,
            )
        ]

    if "srcIP" in h:  # galah
        if (done := _peer(h.get("srcIP"))) is not None:
            return done, []
        if str(h.get("port")) == GALAH_PROXIED_PORT:
            return PROXIED, []
        writes = (("src_ip", TUNNEL_PEER_IP, "{ip}"), ("srcIP", TUNNEL_PEER_IP, "{ip}"))
        want_port = as_port(h.get("port"))
        return None, [
            Need(
                as_port(h.get("srcPort")),
                parse_time(h.get("eventTime")),
                None,
                want_port,
                TCP,
                writes,
                GALAH_DIAL_LEAD_SECONDS if want_port else DIAL_LEAD_SECONDS,
            )
        ]

    ev = h.get("event")
    if isinstance(ev, dict) and "SourceIp" in ev:  # beelzebub
        if (done := _peer(ev.get("SourceIp"))) is not None:
            return done, []
        writes = (("src_ip", TUNNEL_PEER_IP, "{ip}"), ("event.SourceIp", TUNNEL_PEER_IP, "{ip}"))
        return None, [
            Need(
                as_port(ev.get("SourcePort")), parse_time(ev.get("DateTime")), None, 0, TCP, writes
            )
        ]

    if h.get("src_ip"):  # the generic flat shape
        if (done := _peer(h.get("src_ip"))) is not None:
            return done, []
        transport = transport_of(h.get("transport") or (h.get("connection") or {}).get("transport"))
        conpot = sensor.startswith("conpot")
        if not transport:
            if sensor in ("cowrie", "elasticpot", "mailoney"):
                transport = TCP
            elif conpot:
                udp = (h.get("protocol") or h.get("data_type")) in CONPOT_UDP_KINDS or as_port(
                    h.get("dst_port")
                ) in CONPOT_UDP_PORTS
                transport = UDP if udp else TCP
        session = None
        if sensor == "cowrie" and h.get("session"):
            session = (sensor, str(h["session"]))
        elif conpot and transport == TCP and (h.get("session_id") or h.get("id")):
            session = (sensor, str(h.get("session_id") or h["id"]))
        elif (
            sensor == "mailoney"
            and h.get("session_id") not in (None, "")
            and as_port(h.get("src_port"))
        ):
            session = (sensor, f"{as_port(h.get('src_port'))}/{h['session_id']}")
        want_field = WANT_PORT_FIELD.get(sensor)
        if want_field:
            want = as_port(h.get(want_field))
        elif sensor == "cowrie":
            want = COWRIE_TARGETS.get(as_port(h.get("dst_port")), 0)
        elif sensor == "elasticpot":
            want = ELASTICPOT_TARGETS.get(as_port(h.get("dst_port")), 0)
        elif conpot and transport == TCP:
            want = as_port(h.get("dst_port"))
        elif conpot:
            want = CONPOT_UDP_TARGETS.get(as_port(h.get("dst_port")), 0)
        else:
            want = 0
        line_at = parse_time(
            h.get("timestamp")
            or h.get("time")
            or h.get("event_timestamp")
            or h.get("eventTime")
            or h.get("event_time")
        )
        shared_until = 0.0
        if conpot and transport == UDP and (opened := parse_time(h.get("session_time"))):
            # The port is the one of the client that opened the session.
            if line_at - opened > CONPOT_SESSION_OPENING_SECONDS:
                shared_until = line_at
            line_at = opened
        return None, [
            Need(
                as_port(h.get("src_port")),
                line_at,
                session,
                want,
                transport,
                (("src_ip", TUNNEL_PEER_IP, "{ip}"),),
                shared_until=shared_until,
            )
        ]

    data = h.get("data")  # dionaea_incident.json
    if isinstance(data, dict):
        needs, saw_loopback = [], False
        line_at = parse_time(h.get("timestamp"))
        for key in ("connection", "parent", "child"):
            conn = data.get(key)
            if not isinstance(conn, dict):
                continue
            rip = conn.get("remote_ip")
            saw_loopback = saw_loopback or rip in LOOPBACK_IPS
            if rip != TUNNEL_PEER_IP:
                continue
            session = ("dionaea-incident", str(conn["id"])) if conn.get("id") else None
            needs.append(
                Need(
                    as_port(conn.get("remote_port")),
                    line_at,
                    session,
                    as_port(conn.get("local_port")),
                    transport_of(conn.get("transport")),
                    ((f"data.{key}.remote_ip", TUNNEL_PEER_IP, "{ip}"),),
                )
            )
        if needs:
            return None, needs
        return (LOOPBACK if saw_loopback else OTHER), []
    return OTHER, []


@dataclass
class Decision:
    outcome: str
    # honeypot-relative path -> [value it must still hold (None: absent), new value]
    writes: dict = field(default_factory=dict)
    lag: list = field(default_factory=list)  # anchor minus dial time, attributed joins


def decide(source: dict, pb: Portbridge, starts: dict) -> Decision:
    """The outcome for one document, and what --apply would write."""
    terminal, needs = classify(source)
    if terminal is not None:
        return Decision(terminal)
    outcomes, writes, lags = [], {}, []
    for need in needs:
        at = need.line_at
        if need.session is not None and need.line_at:
            start = starts.get(need.session, need.line_at)
            if (
                need.session[0] == "mailoney"
                and need.line_at - start > MAILONEY_SESSION_TTL_SECONDS
            ):
                at = need.line_at  # a counter that restarted, not this connection's start
            else:
                at = min(start, need.line_at)
        outcome, ip, dial_at = resolve(
            pb, need.via_port, at, need.want_port, need.transport, need.lead
        )
        if outcome == ATTRIBUTED and need.shared_until:
            lo, hi = at - UDP_RELAY_IDLE_SECONDS, need.shared_until + CLOCK_SKEW_SECONDS
            others = pb.conpot_udp.get(need.want_port, ())
            if not need.want_port or any(d.ip != ip and lo <= d.at <= hi for d in others):
                outcome = AMBIGUOUS
            elif not pb.covered(lo, hi):
                outcome = NO_COVERAGE
        outcomes.append(outcome)
        if outcome == ATTRIBUTED:
            lags.append(round(at - dial_at))
            for path, old, template in need.writes:
                writes[path] = [old, template.format(ip=ip)]
    worst = max(outcomes, key=_SEVERITY.__getitem__)
    if worst != ATTRIBUTED:
        return Decision(worst, {"tunnel_attribution": [None, LABELS[worst]]})
    writes["fleet_peer"] = [None, TUNNEL_PEER_IP]
    # The live worker has usually labelled the document "unmatched" already;
    # that label is what an attribution replaces (ambiguous stays final).
    writes["tunnel_attribution"] = [[None, LABELS[UNMATCHED]], LABELS[ATTRIBUTED]]
    writes["tunnel_attribution_by"] = [None, CORRECTED_BY]
    return Decision(ATTRIBUTED, writes, lags)


def _real(ip) -> bool:
    return bool(ip) and ip != TUNNEL_PEER_IP and ip not in LOOPBACK_IPS


def _as_unrewritten(source: dict) -> dict:
    """The document as the sensor wrote it: a client address the worker put
    in place of the tunnel peer goes back to the peer, so classify() sees the
    joins the line needed. Flat lines carry it in honeypot.src_ip; dionaea
    incidents in the nested connection / parent / child remote_ip (#3832).
    """
    h = source.get("honeypot") or {}
    if _real(h.get("src_ip")):
        return {**source, "honeypot": {**h, "src_ip": TUNNEL_PEER_IP}}
    data = h.get("data")
    if isinstance(data, dict) and not h.get("src_ip"):
        back = {
            k: {**c, "remote_ip": TUNNEL_PEER_IP}
            for k, c in data.items()
            if k in ("connection", "parent", "child")
            and isinstance(c, dict)
            and _real(c.get("remote_ip"))
        }
        if back:
            return {**source, "honeypot": {**h, "data": {**data, **back}}}
    return source


def record_start(starts: dict, source: dict) -> None:
    """Pass 1: the earliest time seen for every named session.

    Lines the live worker already attributed carry the client's address, not
    the tunnel peer's, and classify() answers "other" for them without a
    session. They are still the lines that opened the connection (mailoney's
    envelope lines, cowrie's connect), so they count here as if the worker had
    not rewritten them (#3815). Dionaea incidents are the same: the worker
    rewrites each nested connection's remote_ip, and that connection's first
    incident is the one that opened it (#3832).
    """
    _, needs = classify(_as_unrewritten(source))
    for need in needs:
        if need.session is not None and need.line_at:
            known = starts.get(need.session)
            if known is None or need.line_at < known:
                starts[need.session] = need.line_at


# -- Elasticsearch ------------------------------------------------------------


class Elasticsearch:
    def __init__(self, url: str):
        self.url = url.rstrip("/")

    def request(
        self, method: str, path: str, body: dict | bytes | None = None, timeout: int = 300
    ) -> dict:
        data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        req = urllib.request.Request(
            f"{self.url}{path}",
            data=data,
            method=method,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                return json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as e:
            sys.exit(
                f"elasticsearch {method} {path} -> {e.code}: {e.read().decode(errors='replace')[:600]}"
            )

    def scan(self, index: str, query: dict, source: list[str], page: int = 10000) -> Iterator[dict]:
        """Every hit, through a point in time (read-only; closed afterwards)."""
        pit = self.request("POST", f"/{index}/_pit?keep_alive=5m")["id"]
        after = None
        try:
            while True:
                body = {
                    "size": page,
                    "query": query,
                    "_source": source,
                    "pit": {"id": pit, "keep_alive": "5m"},
                    "sort": [{"_shard_doc": "asc"}],
                    "track_total_hits": False,
                }
                if after is not None:
                    body["search_after"] = after
                result = self.request("POST", "/_search", body)
                pit = result.get("pit_id", pit)
                hits = result["hits"]["hits"]
                if not hits:
                    return
                yield from hits
                after = hits[-1]["sort"]
        finally:
            self.request("DELETE", "/_pit", {"id": pit})


HONEYPOT_SOURCE = [
    "@timestamp",
    "event.sensor",
    "source.ip",
    "honeypot.sensor",
    "honeypot.src_ip",
    "honeypot.src_port",
    "honeypot.timestamp",
    "honeypot.time",
    "honeypot.event_timestamp",
    "honeypot.eventTime",
    "honeypot.event_time",
    "honeypot.session_time",
    "honeypot.session",
    "honeypot.id",
    "honeypot.session_id",
    "honeypot.dst_port",
    "honeypot.port",
    "honeypot.transport",
    "honeypot.data_type",
    "honeypot.protocol",
    "honeypot.connection.transport",
    "honeypot.REMOTE_ADDR",
    "honeypot.DST_PORT",
    "honeypot.source_ip",
    "honeypot.sip_message",
    "honeypot.transport_type",
    "honeypot.srcIP",
    "honeypot.srcPort",
    "honeypot.event.SourceIp",
    "honeypot.event.SourcePort",
    "honeypot.event.DateTime",
    "honeypot.data.connection",
    "honeypot.data.parent",
    "honeypot.data.child",
]
# sip_message is fetched only to recognise sentrypeer's shape.


def time_filter(since: str | None, until: str | None) -> list:
    if not since and not until:
        return []
    rng = {}
    if since:
        rng["gte"] = since
    if until:
        rng["lt"] = until
    return [{"range": {"@timestamp": rng}}]


def unattributed_query(since: str | None, until: str | None, sensors: list[str]) -> dict:
    filters = time_filter(since, until)
    if sensors:
        filters.append({"terms": {"event.sensor": sensors}})
    return {"bool": {"filter": filters, "must_not": [{"exists": {"field": "source.ip"}}]}}


def sessions_query(since: str | None, until: str | None, sensors: list[str]) -> dict:
    """Every document that can carry a session start, attributed or not."""
    filters = time_filter(since, until)
    if sensors:  # a session never spans two sensors
        filters.append({"terms": {"event.sensor": sensors}})
    return {
        "bool": {
            "filter": filters,
            "should": [
                {"term": {"event.sensor": "cowrie"}},
                {"term": {"event.sensor": "mailoney"}},
                {"prefix": {"event.sensor": "conpot"}},
                {"exists": {"field": "honeypot.data.connection.id"}},
                {"exists": {"field": "honeypot.data.parent.id"}},
                {"exists": {"field": "honeypot.data.child.id"}},
            ],
            "minimum_should_match": 1,
        }
    }


UPDATE_SCRIPT = """
if (ctx._source.source != null && ctx._source.source.ip != null) { ctx.op = 'noop'; return; }
def h = ctx._source.honeypot;
def writes = params.docs[ctx._id];
if (h == null || writes == null) { ctx.op = 'noop'; return; }
boolean changed = false;
for (def w : writes.entrySet()) {
  def parts = w.getKey().splitOnToken('.');
  def cur = h;
  for (int i = 0; i < parts.length - 1 && cur != null; i++) {
    cur = (cur instanceof Map) ? cur.get(parts[i]) : null;
  }
  if (!(cur instanceof Map)) continue;
  def last = parts[parts.length - 1];
  def expected = w.getValue()[0];
  def current = cur.get(last);
  boolean holds = expected instanceof List ? expected.contains(current)
      : (expected == null ? current == null : expected.equals(current));
  if (holds) {
    cur.put(last, w.getValue()[1]);
    changed = true;
  }
}
if (!changed) { ctx.op = 'noop'; }
"""


def apply_batch(es: Elasticsearch, index: str, docs: dict, rps: float) -> dict:
    body = {
        "query": {"ids": {"values": list(docs)}},
        "script": {"lang": "painless", "source": UPDATE_SCRIPT, "params": {"docs": docs}},
    }
    path = (
        f"/{index}/_update_by_query?pipeline={PIPELINE}&conflicts=proceed&refresh=false"
        f"&wait_for_completion=true&requests_per_second={rps}"
    )
    return es.request("POST", path, body, timeout=3600)


def save_before(es: Elasticsearch, index: str, ids: list[str], handle) -> None:
    """The whole documents as they are now, one JSON line each, for --restore."""
    result = es.request("POST", f"/{index}/_mget", {"ids": ids})
    for doc in result["docs"]:
        if not doc.get("found"):
            continue
        kept = {k: doc[k] for k in ("_index", "_id", "_source")}
        handle.write(json.dumps(kept) + "\n")
    handle.flush()


def restore(es: Elasticsearch, lines: Iterable[str], batch: int = 500) -> dict:
    """Put documents saved by --save-before back, byte for byte, no pipeline."""
    counts: collections.Counter = collections.Counter()
    chunk: list[str] = []

    def flush() -> None:
        if not chunk:
            return
        body = ("\n".join(chunk) + "\n").encode()
        for item in es.request("POST", "/_bulk?pipeline=_none", body)["items"]:
            counts["restored" if item["index"]["status"] < 300 else "failed"] += 1
        chunk.clear()

    for line in lines:
        doc = json.loads(line)
        action = {"index": {"_index": doc["_index"], "_id": doc["_id"]}}
        chunk.extend((json.dumps(action), json.dumps(doc["_source"])))
        if len(chunk) >= 2 * batch:
            flush()
    flush()
    return dict(counts)


# -- the run ------------------------------------------------------------------


def run(
    es,
    since,
    until,
    sensors,
    apply=False,
    mark_unattributed=False,
    batch=500,
    rps=500.0,
    gap_seconds=GAP_SECONDS,
    log=print,
    limit=0,
    before=None,
) -> dict:
    log(f"loading {PORTBRIDGE_INDEX} ...")
    pb = Portbridge()
    for hit in es.scan(
        PORTBRIDGE_INDEX,
        {"exists": {"field": "portbridge.via_port"}},
        [
            "portbridge.via_port",
            "portbridge.time",
            "portbridge.src_ip",
            "portbridge.target",
            "portbridge.proto",
        ],
    ):
        pb.add(hit["_source"])
    pb.finish(gap_seconds)
    log(f"  {len(pb.times)} dials on {len(pb.by_port)} ports, {len(pb.gaps)} gaps > {gap_seconds}s")

    log("pass 1: session start times ...")
    starts: dict = {}
    for hit in es.scan(HONEYPOT_INDEX, sessions_query(since, until, sensors), HONEYPOT_SOURCE):
        record_start(starts, hit["_source"])
    log(f"  {len(starts)} sessions")

    log("pass 2: deciding ..." + (" (writing)" if apply else " (dry run, nothing is written)"))
    counts: dict = collections.defaultdict(collections.Counter)
    lags: collections.Counter = collections.Counter()
    pending: dict = collections.defaultdict(dict)
    written = collections.Counter()
    seen = 0

    def flush(index: str) -> None:
        docs = pending.pop(index, None)
        if not docs:
            return
        if before is not None:
            save_before(es, index, list(docs), before)
        result = apply_batch(es, index, docs, rps)
        written["updated"] += result.get("updated", 0)
        written["noops"] += result.get("noops", 0)
        written["version_conflicts"] += result.get("version_conflicts", 0)
        written["failures"] += len(result.get("failures", []))

    for hit in es.scan(HONEYPOT_INDEX, unattributed_query(since, until, sensors), HONEYPOT_SOURCE):
        source = hit["_source"]
        decision = decide(source, pb, starts)
        counts[sensor_of(source) or "(unknown)"][decision.outcome] += 1
        lags.update(decision.lag)
        seen += 1
        if apply and (
            decision.outcome == ATTRIBUTED or (mark_unattributed and decision.outcome in LABELS)
        ):
            pending[hit["_index"]][hit["_id"]] = decision.writes
            if len(pending[hit["_index"]]) >= batch:
                flush(hit["_index"])
        if seen % 500000 == 0:
            log(f"  {seen} documents")
        if limit and seen >= limit:
            break
    for index in list(pending):
        flush(index)

    return {
        "documents": seen,
        "per_sensor": {
            s: dict(c) for s, c in sorted(counts.items(), key=lambda kv: -sum(kv[1].values()))
        },
        "totals": dict(sum(counts.values(), collections.Counter())),
        "dial_lag_seconds": dict(sorted(lags.items())),
        "portbridge": {
            "dials": len(pb.times),
            "gaps": len(pb.gaps),
            "first": pb.times[0] if pb.times else None,
            "last": pb.times[-1] if pb.times else None,
        },
        "written": dict(written) if apply else None,
    }


def render(report: dict) -> str:
    cols = OUTCOMES
    width = max([len(s) for s in report["per_sensor"]] + [6])
    lines = [f"{'sensor':<{width}} " + " ".join(f"{c:>12}" for c in cols) + f" {'total':>10}"]
    rows = list(report["per_sensor"].items()) + [("TOTAL", report["totals"])]
    for name, c in rows:
        lines.append(
            f"{name:<{width}} "
            + " ".join(f"{c.get(o, 0):>12}" for o in cols)
            + f" {sum(c.values()):>10}"
        )
    lines.append("")
    lines.append(f"anchor minus dial (s), attributed joins: {report['dial_lag_seconds']}")
    pbinfo = report["portbridge"]
    if pbinfo["first"]:
        first = dt.datetime.fromtimestamp(pbinfo["first"], dt.UTC).isoformat()
        last = dt.datetime.fromtimestamp(pbinfo["last"], dt.UTC).isoformat()
        lines.append(
            f"portbridge-v2: {pbinfo['dials']} dials, {first} .. {last}, {pbinfo['gaps']} gaps"
        )
    if report["written"] is not None:
        lines.append(f"written: {report['written']}")
    return "\n".join(lines)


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


def main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument(
        "--apply", action="store_true", help="write the attributions (default: dry run)"
    )
    ap.add_argument(
        "--mark-unattributed",
        action="store_true",
        help="with --apply, also label ambiguous/unmatched documents in honeypot.tunnel_attribution",
    )
    ap.add_argument("--since", help="@timestamp lower bound (inclusive), e.g. 2026-09-24")
    ap.add_argument("--until", help="@timestamp upper bound (exclusive)")
    ap.add_argument(
        "--sensor", action="append", default=[], help="restrict to event.sensor (repeatable)"
    )
    ap.add_argument("--batch", type=int, default=500, help="documents per _update_by_query")
    ap.add_argument(
        "--requests-per-second", type=float, default=500.0, help="_update_by_query throttle"
    )
    ap.add_argument(
        "--gap-seconds",
        type=int,
        default=GAP_SECONDS,
        help="portbridge-v2 silence treated as missing data",
    )
    ap.add_argument("--limit", type=int, default=0, help="stop after this many documents (testing)")
    ap.add_argument("--report-json", help="also write the report as JSON to this path")
    ap.add_argument(
        "--save-before",
        metavar="FILE",
        help="with --apply: keep every document as it was before the change (new file)",
    )
    ap.add_argument(
        "--restore", metavar="FILE", help="undo: put the documents of a --save-before file back"
    )
    args = ap.parse_args(list(argv) if argv is not None else None)
    es_login.install()
    if args.mark_unattributed and not args.apply:
        ap.error("--mark-unattributed only makes sense with --apply")

    es_url = os.environ.get("ES_URL", "http://elasticsearch:9200")
    refuse_es_decoy(es_url)
    es = Elasticsearch(es_url)
    if args.restore:
        with open(args.restore, encoding="utf-8") as saved:
            print(f"restore: {restore(es, saved)}")
        return 0
    before = open(args.save_before, "x", encoding="utf-8") if args.save_before else None  # noqa: SIM115
    started = time.monotonic()
    report = run(
        es,
        args.since,
        args.until,
        args.sensor,
        apply=args.apply,
        mark_unattributed=args.mark_unattributed,
        batch=args.batch,
        rps=args.requests_per_second,
        gap_seconds=args.gap_seconds,
        log=lambda m: print(m, file=sys.stderr, flush=True),
        limit=args.limit,
        before=before,
    )
    if before is not None:
        before.close()
    report["elapsed_seconds"] = round(time.monotonic() - started)
    print(render(report))
    if args.report_json:
        with open(args.report_json, "w") as fh:
            json.dump(report, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
