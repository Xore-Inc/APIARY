#!/usr/bin/env python3
"""backfill-zeek-tunnel-attribution.py -- recover the attacker address of
historical Zeek records that crossed the WireGuard tunnel (#3573).

Zeek (`zeek-v1-*`) and the wg0 mirror (`zeek-proxy-v1-*`) see every forwarded
connection as 10.8.0.1 -> 10.8.0.2, so the ingest pipeline drops the fleet
address and the record has no `source.ip`. portbridge logged the real client
and the tunnel-side port it dialled from (`via_port`), so the record can be
joined back to it. The live loop is backend-service
`zeek_proxy_attribution.rs`; this script applies the same rule to what is
already indexed, constant for constant:

* `conn` records join on the tunnel-side tuple: `source.port` == via_port,
  `destination.port` == the dialled target port, same transport. A dial
  matches when it was stamped from MAX_DIAL_AGE_SECONDS before the flow's start
  (`zeek.ts`) to DIAL_LAG_SECONDS after it; the newest wins.
* Every other Zeek log of a connection (ssh, http, ntlm, sip, files...) carries
  the connection's `uid` and not its start, so it inherits the address from the
  `conn` record with the same uid, once that one is attributed.

What it writes (--apply only), through `_bulk` updates on the document's own
index with the index's default pipeline (geoip-honeypot), so geo/ASN are derived
as at ingest:

  source.ip                 the attacker
  source.ip_recovered       "portbridge-join"
  network.relay_ip          the tunnel peer (the pipeline skips its own
                            source.ip derivation while this is present)
  network.community_id_attacker   the attacker-side Community ID

Only documents with no `source.ip`, no `network.relay_ip` and no
`network.relay_unresolved` are touched, so a re-run is a no-op and the live loop
and this script never fight. Nothing is marked unresolved here.

portbridge-v2 only reaches back to 2026-11-10; older records have no dial to
join and are reported as `unmatched`.

Elasticsearch has no host-published port, so run it from a throwaway container
on the honeynet network:

    docker run --rm --network honeynet -v "$PWD/scripts:/s:ro" python:3-alpine \\
      python /s/backfill-zeek-tunnel-attribution.py --since 2026-11-10          # dry run
    docker run --rm --network honeynet -v "$PWD/scripts:/s:ro" python:3-alpine \\
      python /s/backfill-zeek-tunnel-attribution.py --since 2026-11-10 --apply --rps 1500
"""

from __future__ import annotations

import argparse
import bisect
import datetime as dt
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Iterable, Iterator

import es_login

TUNNEL_PEER_IP = "10.8.0.1"
FLOW_INDICES = "zeek-v1-*,zeek-proxy-v1-*"
RECOVERED_BY = "portbridge-join"
# Same constants as zeek_proxy_attribution.rs.
MAX_DIAL_AGE_SECONDS = 30
DIAL_LAG_SECONDS = 3
WINDOW_SECONDS = 3600
DIAL_PREROLL_SECONDS = 3600


def parse_time(raw) -> float:
    if raw in (None, ""):
        return 0.0
    try:
        return dt.datetime.fromisoformat(str(raw).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def target_port_of(target) -> int:
    try:
        return int(str(target).rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return 0


def family_of(index: str) -> str:
    return "zeek-proxy" if index.startswith("zeek-proxy-v1-") else "zeek"


class Dials:
    """portbridge dials by (via_port, target_port, transport), sorted by time."""

    def __init__(self) -> None:
        self._by_key: dict[tuple, list] = {}

    def add(self, source: dict) -> None:
        pb = source.get("portbridge") or {}
        via, ip = pb.get("via_port"), pb.get("src_ip")
        at = parse_time(pb.get("time")) or parse_time(source.get("@timestamp"))
        target = target_port_of(pb.get("target", ""))
        if not via or not ip or not target or not at:
            return
        # refresh lines (UDP, #3573) are not dials of a new flow
        if pb.get("event") == "refresh":
            return
        key = (int(via), target, str(pb.get("proto", "tcp")).lower())
        self._by_key.setdefault(key, []).append((int(at), ip, pb.get("community_id", "") or ""))

    def finish(self) -> None:
        for dials in self._by_key.values():
            dials.sort()

    def lookup(self, via_port: int, target_port: int, transport: str, flow_at: int):
        """The newest dial that can have opened a flow starting at flow_at."""
        dials = self._by_key.get((via_port, target_port, transport))
        if not dials:
            return None
        hi = bisect.bisect_right(dials, (flow_at + DIAL_LAG_SECONDS, "￿", "￿"))
        if hi == 0:
            return None
        at, ip, key = dials[hi - 1]
        if flow_at - at > MAX_DIAL_AGE_SECONDS:
            return None
        return {"attacker": ip, "key": key, "at": at}


def uid_of(zeek: dict) -> str | None:
    uid = zeek.get("uid")
    if not uid:
        conn_uids = zeek.get("conn_uids") or []
        uid = conn_uids[0] if conn_uids else None
    return uid or None


def update_doc(found: dict, observed: str) -> dict:
    network = {"relay_ip": observed}
    if found.get("key"):
        network["community_id_attacker"] = found["key"]
    return {"source": {"ip": found["attacker"], "ip_recovered": RECOVERED_BY}, "network": network}


class Elasticsearch:
    def __init__(self, url: str):
        # The address is an operator argument; only ever speak http(s) to it
        # (urlopen would follow file: and ftp: URLs too).
        if urllib.parse.urlparse(url).scheme not in ("http", "https"):
            sys.exit(f"--es must be an http(s) URL, got {url!r}")
        self.url = url.rstrip("/")

    def request(
        self, method: str, path: str, body=None, timeout: int = 600, raw: bytes | None = None
    ) -> dict:
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        ctype = "application/x-ndjson" if raw is not None else "application/json"
        req = urllib.request.Request(
            f"{self.url}{path}", data=data, method=method, headers={"Content-Type": ctype}
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                return json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as e:
            sys.exit(
                f"elasticsearch {method} {path} -> {e.code}: {e.read().decode(errors='replace')[:600]}"
            )

    def scan(self, index: str, query: dict, source: list[str], page: int = 5000) -> Iterator[dict]:
        pit = self.request("POST", f"/{index}/_pit?keep_alive=5m&ignore_unavailable=true")["id"]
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

    def bulk_update(self, ops: list[tuple[str, str, dict]]) -> int:
        """Send updates; returns how many the cluster did not confirm."""
        if not ops:
            return 0
        lines = []
        for index, doc_id, doc in ops:
            lines.append(
                json.dumps({"update": {"_index": index, "_id": doc_id, "retry_on_conflict": 3}})
            )
            lines.append(json.dumps({"doc": doc}))
        result = self.request("POST", "/_bulk", raw=("\n".join(lines) + "\n").encode())
        return sum(
            1
            for item in result.get("items", [])
            if not 200 <= item["update"].get("status", 500) < 300
        )


def window_query(start: float, end: float, extra_filter: list, must_not: list) -> dict:
    def iso(t):
        return dt.datetime.fromtimestamp(t, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "bool": {
            "filter": [{"range": {"@timestamp": {"gte": iso(start), "lt": iso(end)}}}]
            + extra_filter,
            "must_not": must_not,
        }
    }


UNATTRIBUTED = [
    {"exists": {"field": "source.ip"}},
    {"exists": {"field": "network.relay_ip"}},
    {"exists": {"field": "network.relay_unresolved"}},
]
FLOW_SOURCE = [
    "@timestamp",
    "zeek.ts",
    "zeek.uid",
    "zeek.conn_uids",
    "zeek.id.orig_h",
    "network.community_id",
    "network.transport",
    "source.port",
    "destination.port",
]


def run(
    es: Elasticsearch,
    since: float,
    until: float,
    apply: bool,
    rps: float,
    batch: int,
    log=lambda message: print(message, flush=True),
    unmatched_ports: Counter | None = None,
) -> Counter:
    stats: Counter = Counter()
    unmatched_ports = unmatched_ports if unmatched_ports is not None else Counter()
    sent_at = time.monotonic()
    sent = 0

    def flush(pending: list) -> None:
        nonlocal sent_at, sent
        for i in range(0, len(pending), batch):
            chunk = pending[i : i + batch]
            stats["write_failed"] += es.bulk_update(chunk)
            sent += len(chunk)
            # throttle: never faster than rps on average
            ahead = sent / rps - (time.monotonic() - sent_at)
            if ahead > 0:
                time.sleep(ahead)

    start = since
    while start < until:
        end = min(start + WINDOW_SECONDS, until)
        dials = Dials()
        for hit in es.scan(
            "portbridge-v2-*",
            window_query(start - DIAL_PREROLL_SECONDS, end + 600, [], []),
            [
                "@timestamp",
                "portbridge.time",
                "portbridge.via_port",
                "portbridge.target",
                "portbridge.src_ip",
                "portbridge.proto",
                "portbridge.community_id",
                "portbridge.event",
            ],
        ):
            dials.add(hit["_source"])
        dials.finish()

        conn_attr: dict[tuple, dict] = {}
        writes: list = []
        protocol: list = []
        for hit in es.scan(
            FLOW_INDICES,
            window_query(start, end, [{"term": {"zeek.id.orig_h": TUNNEL_PEER_IP}}], UNATTRIBUTED),
            FLOW_SOURCE,
        ):
            s = hit["_source"]
            zeek = s.get("zeek") or {}
            family = family_of(hit["_index"])
            if not (s.get("network") or {}).get("community_id"):
                protocol.append(
                    (
                        hit["_index"],
                        hit["_id"],
                        family,
                        uid_of(zeek),
                        zeek.get("id.orig_h", TUNNEL_PEER_IP),
                    )
                )
                continue
            stats["conn_candidates"] += 1
            flow_at = int(float(zeek.get("ts") or parse_time(s.get("@timestamp"))))
            found = dials.lookup(
                int((s.get("source") or {}).get("port") or 0),
                int((s.get("destination") or {}).get("port") or 0),
                str((s.get("network") or {}).get("transport") or "tcp").lower(),
                flow_at,
            )
            if found is None:
                stats["conn_unmatched"] += 1
                unmatched_ports[
                    (
                        str((s.get("network") or {}).get("transport") or "?"),
                        int((s.get("destination") or {}).get("port") or 0),
                    )
                ] += 1
                continue
            stats["conn_attributed"] += 1
            observed = zeek.get("id.orig_h", TUNNEL_PEER_IP)
            conn_attr[(family, zeek.get("uid"))] = {**found, "observed": observed}
            writes.append((hit["_index"], hit["_id"], update_doc(found, observed)))

        # connections attributed earlier (by the live loop or an earlier window)
        wanted = {
            (family, uid)
            for _, _, family, uid, _ in protocol
            if uid and (family, uid) not in conn_attr
        }
        for family in ("zeek-proxy", "zeek"):
            uids = [uid for fam, uid in wanted if fam == family]
            for i in range(0, len(uids), 1000):
                pattern = "zeek-proxy-v1-conn-*" if family == "zeek-proxy" else "zeek-v1-conn-*"
                for hit in es.scan(
                    pattern,
                    {
                        "bool": {
                            "filter": [
                                {"terms": {"zeek.uid": uids[i : i + 1000]}},
                                {"exists": {"field": "source.ip"}},
                                {"exists": {"field": "network.relay_ip"}},
                            ]
                        }
                    },
                    ["zeek.uid", "source.ip", "network.relay_ip", "network.community_id_attacker"],
                ):
                    s = hit["_source"]
                    conn_attr[(family, s["zeek"]["uid"])] = {
                        "attacker": s["source"]["ip"],
                        "key": (s.get("network") or {}).get("community_id_attacker", ""),
                        "observed": s["network"]["relay_ip"],
                    }

        for index, doc_id, family, uid, observed in protocol:
            stats["protocol_candidates"] += 1
            found = conn_attr.get((family, uid)) if uid else None
            if found is None:
                stats["protocol_no_connection"] += 1
                continue
            stats["protocol_attributed"] += 1
            writes.append((index, doc_id, update_doc(found, found.get("observed", observed))))

        if apply:
            flush(writes)
            if writes:
                es.request("POST", f"/{FLOW_INDICES}/_refresh?ignore_unavailable=true")
        log(
            f"{dt.datetime.fromtimestamp(start, dt.UTC):%Y-%m-%dT%H:%MZ} "
            f"conn {stats['conn_attributed']}/{stats['conn_candidates']} "
            f"protocol {stats['protocol_attributed']}/{stats['protocol_candidates']} "
            f"writes_total={sent} failed={stats['write_failed']}"
        )
        start = end
    return stats


def render(stats: Counter, apply: bool) -> str:
    def pct(a, b):
        return f"{100.0 * stats[a] / stats[b]:.1f}%" if stats[b] else "n/a"

    return "\n".join(
        [
            ("APPLIED" if apply else "DRY RUN (nothing written)"),
            f"conn      candidates {stats['conn_candidates']:>10}  attributed {stats['conn_attributed']:>10}  "
            f"unmatched {stats['conn_unmatched']:>10}  match rate {pct('conn_attributed', 'conn_candidates')}",
            f"protocol  candidates {stats['protocol_candidates']:>10}  attributed {stats['protocol_attributed']:>10}  "
            f"no connection {stats['protocol_no_connection']:>10}  match rate {pct('protocol_attributed', 'protocol_candidates')}",
            f"write failures {stats['write_failed']}",
        ]
    )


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
    ap.add_argument("--es", default="http://elasticsearch:9200")
    ap.add_argument("--since", required=True, help="UTC date or datetime, inclusive")
    ap.add_argument("--until", help="UTC date or datetime, exclusive (default: 3 minutes ago)")
    ap.add_argument("--apply", action="store_true", help="write (default: dry run)")
    ap.add_argument(
        "--rps", type=float, default=1500.0, help="update throttle, documents per second"
    )
    ap.add_argument("--batch", type=int, default=500)
    args = ap.parse_args(list(argv) if argv is not None else None)
    es_login.install()
    since = parse_time(args.since if "T" in args.since else args.since + "T00:00:00Z")
    until = (
        parse_time(
            args.until
            if args.until and "T" in args.until
            else (args.until + "T00:00:00Z" if args.until else None)
        )
        or time.time() - 180
    )
    refuse_es_decoy(args.es)
    es = Elasticsearch(args.es)
    if args.apply:
        # keyword mapping for the marker on indices that predate the template
        for pattern in ("zeek-v1-*", "zeek-proxy-v1-*"):
            es.request(
                "PUT",
                f"/{pattern}/_mapping?ignore_unavailable=true",
                {"properties": {"source": {"properties": {"ip_recovered": {"type": "keyword"}}}}},
            )
    unmatched_ports: Counter = Counter()
    stats = run(es, since, until, args.apply, args.rps, args.batch, unmatched_ports=unmatched_ports)
    print(render(stats, args.apply))
    top = ", ".join(f"{proto}/{port}={n}" for (proto, port), n in unmatched_ports.most_common(12))
    print(f"unmatched conn by transport/destination port: {top}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
