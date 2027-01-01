#!/usr/bin/env python3
"""Measure sensor-log-to-searchable latency and event loss (#3500).

Writes synthetic http-honeypot events to standard output, which the caller
appends to a sensor log and polls Elasticsearch for the first sight of each.
After --settle more seconds it reads the whole run once, page by page from one
fixed view, and counts missing, duplicate and unexpected events there, so a
replay after the first sight counts too. Each event carries a TEST-NET source address, a path under
/__latency/<run id>/ and internal_probe: true, the mark of the stack's own
probes that the backend leaves out of its attack views. It is still stored and
listed like any event until the clean-up below.

Before anything is written, --es must answer as the cluster named by --cluster
and must answer one search.

Run it on the sensor host, with standard output appended to the log. Delays are
measured with that host's monotonic clock and are only as fine as --poll. The
result is written to standard error.

  sudo sh -c 'scripts/pipeline-latency.py \\
    --es "docker exec <elasticsearch container> curl -s localhost:9200" \\
    --cluster throwaway-test \\
    --count 1000 --rate 20 >> logs/http-honeypot/http.json'

Delete the events afterwards with the _delete_by_query it prints.
NEVER point --es at a published decoy port: the tool refuses the decoy's banner.
"""

from __future__ import annotations

import argparse
import json
import math
import shlex
import subprocess
import sys
import time
import uuid
from collections import Counter

INDEX = "honeypot-*"
PAGE = 5000


def event(run: str, number: int, now: float) -> str:
    return json.dumps(
        {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "sensor": "http-honeypot",
            "src_ip": "192.0.2.1",
            "internal_probe": True,
            "method": "GET",
            "path": f"/__latency/{run}/{number}",
        }
    )


def query(run: str) -> dict:
    """This run's events: the probe mark and the run's path, both."""
    return {
        "bool": {
            "filter": [
                {"term": {"honeypot.internal_probe": True}},
                {"prefix": {"honeypot.path": f"/__latency/{run}/"}},
            ]
        }
    }


def check_cluster(es: list[str], name: str) -> None:
    """Exit unless --es answers as the cluster `name`, never as the decoy (#4012)."""
    cmd = [*es[:-1], f"{es[-1]}/"]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=60)
    doc = json.loads(out.stdout)
    number = doc.get("version", {}).get("number")
    if number == "7.17.9" or doc.get("cluster_name") == "nexusai-logging-prod":
        raise SystemExit("refusing --es: it answers as the multipot decoy, not the real cluster")
    if doc.get("cluster_name") != name:
        raise SystemExit(
            f"refusing --es: it answers as cluster {doc.get('cluster_name')!r}, "
            f"not {name!r} (--cluster)"
        )


def call(es: list[str], path: str, body: dict | None = None, method: str = "POST") -> dict:
    # The URL is the last word of --es; the request path is appended to it.
    cmd = [*es[:-1], f"{es[-1]}{path}", "-X", method]
    if body is not None:
        cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=60)
    return json.loads(out.stdout)


def hits_of(doc: dict) -> list[dict]:
    """The hits of a complete answer; an error or a partial answer stops the run."""
    if "hits" not in doc or doc.get("timed_out") or doc.get("_shards", {}).get("failed"):
        raise SystemExit(f"search failed: {json.dumps(doc)[:300]}")
    return doc["hits"]["hits"]


def search(es: list[str], run: str, size: int) -> list[str]:
    """The paths of this run found by one search, for the time of first sight."""
    body = {"size": size, "query": query(run), "_source": ["honeypot.path"]}
    hits = hits_of(call(es, f"/{INDEX}/_search", body))
    return [hit["_source"]["honeypot"]["path"] for hit in hits]


def final_view(es: list[str], run: str) -> list[str]:
    """The path of every indexed event of this run, duplicates included, however many."""
    pit = call(es, f"/{INDEX}/_pit?keep_alive=2m").get("id")
    if not pit:
        raise SystemExit("search failed: no point in time for the final count")
    paths: list[str] = []
    body = {
        "size": PAGE,
        "query": query(run),
        "_source": ["honeypot.path"],
        "sort": [{"_shard_doc": "asc"}],
        "track_total_hits": True,
        "pit": {"id": pit, "keep_alive": "2m"},
    }
    try:
        while True:
            doc = call(es, "/_search?allow_partial_search_results=false", body)
            hits = hits_of(doc)
            paths += [hit["_source"]["honeypot"]["path"] for hit in hits]
            if not hits:
                break
            body["search_after"] = hits[-1]["sort"]
            body["pit"]["id"] = doc.get("pit_id", body["pit"]["id"])
        if len(paths) != doc["hits"]["total"]["value"]:
            raise SystemExit("search failed: the final count is incomplete")
    finally:
        call(es, "/_pit", {"id": body["pit"]["id"]}, "DELETE")
    return paths


def percentile(values: list[float], p: int) -> float:
    ordered = sorted(values)
    return ordered[math.ceil(p / 100 * len(ordered)) - 1]


def report(written: dict[str, float], seen: dict[str, float], final: list[str]) -> dict:
    """Counts come from the final view, delays from the first sight."""
    copies = Counter(final)
    indexed = [path for path in written if copies[path]]
    out = {
        "offered": len(written),
        "indexed": len(indexed),
        "missing": len(written) - len(indexed),
        "duplicates": sum(copies[path] - 1 for path in indexed),
        "unexpected": sum(n for path, n in copies.items() if path not in written),
        # Indexed, but only after the polling had ended: in no percentile.
        "late": sum(path not in seen for path in indexed),
    }
    if len(written) > 1:
        times = list(written.values())
        out["offered_per_s"] = round((len(times) - 1) / max(times[-1] - times[0], 1e-6), 2)
    delays = [seen[path] - written[path] for path in seen]
    if delays:
        out.update({f"p{p}_s": round(percentile(delays, p), 2) for p in (50, 95, 99)})
    return out


def measure(
    append,
    fetch,
    fetch_final,
    run: str,
    count: int,
    rate: float,
    poll: float,
    timeout: float,
    settle: float,
    clock=time.monotonic,
    sleep=time.sleep,
) -> dict:
    written: dict[str, float] = {}
    seen: dict[str, float] = {}
    start = clock()
    next_poll = start
    deadline = None
    while len(seen) < count:
        now = clock()
        # Offer whatever the rate says is due, so a slow poll does not lower it.
        while len(written) < min(count, int((now - start) * rate) + 1):
            number = len(written)
            append(event(run, number, time.time()))
            written[f"/__latency/{run}/{number}"] = clock()
        if len(written) == count and deadline is None:
            deadline = now + timeout
        if now >= next_poll:
            next_poll = now + poll
            hits = fetch()
            found = clock()
            for path in hits:
                if path in written:
                    seen.setdefault(path, found)
        if deadline is not None and now >= deadline:
            break
        sleep(min(poll, 1 / rate))
    sleep(settle)
    return report(written, seen, fetch_final())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--es", required=True, help="curl command ending in the Elasticsearch URL")
    ap.add_argument("--cluster", required=True, help="cluster_name --es must answer with")
    ap.add_argument("--count", type=int, default=100)
    ap.add_argument("--rate", type=float, default=10, help="events per second")
    ap.add_argument("--poll", type=float, default=1)
    ap.add_argument("--timeout", type=float, default=120, help="wait after the last write")
    ap.add_argument(
        "--settle", type=float, default=30, help="wait for late copies before the final count"
    )
    args = ap.parse_args(argv)
    if not (0 < args.count <= 10000 and args.rate > 0 and args.poll > 0 and args.settle >= 0):
        ap.error("--count must be 1 to 10000, --rate and --poll positive, --settle not negative")
    if sys.stdout.isatty():
        ap.error("append standard output to the sensor log")
    es, run = shlex.split(args.es), uuid.uuid4().hex[:12]
    check_cluster(es, args.cluster)
    # Both fail here, before the first write, if they do not work.
    search(es, run, 1)
    final_view(es, run)
    result = measure(
        lambda line: print(line, flush=True),
        lambda: search(es, run, 10000),
        lambda: final_view(es, run),
        run,
        args.count,
        args.rate,
        args.poll,
        args.timeout,
        args.settle,
    )
    settings = {"run": run, "rate": args.rate, "poll_s": args.poll, "settle_s": args.settle}
    print(json.dumps({**settings, **result}), file=sys.stderr)
    print(
        f"cleanup: POST /{INDEX}/_delete_by_query {json.dumps({'query': query(run)})}",
        file=sys.stderr,
    )
    return 1 if any(result[key] for key in ("missing", "duplicates", "unexpected")) else 0


if __name__ == "__main__":
    sys.exit(main())
