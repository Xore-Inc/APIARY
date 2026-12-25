#!/usr/bin/env python3
"""Measure sensor-log-to-searchable latency and event loss (#3500).

Writes synthetic http-honeypot events to standard output, which the caller
appends to a sensor log, waits for them in Elasticsearch and reconciles offered
against indexed. Each event carries a TEST-NET source address, a path under
/__latency/<run id>/ and internal_probe: true, the mark of the stack's own
probes that the backend leaves out of its attack views. It is still stored and
listed like any event until the clean-up below.

Before anything is written, --es must answer as the cluster named by --cluster
and must answer one search.

Run it on the sensor host, with standard output appended to the log. Both
timestamps come from that host's clock; latency is only as fine as --poll. The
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

INDEX = "honeypot-*"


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


def search(es: list[str], run: str, size: int) -> list[str]:
    """The path of every indexed event of this run, duplicates included."""
    body = {"size": size, "query": query(run), "_source": ["honeypot.path"]}
    # The URL is the last word of --es; the request path is appended to it.
    cmd = [*es[:-1], f"{es[-1]}/{INDEX}/_search"]
    cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=60)
    doc = json.loads(out.stdout)
    if "hits" not in doc:
        raise SystemExit(f"search failed: {out.stdout[:300]}")
    hits = doc["hits"]["hits"]
    return [hit["_source"]["honeypot"]["path"] for hit in hits]


def percentile(values: list[float], p: int) -> float:
    ordered = sorted(values)
    return ordered[math.ceil(p / 100 * len(ordered)) - 1]


def report(written: dict[str, float], seen: dict[str, float], hits: list[str]) -> dict:
    delays = [seen[path] - written[path] for path in seen]
    out = {
        "offered": len(written),
        "indexed": len(seen),
        "missing": len(written) - len(seen),
        "duplicates": len(hits) - len(set(hits)),
    }
    if delays:
        out.update({f"p{p}_s": round(percentile(delays, p), 2) for p in (50, 95, 99)})
    return out


def measure(
    append,
    fetch,
    run: str,
    count: int,
    rate: float,
    poll: float,
    timeout: float,
    clock=time.time,
    sleep=time.sleep,
) -> dict:
    written: dict[str, float] = {}
    seen: dict[str, float] = {}
    hits: list[str] = []
    start = clock()
    next_poll = start
    deadline = None
    while len(seen) < count:
        now = clock()
        # Offer whatever the rate says is due, so a slow poll does not lower it.
        while len(written) < min(count, int((now - start) * rate) + 1):
            number = len(written)
            append(event(run, number, now))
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
    return report(written, seen, hits)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--es", required=True, help="curl command ending in the Elasticsearch URL")
    ap.add_argument("--cluster", required=True, help="cluster_name --es must answer with")
    ap.add_argument("--count", type=int, default=100)
    ap.add_argument("--rate", type=float, default=10, help="events per second")
    ap.add_argument("--poll", type=float, default=1)
    ap.add_argument("--timeout", type=float, default=120, help="wait after the last write")
    args = ap.parse_args(argv)
    if not (0 < args.count <= 10000 and args.rate > 0 and args.poll > 0):
        ap.error("--count must be 1 to 10000, --rate and --poll positive")
    if sys.stdout.isatty():
        ap.error("append standard output to the sensor log")
    es, run = shlex.split(args.es), uuid.uuid4().hex[:12]
    check_cluster(es, args.cluster)
    search(es, run, 1)  # fails here, before the first write, if search does not work
    result = measure(
        lambda line: print(line, flush=True),
        lambda: search(es, run, 10000),
        run,
        args.count,
        args.rate,
        args.poll,
        args.timeout,
    )
    print(json.dumps({"run": run, "rate": args.rate, **result}), file=sys.stderr)
    print(
        f"cleanup: POST /{INDEX}/_delete_by_query {json.dumps({'query': query(run)})}",
        file=sys.stderr,
    )
    return 0 if result["missing"] == 0 and result["duplicates"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
