#!/usr/bin/env python3
"""Field inventory of every sensor and enricher index family (#4373).

For each index family the dashboard's event, session and record pages read,
list every mapped field (ES field caps) and every leaf path that real
documents carry (a sample of the newest documents plus a random sample over
the whole range), with how often each path is filled in the sample.

The output is the input of the dashboard's field guard: the dashboard keeps a
copy of the field list (names and types only, no values) as a test fixture,
and its unit test fails when a field is neither rendered by a dedicated
renderer nor shown by the generic "More fields" section.

Read-only. Runs on the homeserver (it talks to the ES task through
`docker exec ... curl -K -`, with the admin curl config on stdin, so no
credential is ever in argv or in the output).

    sudo -n true && python3 scripts/es-field-inventory.py --out /tmp/inv.json
    python3 scripts/es-field-inventory.py --out inv.json --fixture fields.json

`--fixture` writes the value-free copy the dashboard commits.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import random
import subprocess
import sys
from collections import Counter, defaultdict

CURLRC = "/etc/apiary/es-clients/apiary-admin.curlrc"
CA = "/usr/share/elasticsearch/config/certs/ca.crt"

# The families the dashboard's event reads cover (backend es.rs EVENT_INDICES)
# plus the enrichment and record stores its other pages render.
EVENT_FAMILIES = [
    "honeypot-v2",
    "suricata-v2",
    "portbridge-v2",
    "zeek-v1",
    "zeek-proxy-v1",
    "huginn-v1",
    "traefik-v1",
]
RECORD_STORES = [
    "dionaea-incidents-v1",
    "mailoney-mail-v1",
    "cowrie-ttylog-v1",
    "extracted-files-v1",
    "llm-analysis",
    "ml-anomalies",
    "sandbox-analysis-v1",
    "cape-analysis-v1",
    "ghidra-analysis-v1",
    "yara-analysis-v1",
    "revdeck-analysis-v1",
    "github-analysis-v1",
    "attackers-v1",
    "campaigns-v1",
    "attacker-clusters-v1",
    "dashboard-payload-inventory-v1",
    "apiary-detections-v1",
    "auth-failure-events",
    "agent-intrusion-campaigns",
    "flow-links-v1",
    "cred-reuse-v1",
    "dashboard-workbench-runs-v1",
    "dashboard-workbench-comparisons-v1",
]
SKIP_META = {
    "_id",
    "_index",
    "_source",
    "_seq_no",
    "_version",
    "_routing",
    "_ignored",
    "_doc_count",
    "_field_names",
    "_feature",
    "_tier",
    "_data_stream_timestamp",
    "_nested_path",
    "_primary_term",
}


def es(method: str, path: str, body: dict | None = None) -> dict:
    es_id = subprocess.run(
        ["docker", "ps", "-q", "-f", "name=elasticsearch_es"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()[0]
    rc = subprocess.run(
        ["sudo", "-n", "cat", CURLRC], capture_output=True, text=True, check=True
    ).stdout
    cfg = rc
    if body is not None:
        # The body rides the same stdin as the curl config: curl reads
        # `data = "..."` from a config file, so the JSON is quoted into it.
        payload = json.dumps(body).replace("\\", "\\\\").replace('"', '\\"')
        cfg += f'\nheader = "Content-Type: application/json"\ndata = "{payload}"\n'
    out = subprocess.run(
        [
            "docker",
            "exec",
            "-i",
            es_id,
            "curl",
            "-s",
            "-K",
            "-",
            "--cacert",
            CA,
            "-X",
            method,
            f"https://localhost:9200{path}",
        ],
        input=cfg,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(out.stdout or "{}")


def leaf_paths(node, prefix="", into=None):
    """Every leaf path of a document; arrays collapse onto their parent path."""
    into = into if into is not None else {}
    if isinstance(node, dict):
        if not node and prefix:
            into.setdefault(prefix, "object")
        for key, value in node.items():
            leaf_paths(value, f"{prefix}.{key}" if prefix else key, into)
    elif isinstance(node, list):
        if not node and prefix:
            into.setdefault(prefix, "array")
        for item in node:
            leaf_paths(item, prefix, into)
    elif node is not None and node != "":
        into.setdefault(prefix, type(node).__name__)
    return into


def field_caps(pattern: str) -> dict[str, str]:
    caps = es(
        "GET", f"/{pattern}/_field_caps?fields=*&ignore_unavailable=true&allow_no_indices=true"
    )
    out = {}
    for name, types in (caps.get("fields") or {}).items():
        if name in SKIP_META or name.startswith("_"):
            continue
        kinds = sorted(k for k in types if k not in ("object", "nested"))
        if not kinds:
            continue
        # Multi-fields (`x.keyword`) are the same value; the parent names it.
        if name.endswith(".keyword") and name[: -len(".keyword")] in caps["fields"]:
            continue
        out[name] = "|".join(kinds)
    return out


def sample(pattern: str, query: dict, size: int) -> list[dict]:
    newest = es(
        "POST",
        f"/{pattern}/_search?ignore_unavailable=true",
        {
            "size": size,
            "query": query,
            "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        },
    )
    rnd = es(
        "POST",
        f"/{pattern}/_search?ignore_unavailable=true",
        {
            "size": size,
            "query": {
                "function_score": {
                    "query": query,
                    "random_score": {"seed": random.randint(1, 10**9), "field": "_seq_no"},
                }
            },
        },
    )
    hits = (newest.get("hits") or {}).get("hits", []) + (rnd.get("hits") or {}).get("hits", [])
    seen, docs = set(), []
    for hit in hits:
        key = (hit.get("_index"), hit.get("_id"))
        if key not in seen:
            seen.add(key)
            docs.append(hit.get("_source") or {})
    return docs


def count(pattern: str, query: dict) -> int:
    return int(
        es("POST", f"/{pattern}/_count?ignore_unavailable=true", {"query": query}).get("count", 0)
    )


def families(indices: list[str]) -> list[tuple[str, str, dict]]:
    """(family id, index pattern, query) for every family and subtype."""
    out: list[tuple[str, str, dict]] = []
    sensors = es(
        "POST",
        "/honeypot-v2-*/_search",
        {"size": 0, "aggs": {"s": {"terms": {"field": "event.sensor", "size": 200}}}},
    )
    for bucket in sensors["aggregations"]["s"]["buckets"]:
        out.append(
            (
                f"honeypot-v2/{bucket['key']}",
                "honeypot-v2-*",
                {"term": {"event.sensor": bucket["key"]}},
            )
        )
    out.append(
        (
            "honeypot-v2/(no sensor)",
            "honeypot-v2-*",
            {"bool": {"must_not": {"exists": {"field": "event.sensor"}}}},
        )
    )
    sub = defaultdict(set)
    for name in indices:
        for fam in ("suricata-v2", "zeek-proxy-v1", "zeek-v1"):
            if name.startswith(fam + "-"):
                rest = name[len(fam) + 1 :]
                log = (
                    rest.rsplit("-", 1)[0]
                    if rest[-10:-6].isdigit() or rest[-7:-3].isdigit()
                    else rest
                )
                sub[fam].add(log)
                break
    for fam in ("suricata-v2", "zeek-v1", "zeek-proxy-v1"):
        for log in sorted(sub[fam]):
            out.append((f"{fam}/{log}", f"{fam}-{log}-*", {"match_all": {}}))
    for fam in ("portbridge-v2", "huginn-v1", "traefik-v1"):
        out.append((fam, f"{fam}-*", {"match_all": {}}))
    for store in RECORD_STORES:
        out.append((f"store/{store}", f"{store}*", {"match_all": {}}))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--fixture", help="value-free field list for the dashboard's guard")
    ap.add_argument("--size", type=int, default=300)
    args = ap.parse_args()

    indices = [
        row["index"]
        for row in es("GET", "/_cat/indices?format=json&h=index&expand_wildcards=open")
        if not row["index"].startswith(".")
    ]
    report = {"generated": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "families": {}}
    caps_cache: dict[str, dict[str, str]] = {}
    for fam_id, pattern, query in families(indices):
        total = count(pattern, query)
        if total == 0:
            continue
        docs = sample(pattern, query, args.size)
        seen: Counter = Counter()
        kinds: dict[str, str] = {}
        for doc in docs:
            paths = leaf_paths(doc)
            seen.update(paths.keys())
            for p, k in paths.items():
                kinds.setdefault(p, k)
        if pattern not in caps_cache:
            caps_cache[pattern] = field_caps(pattern)
        caps = caps_cache[pattern]
        # A field mapped for the whole pattern is this subtype's only when it
        # shares the subtype's top-level object (honeypot-v2 shares one
        # mapping across 28 sensors).
        fields = {}
        for p in sorted(seen):
            fields[p] = {
                "type": caps.get(p, kinds[p]),
                "fill": round(seen[p] / max(len(docs), 1), 3),
            }
        if "/" not in fam_id or fam_id.startswith(("suricata", "zeek", "store")):
            for p, t in caps.items():
                if p not in fields and not any(p.startswith(q + ".") for q in fields):
                    fields[p] = {"type": t, "fill": 0.0, "mapped_only": True}
        report["families"][fam_id] = {
            "pattern": pattern,
            "query": query,
            "docs": total,
            "sampled": len(docs),
            "fields": fields,
        }
        print(f"{fam_id}: {total} docs, {len(docs)} sampled, {len(fields)} fields", file=sys.stderr)
    with open(args.out, "w") as fh:
        json.dump(report, fh, indent=1, sort_keys=True)
    if args.fixture:
        fixture = {
            "generated": report["generated"],
            "families": {
                k: {
                    "docs": v["docs"],
                    "fields": {
                        p: f["type"] for p, f in v["fields"].items() if not f.get("mapped_only")
                    },
                }
                for k, v in report["families"].items()
            },
        }
        with open(args.fixture, "w") as fh:
            json.dump(fixture, fh, indent=1, sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
