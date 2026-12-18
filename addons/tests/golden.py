#!/usr/bin/env python3
"""Helpers for addons/tests/test_golden.sh (#4112): turn real Filebeat output and
real ingest-pipeline output into canonical, comparable documents.

  golden.py filebeat CONFIG EVENTS_FILE > filebeat.ndjson
      Filebeat file-output events -> canonical events. Drops @metadata, sets the
      per-run fields to fixed values (@timestamp read time, host.name = container
      id, log.file.inode / device_id), adds `_golden_index`, the index the
      Elasticsearch output's `indices` rules in CONFIG route the event to
      (date suffix kept as the literal pattern).
  golden.py simulate-body filebeat.ndjson > body.json
      canonical events -> a _simulate request body (one doc per event).
  golden.py documents RESPONSE_FILE > expected.ndjson
      _simulate response -> canonical documents (the _source after the pipeline).

Canonical form: one JSON object per line, keys sorted, no spaces, in input order.
log.file.fingerprint stays: it is a hash of the file's first KiB, not per-run.
"""

from __future__ import annotations

import json
import sys

import yaml

FIXED_TS = "2000-01-01T00:00:00.000Z"


def canon(doc) -> str:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def index_rules(config_path: str) -> list[tuple[str, dict]]:
    cfg = yaml.safe_load(open(config_path, encoding="utf-8"))
    out = []
    for rule in (cfg.get("output.elasticsearch") or {}).get("indices") or []:
        cond = rule.get("when.equals") or (rule.get("when") or {}).get("equals")
        if isinstance(cond, dict):
            out.append((rule["index"], cond))
    return out


def route(event: dict, rules) -> str | None:
    for index, cond in rules:
        if all(event.get(k) == v for k, v in cond.items()):
            return index
    return None


def filebeat(config_path: str, events_path: str) -> None:
    rules = index_rules(config_path)
    for line in open(events_path, encoding="utf-8"):
        if not line.strip():
            continue
        ev = json.loads(line)
        ev.pop("@metadata", None)
        ev["@timestamp"] = FIXED_TS
        if isinstance(ev.get("host"), dict) and "name" in ev["host"]:
            ev["host"]["name"] = "<filebeat-container>"
        f = (ev.get("log") or {}).get("file") or {}
        for k in ("inode", "device_id"):
            if k in f:
                f[k] = f"<{k}>"
        ev["_golden_index"] = route(ev, rules)
        print(canon(ev))


def simulate_body(path: str) -> None:
    docs = []
    for line in open(path, encoding="utf-8"):
        if line.strip():
            ev = json.loads(line)
            index = (ev.pop("_golden_index") or "unrouted").split("%")[0] + "golden"
            docs.append({"_index": index, "_id": str(len(docs)), "_source": ev})
    print(json.dumps({"docs": docs}))


def documents(path: str) -> None:
    resp = json.load(open(path, encoding="utf-8"))
    for d in resp["docs"]:
        if "error" in d:
            print(
                canon({"_golden_error": d["error"].get("type"), "reason": d["error"].get("reason")})
            )
            continue
        print(canon(d["doc"]["_source"]))


if __name__ == "__main__":
    cmd, *args = sys.argv[1:]
    {"filebeat": filebeat, "simulate-body": simulate_body, "documents": documents}[cmd](*args)
