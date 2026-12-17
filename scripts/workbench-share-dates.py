#!/usr/bin/env python3
"""Stage and compare write-fenced share indices (#4402). Never switch aliases.

Run on the Elasticsearch host from this checkout. See docs/workbench-share-dates.md.
Only totals leave the process, never share IDs, code hashes or access logs.
"""

import argparse
import datetime as dt
import hashlib
import json
import re
import runpy
from pathlib import Path

RUNS = "dashboard-workbench-runs-v1"
ACCESS = "dashboard-run-share-access-v1"
INDICES = (RUNS, ACCESS)
# Only remove absent timestamps. In particular, whitespace is a revocation.
NORMALIZE = """
for (def field : params.top) {
  if (ctx._source[field] == null || ctx._source[field] == '') { ctx._source.remove(field); }
}
if (ctx._source[params.list] != null) {
  for (def item : ctx._source[params.list]) {
    for (def field : params.fields) {
      if (item[field] == null || item[field] == '') { item.remove(field); }
    }
  }
}
"""
FIELDS = {
    RUNS: {
        "top": ["expires_at"],
        "list": "shares",
        "fields": ["created_at", "expires_at", "revoked_at"],
    },
    ACCESS: {"top": ["locked_at", "last_access_at"], "list": "entries", "fields": ["at"]},
}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def live(share, now):
    if share.get("revoked_at") not in (None, ""):
        return False
    try:
        return dt.datetime.fromisoformat(share.get("expires_at") or "") > now
    except (TypeError, ValueError):
        return False


def inventory(es, index, kind, now, *, normalize=False):
    """Hash each whole document and independently compare decisions in array order."""
    fields = FIELDS[kind]
    result = {}
    page = es(
        "POST",
        f"/{index}/_search?scroll=2m&allow_partial_search_results=false",
        {"size": 100, "sort": ["_doc"], "track_total_hits": True},
    )
    total = page["hits"]["total"]
    cursor = page["_scroll_id"]
    try:
        while True:
            cursor = page["_scroll_id"]
            require(not page["timed_out"] and not page["_shards"]["failed"], "partial search")
            hits = page["hits"]["hits"]
            if not hits:
                break
            for hit in hits:
                doc = hit["_source"]
                decisions = tuple(live(s, now) for s in doc.get("shares", []))
                if normalize:
                    for key in fields["top"]:
                        if doc.get(key) in (None, ""):
                            doc.pop(key, None)
                    for item in doc.get(fields["list"], []):
                        for key in fields["fields"]:
                            if item.get(key) in (None, ""):
                                item.pop(key, None)
                digest = hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).digest()
                result[hit["_id"]] = (digest, decisions)
            page = es("POST", "/_search/scroll", {"scroll": "2m", "scroll_id": cursor})
    finally:
        es("DELETE", "/_search/scroll", {"scroll_id": cursor})
    require(total == {"relation": "eq", "value": len(result)}, "incomplete inventory")
    return result


def frozen(es, index):
    settings = es("GET", f"/{index}/_settings?flat_settings=true")
    require(
        settings[index]["settings"].get("index.blocks.write") == "true",
        f"{index} needs a write block",
    )


def migrate(es, tag, repository, stage):
    require(re.fullmatch("[a-z0-9][a-z0-9_-]{0,40}", tag), "unsafe tag")
    require(re.fullmatch("[a-zA-Z0-9_-]+", repository), "unsafe repository")
    now = dt.datetime.now(dt.UTC)
    snapshot = f"/_snapshot/{repository}/pre-share-dates-{tag}"
    for source in INDICES:
        frozen(es, source)
    if stage:
        reply = es(
            "PUT",
            snapshot + "?wait_for_completion=true",
            {"indices": ",".join(INDICES), "include_global_state": False, "partial": False},
        )
        snap = reply["snapshot"]
    else:
        snap = es("GET", snapshot)["snapshots"][0]
    require(
        snap["state"] == "SUCCESS" and set(snap["indices"]) == set(INDICES),
        "missing or incomplete snapshot",
    )
    for source in INDICES:
        dest = f"{source}-dates-{tag}"
        require(not es("POST", f"/{source}/_refresh")["_shards"]["failed"], "source refresh failed")
        if stage:
            # The destination name is deliberately outside the exact v1 patterns.
            name = source.removesuffix("-v1")
            template = es("GET", f"/_index_template/{name}")["index_templates"][0][
                "index_template"
            ]["template"]
            properties = template["mappings"]["properties"]
            if source == RUNS:
                require(
                    properties["shares"]["properties"]["revoked_at"]["type"] == "date",
                    "install the new template first",
                )
            else:
                require(properties["locked_at"]["type"] == "date", "missing access template")
            require(
                es("PUT", f"/{dest}", template).get("acknowledged"), "destination creation failed"
            )
            copied = es(
                "POST",
                "/_reindex?refresh=true&wait_for_completion=true",
                {
                    "source": {"index": source},
                    "dest": {"index": dest, "op_type": "create"},
                    "script": {"lang": "painless", "source": NORMALIZE, "params": FIELDS[source]},
                },
            )
            require(
                not copied["failures"]
                and not copied["timed_out"]
                and copied["total"] == copied["created"],
                "incomplete reindex",
            )
            es("PUT", f"/{dest}/_block/write")
        frozen(es, dest)
        require(
            not es("POST", f"/{dest}/_refresh")["_shards"]["failed"], "destination refresh failed"
        )
        before = inventory(es, source, source, now, normalize=True)
        after = inventory(es, dest, source, now)
        require(before == after, f"{source} changed or access decisions differ; abort cutover")
        ignored = es("GET", f"/{dest}/_count", {"query": {"exists": {"field": "_ignored"}}})
        require(not ignored["_shards"]["failed"], "partial quarantine count")
        print(
            source,
            "documents",
            len(before),
            "links",
            sum(len(d) for _, d in before.values()),
            "documents with ignored fields",
            ignored["count"],
        )
    for source in INDICES:
        frozen(es, source)
    print("Verified at", now.isoformat(), "No aliases changed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument(
        "--stage", action="store_true", help="snapshot and stage new copies before verifying"
    )
    args = parser.parse_args()
    # Same host-only authenticated transport as the inventory command.
    request = runpy.run_path(str(Path(__file__).with_name("es-field-inventory.py")))["es"]

    def es(method, path, body=None):
        reply = request(method, path, body)
        require("error" not in reply, f"Elasticsearch refused {method} {path.split('?')[0]}")
        return reply

    migrate(es, args.tag, args.repository, args.stage)


if __name__ == "__main__":
    main()
