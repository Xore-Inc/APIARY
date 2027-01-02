#!/usr/bin/env python3
"""Export (and restore) the dashboard's operator-authored Elasticsearch state.

The stack's Elasticsearch store (`es-data`) is deliberately outside every
backup: it is tens of gigabytes of captured telemetry that a rebuilt stack
does not need in order to come back up. But `es-data` also holds a handful
of small indices whose contents nothing in the pipeline can regenerate --
the ones written by a human through the dashboard, and by nobody else:

  * `dashboard-config-v1`               the admin configuration singleton
  * `dashboard-users-v1`                user projections + per-user preferences
  * `dashboard-alert-state-v1`          operator acks and reviews
  * `dashboard-canarytokens-v1`         deployed decoy token definitions
  * `dashboard-credentials-v1`          bait credentials provisioned into honeypots
  * `dashboard-ip-block-v1`             the manual IP block list
  * `dashboard-reports-definitions-v1`  report definitions
  * `dashboard-workbench-recipes-v1`    analysis recipes (immutable revisions)
  * `dashboard-run-subscriptions-v1`    the filters accounts follow finished runs with
  * `dashboard-workbench-run-notes-v1`  notes on sandbox and analysis runs
  * `dashboard-ml-anomaly-ack-v1`       operator acks/notes on ML anomalies
  * `dashboard-problem-reports-v1`      operator-submitted problem reports
  * `dashboard-alert-windows-v1`        maintenance windows for alert sending

`docs/settings-operations.md` used to describe config and users as "covered
by whatever snapshot/backup policy this cluster's other Elasticsearch-owned
dashboard data already has". No such policy has ever existed: `GET _slm/policy`
returns `{}`, the only script that took an ES snapshot was removed, and per
`docs/BACKUP-ESSENTIALS.md` §History it never succeeded once. So these
indices were in no backup at all.

An SLM policy into the `honeypot-fs` repository would NOT fix that. That
repository is `state/elasticsearch-snapshots` on the same host as `es-data`
-- a snapshot there dies with the disk, and `scripts/backup-honeypot.sh`
excludes that path from its archive, so the snapshot would not be backed up
either. It would also reintroduce exactly the coupling
`docs/BACKUP-ESSENTIALS.md` §History blames for taking the config backup
down for a week. So this tool exports the documents instead, as NDJSON, into
the same archive the secrets already travel in -- three destinations, off the
host, encrypted.

What it does NOT do, by design:

* No snapshots, no ILM, no cluster-level state. The bulk telemetry indices
  (`honeypot-v2-*` and the derived `dashboard-*` set listed in `DERIVED`
  below) stay out: every one of them is a pure function of something else,
  so deleting the index is the correct response to losing it. `--list`
  prints the whole split from the same ledger the export walks, so the
  scope cannot drift from the documentation of it.
* No `settings` block in the exported mapping. `GET _mapping` answers with
  server-generated values (`index.uuid`, `index.creation_date`,
  `index.provided_name`, `index.version.created`) that a create-index
  request is not guaranteed to accept, while the part that actually matters
  for reading the documents back -- the field mappings -- is what a restore
  needs. Index templates and ILM policies are re-applied by
  `arcane/home/honeypot-init/analysis/elasticsearch-setup.sh` on a fresh
  cluster anyway, so carrying them would be carrying a copy of the repo.

Reaching Elasticsearch: it publishes no host port (reached by name over the
`honeynet` Docker network), so the default transport is a throwaway
`curlimages/curl` container, digest-pinned on the same policy form as the
fleet's compose images (#1955) for the same reason reset-logs.sh pins its
own (#2348). Set `ES_CURL_BIN` to use a local curl instead -- that is how
the unit tests drive this against a stub.

Usage:
  scripts/es-operator-state-backup.py --dest DIR     # export (what the backups call)
  scripts/es-operator-state-backup.py --list         # print the ledger and the exclusions
  scripts/es-operator-state-backup.py --verify DIR   # is this export whole? no cluster needed
  scripts/es-operator-state-backup.py --restore DIR  # put the documents back
  scripts/es-operator-state-backup.py --restore DIR --into 'check-{index}'
                                                       # ...into scratch indices

Env:
  ES_URL               base URL                     (default https://elasticsearch:9200)
  ES_NETWORK           Docker network to join       (default apiary-es)
  ES_CURL_BIN          command used to reach ES instead of the pinned
                       container (shlex-split; e.g. `curl`)
  ES_CURL_CONFIG       curl config file holding this tool's credential,
                       `user = "apiary-operator-backup:..."` (root, 0600;
                       default /etc/apiary/es-clients/apiary-operator-backup.curlrc
                       when it exists). Read by curl, never on a command line.
  ES_CA_CERT           CA bundle for an https ES_URL (default
                       /etc/apiary/es-ca.crt when it exists, #3981)
  ES_CURL_TIMEOUT      seconds per request          (default 120)
  ES_PAGE_SIZE         documents per scroll page    (default 500)
  ES_MAX_INDEX_BYTES   per-index cap on the uncompressed documents; the page
                       that crosses it is the last one written and the index
                       is marked truncated     (default 178257920)
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import shlex
import subprocess
import sys
import time
import zlib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# --- the ledger -------------------------------------------------------------
#
# One row per index, with the reason it is here. This list is the entire
# scope of the tool: an index not named here is never read. DERIVED below
# names the ones that were checked and left out, so "we looked at the other
# dashboard-*-v1 indices" is a claim the repo can re-verify rather than
# re-litigate.
LEDGER: tuple[tuple[str, str], ...] = (
    ("dashboard-config-v1", "admin configuration singleton; only written by an admin save"),
    ("dashboard-users-v1", "user projections and per-user preferences; only written by a user"),
    (
        "dashboard-alert-state-v1",
        "alerts an operator acknowledged or reviewed; the pipeline writes the others",
    ),
    (
        "dashboard-canarytokens-v1",
        "deployed decoy token definitions created through the canarytokens page",
    ),
    (
        "dashboard-credentials-v1",
        "bait credentials provisioned into honeypot filesystems, with their ids",
    ),
    (
        "dashboard-ip-block-v1",
        "the manual IP block list the VPS firewall puller consumes every 5 minutes",
    ),
    (
        "dashboard-reports-definitions-v1",
        "report definitions singleton, operator-authored alongside config",
    ),
    ("dashboard-workbench-recipes-v1", "analysis recipes, one immutable document per id:revision"),
    ("dashboard-run-subscriptions-v1", "the filters accounts follow finished runs with"),
    ("dashboard-workbench-run-notes-v1", "notes people wrote on a run; only written by a user"),
    ("dashboard-ml-anomaly-ack-v1", "operator acknowledgements and notes on ML anomalies"),
    ("dashboard-problem-reports-v1", "operator-submitted problem reports; append-only, no ILM"),
    ("dashboard-alert-windows-v1", "maintenance windows an admin scheduled for alert sending"),
    (
        "dashboard-sensor-catalog-v1",
        "the descriptions of add-ons from an additional source (docs/MODULES.md)",
    ),
)

# Indices that mix operator state with what the pipeline writes: only the
# documents matching the query are exported. On 2026-12-22 200 of 92,054 alerts
# were acknowledged, and the size cap cut the export off before all of them (#5105).
# An alert somebody reviewed carries that review and its history (#4709).
ONLY: dict[str, dict] = {
    "dashboard-alert-state-v1": {
        "bool": {
            "should": [{"term": {"Acknowledged": True}}, {"exists": {"field": "Review.revision"}}],
            "minimum_should_match": 1,
        }
    },
}

# The other dashboard-owned indices, and why they stay out.
DERIVED: tuple[tuple[str, str], ...] = (
    (
        "dashboard-payload-inventory-v1",
        "rescanned from the payload stores by payload-inventory-worker",
    ),
    ("dashboard-payload-bytes-v1", "byte accounting derived from the same scan"),
    ("dashboard-sources-v1", "counted from the events of ten days by the dashboard-rollups loop"),
    ("dashboard-static-analysis-v1", "a pure function of a payload's bytes, content-hash keyed"),
    ("dashboard-port-demand-v1", "one count a day over the relay's connection records"),
    ("dashboard-generated-reports-v1", "produced by the reporter from a report definition"),
    (
        "dashboard-workbench-runs-v1",
        "the result of running a recipe; re-runnable once the recipe is back",
    ),
    ("dashboard-workbench-comparisons-v1", "which two of those runs were started together"),
    (
        "dashboard-run-updates-v1",
        "which finished runs matched a filter; names runs, which stay out",
    ),
    ("dashboard-bff-v1-*", "auth/session telemetry, written per request"),
    ("dashboard-intelligence-archive-v1", "derived from the upstream intel feeds"),
)

LEDGER_INDEXES = tuple(name for name, _ in LEDGER)

# Same pin reset-logs.sh and the fleet's compose images use (#2348/#1955): a
# bare tag would make the backup's HTTP client an unowned mutable input.
CURL_IMAGE = "ghcr.io/xore-inc/base-curl:8.24.0@sha256:24c6ddbfa9414ca12f3d959d98cb1b079783eb3f77871980768342d6b00f564e"

# Three times the acknowledged alerts of 2026-12-25 (94,326 documents).
MAX_INDEX_BYTES = 170 * 1024 * 1024
# One _bulk request on restore; Elasticsearch refuses more than 100 MB.
BULK_BYTES = 8 * 1024 * 1024

SCROLL_KEEPALIVE = "5m"
NDJSON = "application/x-ndjson"
JSON_CT = "application/json"
ABSENT = "absent"


class TransportError(RuntimeError):
    """The HTTP client itself failed -- curl missing, docker missing, ES down."""


class EsError(RuntimeError):
    """Elasticsearch answered, and the answer was an error."""


@dataclass
class Response:
    status: int
    document: dict

    @property
    def absent(self) -> bool:
        return (
            self.status == 404
            and isinstance(self.document.get("error"), dict)
            and self.document["error"].get("type") == "index_not_found_exception"
        )


STATUS_MARK = b"\n@@apiary-es-status@@"


class Es:
    """Minimal Elasticsearch client over an external command.

    Every request writes its body to the command's stdin and reads the
    response from its stdout, followed by a marker and the HTTP status.
    `subprocess.run` drains both pipes concurrently (communicate), so a
    document larger than any pipe buffer (a 200 KB problem-report DOM
    snapshot is routine here) cannot deadlock. #4212: no host path is ever
    handed to curl -- the default transport is curl INSIDE a container, which
    cannot write the host's temp file (`curl: (23)`) nor read a host
    `@file` body, and that is why every essentials run exported nothing.
    """

    def __init__(self, base: str, command: list[str], timeout: int) -> None:
        self.base = base.rstrip("/")
        self.command = command
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        content_type: str = JSON_CT,
    ) -> Response:
        argv = list(self.command) + [
            "-sS",
            "-X",
            method,
            "--max-time",
            str(self.timeout),
            "-o",
            "-",
            "-w",
            STATUS_MARK.decode() + "%{http_code}",
        ]
        if body is not None:
            argv += ["-H", f"Content-Type: {content_type}", "--data-binary", "@-"]
        argv.append(self.base + path)
        try:
            proc = subprocess.run(argv, input=body or b"", capture_output=True, check=False)
        except FileNotFoundError as exc:
            raise TransportError(f"{argv[0]}: {exc.strerror}") from exc
        if proc.returncode != 0:
            detail = proc.stderr.decode("utf-8", "replace").strip()
            raise TransportError(
                f"{method} {path}: {' '.join(argv[:2])} failed "
                f"(exit {proc.returncode})" + (f": {detail}" if detail else "")
            )
        payload, mark, raw = proc.stdout.rpartition(STATUS_MARK)
        try:
            if not mark:
                raise ValueError("no status marker")
            status = int(raw.decode("ascii", "replace").strip() or 0)
        except ValueError as exc:
            raise TransportError(
                f"{method} {path}: no HTTP status from the client "
                f"(stdout tail {proc.stdout[-80:]!r})"
            ) from exc
        return Response(status, _decode(method, path, status, payload))

    def json_request(self, method: str, path: str, body: dict | None = None) -> Response:
        return self.request(
            method, path, body=json.dumps(body).encode() if body is not None else None
        )

    def alive(self) -> bool:
        try:
            response = self.json_request("GET", "/")
        except (TransportError, EsError):
            return False
        return response.status == 200

    def index_exists(self, index: str) -> bool:
        response = self.json_request("GET", f"/{index}/_mapping")
        if response.status == 404:
            return False
        if response.status >= 400 or response.document.get("error"):
            raise EsError(
                f"GET /{index}/_mapping: HTTP {response.status}: "
                f"{_brief(response.document.get('error'))}"
            )
        return True

    def maybe_exists(self, index: str) -> bool:
        """`index_exists` for the preflight sweep, where an unreadable index
        is 'unknown' rather than fatal: the per-index export that follows
        reports it properly, and one bad index must not abort the sweep
        before the other nine have been refreshed."""
        try:
            return self.index_exists(index)
        except (TransportError, EsError):
            return False


def _decode(method: str, path: str, status: int, payload: bytes) -> dict:
    if not payload:
        return {}
    try:
        document = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise EsError(f"{method} {path}: response is not JSON: {payload[:200]!r}") from exc
    if not isinstance(document, dict):
        raise EsError(f"{method} {path}: response is not a JSON object")
    return document


def _brief(error: object) -> str:
    if isinstance(error, dict):
        reason = error.get("reason") or error.get("type") or "error"
        root = error.get("root_cause")
        if isinstance(root, list) and root and isinstance(root[0], dict):
            reason = root[0].get("reason", reason)
        return str(reason)[:300]
    return str(error)[:300]


# --- export -----------------------------------------------------------------


@dataclass
class IndexResult:
    index: str
    status: str  # "ok" | "truncated" | "empty" | "absent" | "failed"
    documents: int = 0
    size: int = 0
    detail: str = ""


def _complete_hits(document: dict) -> list[tuple[str, dict]]:
    """The documents of one page, or EsError when the page isn't a whole answer.

    Elasticsearch answers a search that timed out or lost a shard with HTTP 200
    and what it has (#5624). `terminated_early` isn't looked at: a scroll sets it
    in the normal course of things, and the exact count at the end covers it.
    """
    if not document:
        raise EsError("an empty answer")
    if document.get("timed_out") is not False:
        raise EsError("the search timed out, or doesn't say that it didn't")
    shards = document.get("_shards")
    if (
        not isinstance(shards, dict)
        or shards.get("failed") != 0
        or not shards.get("total")
        or shards.get("successful") != shards["total"]
    ):
        raise EsError("not every shard answered")
    if not isinstance(document.get("_scroll_id"), str) or not document["_scroll_id"]:
        raise EsError("no cursor for the next page")
    hits = document.get("hits")
    hits = hits.get("hits") if isinstance(hits, dict) else None
    if not isinstance(hits, list):
        raise EsError("no list of hits")
    documents = []
    for hit in hits:
        doc_id = hit.get("_id") if isinstance(hit, dict) else None
        if not isinstance(doc_id, str) or not doc_id or not isinstance(hit.get("_source"), dict):
            raise EsError("a document without its id or its content")
        documents.append((doc_id, hit["_source"]))
    return documents


def _exact_total(document: dict) -> int:
    total = document["hits"].get("total")
    if (
        not isinstance(total, dict)
        or total.get("relation") != "eq"
        or not isinstance(total.get("value"), int)
    ):
        raise EsError("no exact number of documents")
    return total["value"]


def export_index(es: Es, index: str, dest: Path, page_size: int, max_bytes: int) -> IndexResult:
    """Mapping plus every document, as a `_bulk` body for that one index."""
    response = es.json_request("GET", f"/{index}/_mapping")
    if response.absent:
        return IndexResult(index, ABSENT, detail="index does not exist on this cluster")
    if response.status >= 400 or response.document.get("error"):
        raise EsError(
            f"GET /{index}/_mapping: HTTP {response.status}: "
            f"{_brief(response.document.get('error'))}"
        )

    # Unwrap the single `{index: {...}}` envelope and keep only `mappings`;
    # see the module docstring for why settings are dropped.
    body: Any = next(iter(response.document.values()), {})
    mappings = body.get("mappings") if isinstance(body, dict) else None
    if not isinstance(mappings, dict):
        raise EsError(f"GET /{index}/_mapping: no mappings block")
    (dest / f"{index}.mapping.json").write_bytes(
        json.dumps({"mappings": mappings}, indent=2, sort_keys=True).encode() + b"\n"
    )

    docs = dest / f"{index}.docs.ndjson.gz"
    expected: int | None = None
    seen: set[str] = set()
    written = 0
    truncated = False
    scroll_id = None
    try:
        with gzip.open(docs, "wb") as out:
            while True:
                if scroll_id is None:
                    # The number comes from the same search as the documents: the
                    # query can be a filter, and the index can change meanwhile.
                    page = es.json_request(
                        "POST",
                        f"/{index}/_search?scroll={SCROLL_KEEPALIVE}&size={page_size}",
                        {"query": ONLY.get(index, {"match_all": {}}), "track_total_hits": True},
                    )
                else:
                    page = es.json_request(
                        "POST",
                        "/_search/scroll",
                        {"scroll": SCROLL_KEEPALIVE, "scroll_id": scroll_id},
                    )
                if page.status >= 400 or page.document.get("error"):
                    raise EsError(
                        f"scrolling {index}: HTTP {page.status}: "
                        f"{_brief(page.document.get('error'))}"
                    )
                scroll_id = page.document.get("_scroll_id") or scroll_id
                hits = _complete_hits(page.document)
                if expected is None:
                    expected = _exact_total(page.document)
                if not hits:
                    break
                for doc_id, source in hits:
                    if doc_id in seen:
                        raise EsError("the same document twice")
                    seen.add(doc_id)
                    # The action line deliberately carries no `_index`: the
                    # body is only valid POSTed to `/<index>/_bulk`, which is
                    # exactly what `--restore` and the runbook do. Putting the
                    # name in the file as well would make it ambiguous which
                    # of a mismatching path or a mismatching line wins.
                    action = json.dumps({"index": {"_id": doc_id}}, separators=(",", ":"))
                    content = json.dumps(source, separators=(",", ":"), sort_keys=True)
                    pair = f"{action}\n{content}\n".encode()
                    out.write(pair)
                    written += len(pair)
                if max_bytes and written > max_bytes:
                    # A page boundary, always between documents, so the file
                    # stays a valid bulk body for exactly what it holds.
                    truncated = True
                    break
    finally:
        if scroll_id:
            # Best effort: a leaked scroll is a resource the cluster ages out
            # on its own, and a failure here must not fail an export that has
            # already produced good files.
            try:
                es.json_request("DELETE", "/_search/scroll", {"scroll_id": [scroll_id]})
            except (TransportError, EsError):
                pass

    total = len(seen)
    if not truncated and total != expected:
        raise EsError(f"{total} of {expected} documents came back")
    if total == 0:
        # An index that exists with no documents still gets its mapping
        # recorded -- an empty documents file is noise in every archive.
        docs.unlink(missing_ok=True)
        return IndexResult(index, "empty", detail="index exists, no documents")
    return IndexResult(index, "truncated" if truncated else "ok", total, written)


def run_export(es: Es, dest: Path, indexes: tuple[str, ...], page_size: int, max_bytes: int) -> int:
    dest.mkdir(parents=True, exist_ok=True)
    if not es.alive():
        print(
            f"es-operator-state: Elasticsearch is not reachable at {es.base} -- nothing exported",
            file=sys.stderr,
        )
        return 3

    # A document indexed microseconds before the read is invisible to
    # _search until it is refreshed. One refresh across the whole set
    # instead of one per index.
    present = [name for name in indexes if es.maybe_exists(name)]
    if present:
        try:
            es.json_request("POST", f"/{','.join(present)}/_refresh")
        except (TransportError, EsError) as exc:
            print(f"es-operator-state: refresh skipped ({exc})", file=sys.stderr)

    results: list[IndexResult] = []
    for name in indexes:
        try:
            result = export_index(es, name, dest, page_size, max_bytes)
        except (TransportError, EsError) as exc:
            # Per-index isolation: one index that cannot be read must not
            # cost the other nine, which is the entire point of a backup.
            # What it got so far would restore like a whole index, so it goes.
            (dest / f"{name}.docs.ndjson.gz").unlink(missing_ok=True)
            print(f"es-operator-state: {name}: FAILED ({exc})", file=sys.stderr)
            # On one line: it ends up in a row of the manifest.
            result = IndexResult(name, "failed", detail=" ".join(str(exc).split())[:300])
        results.append(result)
        _report(result, max_bytes)

    _write_manifest(dest, results, es.base)
    if not [r for r in results if r.status in ("ok", "truncated")]:
        print("es-operator-state: no index could be exported", file=sys.stderr)
        return 1
    # An index that failed or was cut off: its own status, so that a backup run
    # can call itself incomplete (#5453).
    return 4 if any(r.status in ("truncated", "failed") for r in results) else 0


def _human(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB"):
        if value < 1024 or unit == "MiB":
            return f"{value:.0f} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} MiB"


def _report(result: IndexResult, max_bytes: int) -> None:
    if result.status == "ok":
        print(f"  {result.index}: {result.documents} document(s), {_human(result.size)}")
    elif result.status == "truncated":
        print(
            f"  {result.index}: {result.documents} document(s), "
            f"{_human(result.size)} -- TRUNCATED at the {max_bytes}-byte "
            f"per-index cap",
            file=sys.stderr,
        )
    elif result.status in (ABSENT, "empty"):
        print(f"  {result.index}: {result.detail}")
    else:
        print(f"  {result.index}: FAILED -- {result.detail}", file=sys.stderr)


def _write_manifest(dest: Path, results: list[IndexResult], source: str) -> None:
    lines = [
        "# APIARY operator state export",
        f"# created  {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
        f"# source   {source}",
        "# tool     scripts/es-operator-state-backup.py",
        "#",
        "# status   index                            documents       size",
        "#   ok / truncated / empty / absent / failed",
        "#",
        "# Restore with:",
        "#   scripts/es-operator-state-backup.py --restore <this directory>",
        "#",
    ]
    for result in results:
        count = f"{result.documents} doc" + ("" if result.documents == 1 else "s")
        detail = f"   # {result.detail}" if result.detail else ""
        lines.append(
            f"{result.status:<10} {result.index:<34} {count:>9} {_human(result.size):>10}{detail}"
        )
    kept = [r for r in results if r.status in ("ok", "truncated")]
    lines += [
        "#",
        f"# {len(kept)} of {len(results)} indices captured, "
        f"{_human(sum(r.size for r in kept))} of documents.",
    ]
    if any(r.status == "truncated" for r in results):
        lines.append(
            "# TRUNCATED: raise ES_MAX_INDEX_BYTES and re-run -- this "
            "archive is incomplete for the indices marked so."
        )
    if any(r.status == "failed" for r in results):
        lines.append("# FAILED: these indices are missing from this archive.")
    (dest / "MANIFEST.txt").write_text("\n".join(lines) + "\n")


# --- restore ----------------------------------------------------------------


def read_pairs(docs: Path) -> Iterator[tuple[str, dict]]:
    """(id, document) of a bulk body, read line by line: an index is not held in memory."""
    opened = gzip.open if docs.suffix == ".gz" else open
    with opened(docs, "rt", encoding="utf-8") as lines:
        action = None
        for line in lines:
            if not line.strip():
                continue
            if action is None:
                action = line
                continue
            try:
                ((verb, metadata),) = json.loads(action).items()
                doc_id = metadata["_id"]
            except json.JSONDecodeError:
                raise
            except (AttributeError, KeyError, TypeError, ValueError) as exc:
                raise ValueError("an action line without a document id") from exc
            if verb != "index" or not isinstance(doc_id, str) or not doc_id:
                raise ValueError("an action line without a document id")
            document = json.loads(line)
            if not isinstance(document, dict):
                raise ValueError("a document that is not an object")
            yield doc_id, document
            action = None
        if action is not None:
            raise ValueError("not whole action/document pairs (truncated file?)")


def documents_file(source: Path, index: str) -> Path | None:
    """The index's documents; archives made before #5385 hold them uncompressed."""
    names = (f"{index}.docs.ndjson.gz", f"{index}.docs.ndjson")
    found = [source / name for name in names if (source / name).is_file()]
    if len(found) > 1:
        raise ValueError(f"both {names[0]} and {names[1]} are there")
    return found[0] if found else None


def count_documents(source: Path, index: str) -> int:
    """Whole pairs in the index's file; ValueError when they can't all be read."""
    docs = documents_file(source, index)
    if docs is None:
        raise ValueError(f"no {index}.docs.ndjson.gz")
    try:
        return sum(1 for _ in read_pairs(docs))
    except (OSError, EOFError, zlib.error, ValueError) as exc:
        raise ValueError(f"{docs.name} is not a usable bulk body: {exc}") from exc


ROW = re.compile(r"(ok|truncated|empty|absent|failed) +([a-z0-9][a-z0-9-]*) +(\d+) docs? ")
CLOSING = re.compile(r"# (\d+) of (\d+) indices captured, ")


def read_manifest(source: Path) -> dict[str, IndexResult]:
    """What the export says it wrote; ValueError when the list itself isn't whole."""
    try:
        lines = (source / "MANIFEST.txt").read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ValueError(f"can't be read: {exc.strerror}") from exc
    rows: dict[str, IndexResult] = {}
    closing = None
    for line in lines:
        if line.startswith("#"):
            closing = CLOSING.match(line) or closing
            continue
        row = ROW.match(line)
        if row is None or row[2] in rows:
            raise ValueError("a row that can't be read or is there twice")
        rows[row[2]] = IndexResult(row[2], row[1], int(row[3]))
    kept = sum(1 for entry in rows.values() if entry.status in ("ok", "truncated"))
    if closing is None or (int(closing[1]), int(closing[2])) != (kept, len(rows)):
        raise ValueError("cut off: the number of rows isn't the one in its last lines")
    return rows


def _exported_files(source: Path) -> set[str]:
    return {path.name.split(".docs.ndjson")[0] for path in source.glob("*.docs.ndjson*")}


def _incomplete(source: Path, entry: IndexResult) -> str:
    """Why this index can't be restored completely from here, or ''."""
    if entry.status == "failed":
        return "its export failed"
    if entry.status == ABSENT:
        return ""
    try:
        mapping = json.loads((source / f"{entry.index}.mapping.json").read_bytes())
        if not isinstance(mapping, dict) or not isinstance(mapping.get("mappings"), dict):
            raise ValueError
    except (OSError, ValueError):
        return "no usable mapping"
    if entry.status == "empty":
        return ""
    try:
        count = count_documents(source, entry.index)
    except ValueError as exc:
        return str(exc)
    if count != entry.documents:
        return f"{count} document(s), the manifest says {entry.documents}"
    return "cut off at the size cap of the export" if entry.status == "truncated" else ""


def run_verify(source: Path) -> int:
    """Is the export in `source` whole? Prints names, counts and reasons, no contents."""
    try:
        entries = read_manifest(source)
    except ValueError as exc:
        print(f"FAIL  MANIFEST.txt: {exc}")
        return 1
    files = _exported_files(source)
    bad = 0
    for entry in entries.values():
        problem = _incomplete(source, entry)
        if entry.status in (ABSENT, "empty") and entry.index in files:
            problem = f"documents for an index the manifest calls {entry.status}"
        bad += bool(problem)
        said = f"{entry.documents} document(s)" if entry.documents else entry.status
        print(f"FAIL  {entry.index}: {problem}" if problem else f"ok    {entry.index}: {said}")
    for index in sorted(files - set(entries)):
        bad += 1
        print(f"FAIL  {index}: the manifest doesn't name it")
    if not any(entry.documents for entry in entries.values()):
        bad += 1
        print("FAIL  no index with documents")
    return 1 if bad else 0


def bulk_bodies(pairs: Iterable[tuple[str, dict]]) -> Iterator[tuple[list[str], bytes]]:
    """The documents as `_bulk` bodies of at most BULK_BYTES each, with the ids in them."""
    ids: list[str] = []
    batch: list[bytes] = []
    size = 0
    for doc_id, source in pairs:
        lines = b"".join(
            json.dumps(line, separators=(",", ":"), sort_keys=True).encode() + b"\n"
            for line in ({"index": {"_id": doc_id}}, source)
        )
        if batch and size + len(lines) > BULK_BYTES:
            yield ids, b"".join(batch)
            ids, batch, size = [], [], 0
        ids.append(doc_id)
        batch.append(lines)
        size += len(lines)
    if batch:
        yield ids, b"".join(batch)


def _confirmed(ids: list[str], document: dict) -> tuple[int, str]:
    """How many of the documents the answer confirms, and what is wrong with the rest."""
    items = document.get("items")
    items = items if isinstance(items, list) else []
    for position, doc_id in enumerate(ids):
        item = items[position] if position < len(items) else None
        result = item.get("index") if isinstance(item, dict) else None
        if (
            not isinstance(result, dict)
            or result.get("_id") != doc_id
            or result.get("status") not in (200, 201)
            or result.get("error")
        ):
            return position, f"document {doc_id!r} is not confirmed"
    if len(items) != len(ids) or document.get("errors") is not False:
        return len(ids), "the answer doesn't match what was sent: not confirmed"
    return len(ids), ""


def restore_one(
    es: Es, index: str, source: Path, template: str, entry: IndexResult | None
) -> tuple[str, int, str]:
    target = template.format(index=index)
    mapping = source / f"{index}.mapping.json"
    # Read through once before creating anything: a malformed body must not
    # leave a freshly-created empty index behind, which reads as a successful
    # restore of an index that holds nothing.
    try:
        count = count_documents(source, index)
        docs = documents_file(source, index)
    except ValueError as exc:
        return target, 0, str(exc)
    if docs is None or (entry and entry.documents != count):
        return target, 0, f"{count} document(s), the manifest says {entry and entry.documents}"

    if mapping.is_file():
        created = es.request("PUT", f"/{target}", body=mapping.read_bytes())
        if created.status not in (200, 201) and not es.index_exists(target):
            # 400 with the target already present is the normal "restoring
            # over a live index" case; anything else has to be loud.
            return (
                target,
                0,
                (
                    f"could not create {target}: HTTP {created.status}: "
                    f"{_brief(created.document.get('error'))}"
                ),
            )

    stored = 0
    for ids, body in bulk_bodies(read_pairs(docs)):
        response = es.request("POST", f"/{target}/_bulk", body=body, content_type=NDJSON)
        if response.status >= 400:
            return (
                target,
                stored,
                (
                    f"bulk index into {target} failed: HTTP "
                    f"{response.status}: {_brief(response.document.get('error'))}"
                ),
            )
        confirmed, problem = _confirmed(ids, response.document)
        stored += confirmed
        if response.document.get("errors"):
            problem = f"{problem}; reported failure: {_bulk_failure(response.document)}"
        if problem:
            return target, stored, f"{problem} ({stored} of {count} before it are)"
    refresh = es.json_request("POST", f"/{target}/_refresh")
    shards = refresh.document.get("_shards")
    # A replica without a place leaves `successful` below `total`; that is no failure.
    if (
        refresh.status >= 400
        or not isinstance(shards, dict)
        or shards.get("failed") != 0
        or not shards.get("successful")
    ):
        return (
            target,
            stored,
            f"all {stored} document(s) are stored, but the refresh is not confirmed",
        )
    return target, stored, ""


def _bulk_failure(document: dict) -> str:
    for item in document.get("items", []):
        if not isinstance(item, dict):
            continue
        for result in item.values():
            if isinstance(result, dict) and result.get("error"):
                return _brief(result["error"])
    return "no failing item reported"


def run_restore(es: Es, source: Path, template: str, only: tuple[str, ...]) -> int:
    if not source.is_dir():
        print(f"es-operator-state: {source} is not a directory", file=sys.stderr)
        return 2
    if not es.alive():
        print(
            f"es-operator-state: Elasticsearch is not reachable at {es.base} -- nothing restored",
            file=sys.stderr,
        )
        return 3

    found = _exported_files(source)
    if only:
        found &= set(only)
    if not found:
        print(f"es-operator-state: no *.docs.ndjson in {source}", file=sys.stderr)
        return 2

    failures = 0
    entries: dict[str, IndexResult] = {}
    if (source / "MANIFEST.txt").exists():
        try:
            entries = read_manifest(source)
        except ValueError as exc:
            failures += 1
            print(f"  MANIFEST.txt: {exc}; some documents may be missing", file=sys.stderr)
    else:
        print("  no MANIFEST.txt: nothing says whether these files are all", file=sys.stderr)
    expected = {e.index for e in entries.values() if e.status not in ("empty", ABSENT)}
    if only:
        expected &= set(only)
    for index in sorted(found | expected):
        entry = entries.get(index)
        if entry and entry.status == "failed":
            failures += 1
            print(f"  {index}: NOT RESTORED -- its export failed", file=sys.stderr)
            continue
        try:
            target, count, problem = restore_one(es, index, source, template, entry)
        except (TransportError, EsError) as exc:
            # One index that can't be restored must not cost the others.
            target, count, problem = template.format(index=index), 0, str(exc)
        if problem:
            failures += 1
            print(f"  {index} -> {target}: FAILED -- {problem}", file=sys.stderr)
            continue
        print(f"  {index} -> {target}: {count} document(s) restored")
        if entry and entry.status == "truncated":
            failures += 1
            print(f"  {index}: INCOMPLETE -- its export was cut off", file=sys.stderr)
    return 1 if failures else 0


# --- cli --------------------------------------------------------------------


DEFAULT_CURL_CONFIG = "/etc/apiary/es-clients/apiary-operator-backup.curlrc"
DEFAULT_CA_CERT = "/etc/apiary/es-ca.crt"


def _optional_file(name: str, default: str) -> str:
    """The env value, else the default when that file exists, else ''."""
    value = os.environ.get(name)
    if value is not None:
        return value.strip()
    return default if os.path.isfile(default) else ""


def default_transport(base: str = "") -> list[str]:
    """curl with this tool's credential and the CA, never a secret in argv.

    #3981: the credential is a curl config file (`-K`), the CA a file; with
    the pinned container both are bind-mounted read-only and the container
    runs as root only so it can read the 0600 root-owned config.
    """
    config = _optional_file("ES_CURL_CONFIG", DEFAULT_CURL_CONFIG)
    ca = _optional_file("ES_CA_CERT", DEFAULT_CA_CERT) if base.startswith("https:") else ""
    override = os.environ.get("ES_CURL_BIN", "").strip()
    if override:
        argv = shlex.split(override)
        if config:
            argv += ["-K", config]
        if ca:
            argv += ["--cacert", ca]
        return argv
    argv = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--network",
        os.environ.get("ES_NETWORK", "apiary-es"),
    ]
    tail: list[str] = []
    if config:
        argv += ["--user", "0:0", "-v", f"{config}:/run/apiary-es.curlrc:ro"]
        tail += ["-K", "/run/apiary-es.curlrc"]
    if ca:
        argv += ["-v", f"{ca}:/run/apiary-es-ca.crt:ro"]
        tail += ["--cacert", "/run/apiary-es-ca.crt"]
    return argv + [CURL_IMAGE] + tail


def positive_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise SystemExit(f"{name}={raw!r} is not an integer") from None
    if value <= 0:
        raise SystemExit(f"{name}={raw!r} must be positive")
    return value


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="es-operator-state-backup.py",
        description="Export or restore the dashboard's operator-authored Elasticsearch state.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--dest", type=Path, metavar="DIR", help="export the ledger's indices into DIR"
    )
    mode.add_argument(
        "--restore", type=Path, metavar="DIR", help="restore the documents exported into DIR"
    )
    mode.add_argument(
        "--verify",
        type=Path,
        metavar="DIR",
        help="check that the export in DIR is whole; reads only the files",
    )
    mode.add_argument(
        "--list", action="store_true", help="print the ledger and the deliberate exclusions"
    )
    parser.add_argument(
        "--into",
        default="{index}",
        metavar="TEMPLATE",
        help="target index name for --restore; {index} expands "
        "to the exported name (default: %(default)s)",
    )
    parser.add_argument(
        "--index", action="append", default=[], metavar="NAME", help="restrict to NAME; repeatable"
    )
    args = parser.parse_args(argv)

    if args.list:
        print("exported -- operator-authored, nothing regenerates it:")
        for name, why in LEDGER:
            print(f"  {name:<34} {why}")
        print("not exported -- derived from something else, regenerate it instead:")
        for name, why in DERIVED:
            print(f"  {name:<34} {why}")
        return 0

    if args.verify is not None:
        return run_verify(args.verify)

    base = os.environ.get("ES_URL", "https://elasticsearch:9200")
    refuse_es_decoy(base)
    es = Es(base, default_transport(base), positive_int("ES_CURL_TIMEOUT", 120))

    if args.restore is not None:
        return run_restore(es, args.restore, args.into, tuple(args.index))
    indexes = tuple(args.index) or LEDGER_INDEXES
    unknown = [name for name in indexes if name not in LEDGER_INDEXES]
    if unknown:
        print(
            f"es-operator-state: not in the ledger: {', '.join(unknown)} -- "
            f"either add it with a reason or accept it is never backed up",
            file=sys.stderr,
        )
        return 2
    return run_export(
        es,
        args.dest,
        indexes,
        positive_int("ES_PAGE_SIZE", 500),
        positive_int("ES_MAX_INDEX_BYTES", MAX_INDEX_BYTES),
    )


if __name__ == "__main__":
    sys.exit(main())
