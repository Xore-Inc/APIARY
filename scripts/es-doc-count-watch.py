#!/usr/bin/env python3
"""Alarm when a telemetry index loses documents it should still have (#4321).

On 2026-12-02 the live check's fixed Suricata event vanished and it took an
investigation to show that ILM had deleted it on schedule: `suricata-7d`
deleted at 4 days under HONEYPOT_RETENTION_DAYS=21 (it now keeps the full 21).
Nothing recorded the document counts, so a planned retention delete and a real loss (a bad
delete_by_query, a reindex that dropped documents, a restore over newer data)
looked the same. This watch keeps the per-index counts and tells the two apart:

- an index that is gone is **retention** when the previous run saw it under an
  ILM policy whose delete phase was due (lifecycle date + delete min_age);
  otherwise it is a finding;
- an index whose document count went down is a finding. Telemetry indices are
  append-only: Filebeat adds, backfills update in place (count-neutral), and
  only deletes lower a count. A planned purge or dedupe therefore alarms too,
  on purpose: the issue then records it next to its LOG line.

Two modes, so the Elasticsearch credential and the GitHub token never meet:

  collect --state-dir DIR   (root helper, scripts/github-ci-runner/es-doc-count-watch.sh)
      reads ES as `apiary-doc-count-watch` (monitor + view_index_metadata on the
      telemetry families, read_ilm; it cannot read a document), compares with
      DIR/state.json, writes the new state, prints the report as JSON.
  report --input FILE [--dry-run]   (the scheduled workflow, no ES access)
      opens or appends to one `doc-count-alarm` issue while there are findings;
      it never closes it (a loss does not recover by itself).

A run that cannot read Elasticsearch exits 2 and leaves the state alone, so
the next run still compares against the last good counts.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

ES_URL = os.environ.get("ELASTICSEARCH_URL", "https://elasticsearch:9200").rstrip("/")
LABEL = "doc-count-alarm"
REPO = os.environ.get("GITHUB_REPOSITORY", "")
# The raw telemetry families (ops/elasticsearch/security.json, role
# apiary_doc_count_watch). Derived indices that are rebuilt each cycle
# (flow-links-v1, cred-reuse-v1, campaigns-v1, ...) are deliberately absent:
# their counts go down by design.
FAMILIES = [
    "honeypot-v2-*",
    "suricata-v2-*",
    "zeek-v1-*",
    "zeek-proxy-v1-*",
    "portbridge-v2-*",
    "traefik-v1-*",
    "own-service-v1-*",
    "dionaea-incidents-v1-*",
    "huginn-v1-*",
    "extracted-files-v1-*",
    "arkime_sessions3-*",
    # Wildcard on purpose: dead-letter-60d deletes the index when its last
    # document ages out, and a concrete name that no longer exists makes
    # _ilm/explain answer 404 (the whole watch then reads as "ES unreadable").
    "dead-letter-honeypot*",
]
DURATION = re.compile(r"^(\d+)(ms|s|m|h|d)$")
UNIT_MS = {"ms": 1, "s": 1000, "m": 60_000, "h": 3_600_000, "d": 86_400_000}
# Daily/monthly dates, a data stream backing index's two dates + generation, or
# Arkime's yymmdd.
DATE_TAIL = re.compile(r"(-\d{4}[.-]\d{2}([.-]\d{2})?(-\d{4}[.-]\d{2}[.-]\d{2})?(-\d{6})?|-\d{6})$")


def family(index: str) -> str:
    """`.ds-honeypot-v2-2026.11.28-2026.11.28-000001` -> `honeypot-v2`,
    `suricata-v2-alert-2026.11.28` -> `suricata-v2-alert`,
    `arkime_sessions3-261202` -> `arkime_sessions3`."""
    name = index[4:] if index.startswith(".ds-") else index
    return DATE_TAIL.sub("", name)


def duration_ms(text: str | None) -> int | None:
    match = DURATION.match((text or "").strip())
    return int(match.group(1)) * UNIT_MS[match.group(2)] if match else None


def delete_ages(policies: dict) -> dict[str, int]:
    """Policy name -> delete phase min_age in ms (policies without one are absent)."""
    out = {}
    for name, body in policies.items():
        phase = (((body or {}).get("policy") or {}).get("phases") or {}).get("delete")
        if phase is not None:
            age = duration_ms(phase.get("min_age", "0ms"))
            if age is not None:
                out[name] = age
    return out


def snapshot(stats: dict, explain: dict, ages: dict[str, int]) -> dict[str, dict]:
    """Per index: live document count, ILM policy, and when its delete phase is due."""
    out = {}
    for index, body in (stats.get("indices") or {}).items():
        docs = (((body or {}).get("primaries") or {}).get("docs") or {}).get("count")
        if docs is None:
            continue
        ilm = (explain.get("indices") or {}).get(index) or {}
        policy = ilm.get("policy") if ilm.get("managed") else None
        lifecycle = ilm.get("lifecycle_date_millis")
        due = lifecycle + ages[policy] if policy in ages and lifecycle is not None else None
        out[index] = {"docs": int(docs), "policy": policy, "delete_due_ms": due}
    return out


def compare(
    previous: dict[str, dict], current: dict[str, dict], now_ms: int
) -> tuple[list[dict], list[dict]]:
    """(findings, retention): what was lost unexpectedly, and what ILM removed on schedule."""
    findings, retention = [], []
    for index, before in sorted(previous.items()):
        after = current.get(index)
        if after is None:
            due = before.get("delete_due_ms")
            entry = {
                "index": index,
                "family": family(index),
                "docs_before": before["docs"],
                "policy": before.get("policy"),
            }
            if due is not None and now_ms >= due:
                retention.append(entry)
            else:
                entry["reason"] = (
                    "index is gone before its ILM delete was due"
                    if due is not None
                    else "index is gone and no ILM delete phase covered it"
                )
                if due is not None:
                    entry["delete_due"] = datetime.fromtimestamp(due / 1000, UTC).strftime("%FT%TZ")
                findings.append(entry)
        elif after["docs"] < before["docs"]:
            findings.append(
                {
                    "index": index,
                    "family": family(index),
                    "docs_before": before["docs"],
                    "docs_after": after["docs"],
                    "reason": f"{before['docs'] - after['docs']} document(s) fewer than the last run",
                }
            )
    return findings, retention


def _es_auth_header() -> str:
    """ES_CURL_CONFIG (`user = "name:password"`), as the host tools use (#3981)."""
    config = os.environ.get("ES_CURL_CONFIG", "").strip()
    if config and os.path.isfile(config):
        with open(config, encoding="utf-8") as fh:
            for line in fh:
                key, _, value = line.partition("=")
                if key.strip() == "user":
                    return "Basic " + base64.b64encode(value.strip().strip('"').encode()).decode()
    return ""


def _es_ssl_context(url: str):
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


def es_get(path: str) -> dict:
    req = urllib.request.Request(f"{ES_URL}{path}", method="GET")
    auth = _es_auth_header()
    if auth:
        req.add_header("Authorization", auth)
    with urllib.request.urlopen(req, timeout=120, context=_es_ssl_context(ES_URL)) as resp:
        return json.load(resp)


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


def collect(state_dir: Path) -> int:
    refuse_es_decoy(ES_URL)
    targets = ",".join(FAMILIES)
    now = datetime.now(UTC)
    try:
        stats = es_get(
            f"/{targets}/_stats/docs?level=indices&expand_wildcards=open,hidden&ignore_unavailable=true&allow_no_indices=true"
        )
        explain = es_get(
            f"/{targets}/_ilm/explain?expand_wildcards=open,hidden&filter_path=indices.*.managed,indices.*.policy,indices.*.lifecycle_date_millis"
        )
        policies = es_get("/_ilm/policy?filter_path=*.policy.phases.delete")
    except Exception as exc:  # noqa: BLE001 -- never a clean run on an unread cluster
        print(json.dumps({"error": f"cannot read Elasticsearch: {exc}"}))
        return 2
    current = snapshot(stats, explain, delete_ages(policies))
    if not current:
        print(
            json.dumps({"error": "no telemetry index answered; refusing to record an empty state"})
        )
        return 2
    state_path = state_dir / "state.json"
    previous_doc = json.loads(state_path.read_text()) if state_path.is_file() else None
    findings, retention = (
        ([], [])
        if previous_doc is None
        else compare(previous_doc.get("indices", {}), current, int(now.timestamp() * 1000))
    )
    report = {
        "checked_at": now.strftime("%FT%TZ"),
        "previous_at": (previous_doc or {}).get("taken_at"),
        "indices": len(current),
        "documents": sum(v["docs"] for v in current.values()),
        "baseline": previous_doc is None,
        "findings": findings,
        "retention": retention,
    }
    state_dir.mkdir(parents=True, exist_ok=True)
    tmp = state_path.with_suffix(".tmp")
    tmp.write_text(
        json.dumps({"taken_at": report["checked_at"], "indices": current}, sort_keys=True)
    )
    tmp.replace(state_path)
    print(json.dumps(report, sort_keys=True))
    return 0


def issue_body(report: dict) -> str:
    lines = [
        f"Doc-count watch at {report['checked_at']} (previous run {report.get('previous_at')}): "
        f"{len(report['findings'])} unexpected drop(s) in the telemetry indices.",
        "",
        "| index | family | before | after | why |",
        "|---|---|---:|---:|---|",
    ]
    for f in report["findings"]:
        after = f"{f['docs_after']:,}" if "docs_after" in f else "gone"
        why = f["reason"] + (f" (due {f['delete_due']})" if f.get("delete_due") else "")
        lines.append(f"| `{f['index']}` | {f['family']} | {f['docs_before']:,} | {after} | {why} |")
    if report.get("retention"):
        lines += [
            "",
            f"Removed on schedule by ILM this run (not findings): {len(report['retention'])} index(es).",
        ]
    lines += [
        "",
        "Check LOG.md for a planned purge or dedupe at that time (each takes a snapshot first). "
        "Otherwise look at `.tasks` for a delete-by-query, ilm-history for a delete step, and the "
        "SLM snapshots (`_cat/snapshots/honeypot-fs`) for the last copy. Runbook: "
        'docs/CI-CD.md "Doc-count watch" (#4321).',
    ]
    return "\n".join(lines) + "\n"


def run(*args: str) -> str:
    out = subprocess.run(list(args), capture_output=True, text=True)
    if out.returncode != 0:
        print(f"FAIL: {' '.join(args[:3])} failed: {out.stderr.strip()}", file=sys.stderr)
        sys.exit(1)
    return out.stdout


def report_mode(input_path: Path, dry_run: bool) -> int:
    report = json.loads(input_path.read_text())
    if "error" in report:
        print(f"FAIL: {report['error']}", file=sys.stderr)
        return 1
    print(
        f"{report['indices']} indices, {report['documents']:,} documents; "
        f"{len(report['findings'])} finding(s), {len(report.get('retention', []))} retention delete(s)"
        + (" (baseline run)" if report.get("baseline") else "")
    )
    for f in report["findings"]:
        print(f"- {f['index']}: {f['reason']}")
    if not report["findings"] or dry_run:
        return 0
    if not REPO:
        print("FAIL: GITHUB_REPOSITORY must be set", file=sys.stderr)
        return 1
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as fh:
        fh.write(issue_body(report))
        body_path = Path(fh.name)
    subprocess.run(
        [
            "gh",
            "label",
            "create",
            LABEL,
            "-R",
            REPO,
            "-d",
            "Telemetry index lost documents outside ILM retention (scripts/es-doc-count-watch.py)",
            "--color",
            "B60205",
        ],
        capture_output=True,
        text=True,
    )
    open_issue = run(
        "gh",
        "issue",
        "list",
        "-R",
        REPO,
        "--state",
        "open",
        "--label",
        LABEL,
        "--json",
        "number",
        "--jq",
        '.[0].number // ""',
    ).strip()
    if open_issue:
        run("gh", "issue", "comment", open_issue, "-R", REPO, "--body-file", str(body_path))
        print(f"appended to {LABEL} issue #{open_issue}")
    else:
        run(
            "gh",
            "issue",
            "create",
            "-R",
            REPO,
            "--title",
            "ops: telemetry documents dropped outside ILM retention (#4321 doc-count watch)",
            "--label",
            LABEL,
            "--body-file",
            str(body_path),
        )
        print(f"opened {LABEL} issue")
    body_path.unlink(missing_ok=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = ap.add_subparsers(dest="mode", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--state-dir", type=Path, required=True)
    r = sub.add_parser("report")
    r.add_argument("--input", type=Path, required=True)
    r.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    if args.mode == "collect":
        return collect(args.state_dir)
    return report_mode(args.input, args.dry_run)


if __name__ == "__main__":
    sys.exit(main())
