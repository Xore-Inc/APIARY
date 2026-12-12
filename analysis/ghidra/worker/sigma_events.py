"""A run's events in Sigma field names, for the rule gate (#4417).

The Sigma linter (sigma_lint.py) offers a rule only if it fires on its own run's
events and on none of the benign baseline runs. A sandbox run is stored as a
document (sandbox-analysis-v1) holding the process tree, the registry and file
changes and the network summary Sysmon and the guest telemetry produced. This
module maps those to flat dicts named as Sigma names them, per Sigma log source
category:

  process_creation    Image, CommandLine, ParentImage, User, IntegrityLevel, ParentCommandLine
  registry_set        TargetObject, Details, EventType, Image        (SetValue)
  registry_add        TargetObject, EventType, Image                 (CreateKey)
  file_event          TargetFilename, Image
  network_connection  DestinationIp, DestinationPort, Initiated, Image
  dns_query           QueryName

and finds the values that belong to one guest rather than to the sample (user SID,
profile folder, computer and user names) so the linter can generalise them.

Stdlib only, host side: the events are built here and handed to the linter container
as data; the matching itself is scripts/sigma_feeds.py's rule_fires, inside the
apiary-sigma image. A CAPE run has no such events (its report is a different shape),
so it is not gated and the result says so.
"""

from __future__ import annotations

import os
import re

import gpu_queue

SANDBOX_INDEX = "sandbox-analysis-v1"
# Other runs of the same platform whose events a rule must not fire on.
BASELINE_RUNS = int(os.environ.get("GPU_QUEUE_REPORT_SIGMA_BASELINE_RUNS", "30"))
# Runs the sandbox itself scored above this are not "benign baseline".
BASELINE_MAX_RISK = int(os.environ.get("GPU_QUEUE_REPORT_SIGMA_BASELINE_MAX_RISK", "49"))
MAX_EVENTS_PER_CATEGORY = 3000

CATEGORIES = (
    "process_creation",
    "registry_set",
    "registry_add",
    "file_event",
    "network_connection",
    "dns_query",
)

# The parts of a run document the mapping reads; everything else stays in Elasticsearch.
SOURCE_FIELDS = [
    "@timestamp",
    "sandbox.job",
    "sandbox.platform",
    "sandbox.sha256",
    "sandbox.risk_score",
    "sandbox.process_tree",
    "sandbox.files_written",
    "sandbox.registry_changes",
    "sandbox.network_summary.connections",
    "sandbox.network_summary.dns_queries",
]

_REG = re.compile(
    r"^(?P<op>\w+)\s+(?P<key>\S.*?)(?:\s=\s(?P<val>.*?))?(?:\s\((?P<proc>[^()]*)\))?$", re.S
)
_SID = re.compile(r"S-1-5-21-\d+-\d+-\d+-\d+")
_NOT_PER_HOST_USERS = {"system", "local service", "network service", "root", "administrator", ""}
# Windows' own virtual accounts (session manager and driver host users) are the same on every guest.
_NOT_PER_HOST_DOMAINS = {
    "NT AUTHORITY",
    "NT SERVICE",
    "WORKGROUP",
    "WINDOW MANAGER",
    "FONT DRIVER HOST",
}
_VIRTUAL_USER = re.compile(r"^(?:DWM|UMFD)-\d+$")


def _split_addr(dst: str) -> tuple[str, str]:
    host, _, port = str(dst).rpartition(":")
    return (host, port) if host else (str(dst), "")


def run_events(sandbox: dict) -> dict[str, list[dict]]:
    """The run's events by Sigma log source category. `sandbox` is the run
    document's `sandbox` object (or just the keys SOURCE_FIELDS name)."""
    out: dict[str, list[dict]] = {c: [] for c in CATEGORIES}
    for p in sandbox.get("process_tree") or []:
        if not isinstance(p, dict) or not p.get("image"):
            continue
        ev = {
            "Image": p.get("image"),
            "CommandLine": p.get("command_line") or "",
            "ParentImage": p.get("parent_image") or "",
            "User": p.get("user") or "",
        }
        if p.get("integrity"):
            ev["IntegrityLevel"] = p["integrity"]
        out["process_creation"].append(ev)
    for line in sandbox.get("registry_changes") or []:
        m = _REG.match(str(line))
        if not m:
            continue
        op = m.group("op")
        ev = {"TargetObject": m.group("key"), "EventType": op}
        if m.group("val") is not None:
            ev["Details"] = m.group("val")
        if m.group("proc"):
            ev["Image"] = m.group("proc")
        if op == "SetValue":
            out["registry_set"].append(ev)
        elif op == "CreateKey":
            out["registry_add"].append(ev)
    for f in sandbox.get("files_written") or []:
        if isinstance(f, dict) and f.get("path"):
            ev = {"TargetFilename": f["path"]}
            if f.get("process"):
                ev["Image"] = f["process"]
            out["file_event"].append(ev)
    net = sandbox.get("network_summary") or {}
    for c in net.get("connections") or []:
        if isinstance(c, dict) and c.get("dst"):
            ip, port = _split_addr(c["dst"])
            ev = {"DestinationIp": ip, "Initiated": "true"}
            if port.isdigit():
                ev["DestinationPort"] = int(port)
            out["network_connection"].append(ev)
    for name in net.get("dns_queries") or []:
        if isinstance(name, str) and name:
            out["dns_query"].append({"QueryName": name})
    return {c: v[:MAX_EVENTS_PER_CATEGORY] for c, v in out.items()}


def host_tokens(sandbox: dict) -> list[str]:
    """Computer and user names of this guest, from the process owners
    (`DESKTOP-ABC\\user` on Windows, a bare name on Linux)."""
    tokens: set[str] = set()
    for p in sandbox.get("process_tree") or []:
        user = str((p or {}).get("user") or "")
        if not user:
            continue
        domain, sep, name = user.rpartition("\\")
        if domain.upper() in _NOT_PER_HOST_DOMAINS or _VIRTUAL_USER.match(name):
            continue
        if sep and domain:
            tokens.add(domain)
        if name.lower() not in _NOT_PER_HOST_USERS and not name.endswith("$"):
            tokens.add(name)
    return sorted(t for t in tokens if len(t) >= 3)


def _source(hit: dict) -> dict:
    return (hit.get("_source") or {}).get("sandbox") or {}


def load(es_host: str, ref: str, payload_sandbox: dict | None = None, request=None) -> dict | None:
    """The gate's inputs for the run `ref` (a sandbox job id): its own events (read
    from the run's document, else from the job payload when the document cannot be
    read) and the baseline runs' events. None when the run has no events to gate on."""
    request = request or gpu_queue._request  # noqa: SLF001 -- the queue's one ES transport
    own = None
    try:
        res = request(
            es_host,
            "POST",
            f"/{SANDBOX_INDEX}/_search",
            {
                "size": 1,
                "_source": SOURCE_FIELDS,
                "query": {"term": {"sandbox.job": ref}},
            },
        )
        hits = res["hits"]["hits"]
        own = _source(hits[0]) if hits else None
    except Exception:  # noqa: BLE001 -- unreadable: fall back to the payload below
        own = None
    if own is None:
        own = payload_sandbox
    if not own or not own.get("process_tree"):
        return None
    events = run_events(own)
    if not any(events.values()):
        return None
    baseline: dict[str, list[dict]] = {c: [] for c in CATEGORIES}
    runs = 0
    baseline_error = ""
    try:
        res = request(
            es_host,
            "POST",
            f"/{SANDBOX_INDEX}/_search",
            {
                "size": BASELINE_RUNS * 2,
                "_source": SOURCE_FIELDS,
                "sort": [{"@timestamp": "desc"}],
                "query": {
                    "bool": {
                        "filter": [{"term": {"sandbox.platform": own.get("platform") or ""}}],
                        "must_not": [{"term": {"sandbox.job": ref}}],
                    }
                },
            },
        )
        for hit in res["hits"]["hits"]:
            run = _source(hit)
            if own.get("sha256") and run.get("sha256") == own.get("sha256"):
                continue  # a rerun of the same sample is not a false positive
            try:
                if float(run.get("risk_score") or 0) > BASELINE_MAX_RISK:
                    continue
            except (TypeError, ValueError):
                pass
            for cat, evs in run_events(run).items():
                baseline[cat].extend(evs)
            runs += 1
            if runs >= BASELINE_RUNS:
                break
    except Exception as e:  # noqa: BLE001 -- recorded; the gate then cannot claim a baseline check
        baseline_error = f"{type(e).__name__}: {e}"[:200]
    return {
        "own": events,
        "baseline": baseline,
        "baseline_runs": runs,
        "baseline_error": baseline_error,
        "host_tokens": host_tokens(own),
        "own_sids": sorted(
            set(_SID.findall(" ".join(map(str, own.get("registry_changes") or []))))
        ),
    }
