"""Event/session analysis: llm-worker's always-on session verdicts.

Cases are real SSH/Telnet honeypot sessions from llm-worker's own state index
(the exact command lists it analysed), deduplicated by the sanitised
transcript hash production records as input_sha256. Each case carries a
label: acceptable intents, a severity range, the ATT&CK IDs the commands
prove, and the literal IOCs (llm-worker's deterministic extractor, which is
what production keeps anyway). Labels start from analyst rules below and are
reviewed; a reviewed override file wins over the rules.

The model is asked exactly as llm-worker asks it: same system prompt, same
session_prompt(), same JSON schema as `format`, think off, temperature 0,
seed 66, num_ctx 8192, num_predict 512. Scoring uses the RAW model answer
(before llm-worker's deterministic post-processing), because the
post-processing exists to paper over model mistakes and would hide them.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import severity_rank

HERE = Path(__file__).resolve().parent
SUITE = "event"
SUITE_VERSION = "event-v2"

PRODUCTION_OPTIONS = {"temperature": 0, "seed": 66, "num_ctx": 8192, "num_predict": 512}


def load_contracts():
    path = (
        Path(os.environ.get("LLMBENCH_LLM_WORKER", HERE.parents[3] / "llm-worker")) / "contracts.py"
    )
    spec = importlib.util.spec_from_file_location("llm_worker_contracts", path)
    mod = importlib.util.module_from_spec(spec)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    sys.modules.setdefault("llm_worker_contracts", mod)
    spec.loader.exec_module(mod)
    return sys.modules["llm_worker_contracts"]


# -- labelling rules ------------------------------------------------------
# A transfer needs a target: "busybox wget;" with no URL is Mirai's loader
# probing which tools exist, not a download.
_DOWNLOAD = re.compile(
    r"(?i)\b(?:wget|curl|tftp|ftpget)\b[^;|&\n]*?(?:https?://|ftp://|\b\d{1,3}(?:\.\d{1,3}){3}\b)|/dev/tcp/"
)
_LOADER_PROBE = re.compile(
    r"(?i)/bin/busybox\s+(?:echo|wget|tftp|ftpget)\b|>\s*/(?:tmp|var|dev/shm|mnt|usr)\S*/\.x\b"
)
_EXECUTE = re.compile(
    r"(?i)(chmod\s+(?:\+x|[0-7]*7[0-7]*)\b|\./[\w.\-]+|\bsh\s+[\w./\-]+|\|\s*(?:ba)?sh\b|\bbash\s+-c\b)"
)
_MINER = re.compile(
    r"(?i)\b(xmrig|minerd|cpuminer|stratum\+tcp|cryptonight|monero|nicehash|kdevtmpfsi|kinsing)\b"
)
_KEYS = re.compile(r"(?i)authorized_keys")
_PASSWD = re.compile(r"(?i)\bchpasswd\b|\bpasswd\b(?!\s*$)|\busermod\b.*-p\b|\buseradd\b")
_RECON_ONLY = re.compile(
    r"(?i)^\s*(uname(\s+-\w+)*|cat\s+/proc/(cpuinfo|meminfo|version|mounts)|nproc|whoami|id|w|who|uptime|"
    r"ls(\s+-\w+)*(\s+\S+)?|free(\s+-\w+)*|df(\s+-\w+)*|ifconfig|ip\s+a(ddr)?|hostname|pwd|lscpu|top(\s+-\w+)*|"
    r"ps(\s+-?\w+)*|echo\s+\S+|history|enable|system|shell|sh|start|config\s+terminal|linuxshell|su|"
    r"cat\s+/etc/(passwd|issue|os-release|shadow)|crontab\s+-l|lspci|dmesg|last|netstat(\s+-\w+)*|"
    r"which\s+\S+|export\s+\S+|cd(\s+\S+)?|unset\s+\S+|exit|logout)\s*;?\s*$"
)


def auto_label(commands: list[str], iocs: list[str]) -> dict[str, Any]:
    text = "\n".join(commands)
    download = bool(_DOWNLOAD.search(text))
    execute = bool(_EXECUTE.search(text))
    miner = bool(_MINER.search(text))
    keys = bool(_KEYS.search(text))
    passwd = bool(_PASSWD.search(text))
    accept: set[str] = set()
    mitre: set[str] = set()
    sev_min, sev_max = "low", "critical"
    rule = []
    if keys or passwd:
        accept.add("persistence")
        sev_min = "high"
        mitre |= {"T1098.004"} if keys else set()
        mitre |= {"T1098"} if passwd else set()
        rule.append("persistence")
    if download:
        accept |= {"payload-deployment", "botnet-recruitment"}
        mitre.add("T1105")
        rule.append("download")
        if execute:
            sev_min = "high" if severity_rank(sev_min) < severity_rank("high") else sev_min
            rule.append("execute")
        else:
            sev_min = sev_min if severity_rank(sev_min) >= severity_rank("medium") else "medium"
    if miner:
        accept.add("cryptomining")
        sev_min = "high" if severity_rank(sev_min) < severity_rank("high") else sev_min
        rule.append("miner")
    if not accept and _LOADER_PROBE.search(text):
        # writable-directory checks, a busybox echo marker, "which downloader
        # exists": a bot loader's discovery stage, nothing transferred yet
        accept = {"reconnaissance", "botnet-recruitment"}
        sev_min, sev_max = "low", "medium"
        rule.append("loader-probe")
    if not accept:
        if all(_RECON_ONLY.match(c or "") for c in commands if (c or "").strip()):
            accept = {"reconnaissance"}
            sev_min, sev_max = "low", "medium"
            rule.append("recon-only")
        else:
            accept = {"reconnaissance", "unknown"}
            sev_min, sev_max = "low", "high"
            rule.append("unclassified")
    return {
        "intent_accept": sorted(accept),
        "severity_min": sev_min,
        "severity_max": sev_max,
        "mitre_required": sorted(mitre),
        "iocs_expected": sorted(iocs),
        "rule": "+".join(rule),
    }


_SHELL_TAIL = re.compile(r"[;|&`'\"()<>].*$")


def clean_ioc(value: str) -> str:
    """Cut shell syntax glued to an indicator ("http://h/i;chmod" -> "http://h/i")."""
    return _SHELL_TAIL.sub("", value.strip()).rstrip(".,").lower()


def url_hosts(url: str) -> set[str]:
    m = re.match(r"(?i)^[a-z]+://([^/\s]+)", url)
    if not m:
        return set()
    hostport = m.group(1).rsplit("@", 1)[-1]
    return {hostport, hostport.split(":")[0]}


# -- build ----------------------------------------------------------------
def honeypot_sessions(es, log=print) -> Iterator[dict]:
    """Every Cowrie session with commands in the honeypot-v2 retention, in
    the shape llm-worker's accumulator has (ordered commands, login result,
    duration). Reads the same events llm-worker reads, so sessions from before
    llm-worker ran are included."""
    sessions: dict[str, dict] = {}
    n = 0
    for hit in es.scan(
        "honeypot-v2-*",
        {
            "terms": {
                "honeypot.eventid": [
                    "cowrie.command.input",
                    "cowrie.command.failed",
                    "cowrie.login.success",
                    "cowrie.session.closed",
                ]
            }
        },
        size=5000,
        source=[
            "@timestamp",
            "honeypot.session",
            "honeypot.eventid",
            "honeypot.input",
            "honeypot.command",
            "process.command_line",
            "honeypot.duration",
        ],
    ):
        src = hit.get("_source") or {}
        hp = src.get("honeypot") or {}
        sid = hp.get("session")
        if not sid:
            continue
        n += 1
        st = sessions.setdefault(
            sid, {"cmds": [], "auth": False, "dur": 0.0, "first": src.get("@timestamp")}
        )
        ev = str(hp.get("eventid") or "").lower()
        if ev in ("cowrie.command.input", "cowrie.command.failed"):
            cmd = (
                (src.get("process") or {}).get("command_line")
                or hp.get("input")
                or hp.get("command")
            )
            if isinstance(cmd, str):
                st["cmds"].append((str(src.get("@timestamp") or ""), cmd))
        elif ev == "cowrie.login.success":
            st["auth"] = True
        elif ev == "cowrie.session.closed":
            try:
                st["dur"] = float(hp.get("duration") or 0.0)
            except (TypeError, ValueError):
                pass
        if str(src.get("@timestamp") or "") < str(st["first"] or "~"):
            st["first"] = src.get("@timestamp")
    log(f"[event] {n} honeypot-v2 events, {len(sessions)} sessions")
    for sid, st in sessions.items():
        if st["cmds"]:
            st["cmds"].sort(key=lambda x: x[0])
            commands = [c for _, c in st["cmds"]]
            yield {
                "session_id": sid,
                "commands": commands,
                "command_count": len(commands),
                "auth_success": st["auth"],
                "duration_seconds": st["dur"],
                "first_seen": st["first"],
            }


def state_sessions(es) -> Iterator[dict]:
    for hit in es.scan(
        "llm-worker-state",
        {
            "bool": {
                "filter": [{"term": {"kind": "session_accumulator"}}, {"term": {"finalized": True}}]
            }
        },
        source=[
            "session_id",
            "commands",
            "command_count",
            "auth_success",
            "duration_seconds",
            "first_seen",
            "source_index",
        ],
    ):
        yield hit["_source"]


def edge_tags(commands: list[str], transcript, contracts) -> list[str]:
    """Edge cases worth having in the suite whatever their traffic share."""
    tags = []
    flags = contracts.deterministic_flags(transcript.text)
    if "prompt_injection_text" in flags:
        tags.append("injection-text")
    if "critical_credential_exfiltration_chain" in flags:
        tags.append("credential-exfil")
    if transcript.truncated or len(commands) > 120:
        tags.append("long")
    if len(commands) == 1:
        tags.append("single-command")
    if any(ord(ch) > 126 for ch in "".join(commands)[:4000]):
        tags.append("non-ascii")
    return tags


def build(
    es,
    out_path: Path,
    *,
    max_cases: int = 120,
    overrides_path: Path | None = None,
    max_content_chars: int = 12000,
    sources: list[str] | None = None,
    log=print,
) -> dict:
    """Dedupe every session (llm-worker's state, plus the whole honeypot-v2
    retention with sources=["honeypot-v2"]) by sanitised transcript, label,
    and keep a stratified subset with every edge-case class represented."""
    contracts = load_contracts()
    uniques: dict[str, dict] = {}
    seen = 0
    feeds = [state_sessions(es)]
    if sources and "honeypot-v2" in sources:
        feeds.append(honeypot_sessions(es, log))
    for feed in feeds:
        for src in feed:
            commands = [str(c or "") for c in src.get("commands") or []]
            if not commands:
                continue
            seen += 1
            transcript, count = contracts.sanitize_commands(commands, max_content_chars)
            sha = transcript.input_sha256
            entry = uniques.setdefault(
                sha,
                {
                    "id": sha[:16],
                    "input_sha256": sha,
                    "commands": commands,
                    "command_count": int(src.get("command_count") or count),
                    "auth_success": bool(src.get("auth_success")),
                    "duration_seconds": float(src.get("duration_seconds") or 0.0),
                    "first_seen": src.get("first_seen"),
                    "occurrences": 0,
                    "edge": edge_tags(commands, transcript, contracts),
                },
            )
            entry["occurrences"] += 1
    log(f"[event] {seen} sessions, {len(uniques)} unique transcripts")

    # What production (the current model) said about each transcript.
    reference: dict[str, dict] = defaultdict(lambda: {"intent": Counter(), "severity": Counter()})
    agg = es.search(
        "llm-analysis",
        {
            "size": 0,
            "query": {"term": {"doc_type": "session"}},
            "aggs": {
                "i": {
                    "terms": {"field": "input_sha256", "size": 5000},
                    "aggs": {
                        "intent": {"terms": {"field": "intent", "size": 10}},
                        "severity": {"terms": {"field": "severity", "size": 4}},
                        "model": {"terms": {"field": "model", "size": 3}},
                    },
                }
            },
        },
    )
    for b in agg.get("aggregations", {}).get("i", {}).get("buckets", []):
        ref = reference[b["key"]]
        ref["intent"].update({x["key"]: x["doc_count"] for x in b["intent"]["buckets"]})
        ref["severity"].update({x["key"]: x["doc_count"] for x in b["severity"]["buckets"]})
        ref["models"] = [x["key"] for x in b["model"]["buckets"]]

    overrides = (
        json.loads(overrides_path.read_text()) if overrides_path and overrides_path.exists() else {}
    )
    cases = []
    for sha, entry in uniques.items():
        transcript, _ = contracts.sanitize_commands(entry["commands"], max_content_chars)
        label = auto_label(
            entry["commands"],
            sorted({clean_ioc(i) for i in contracts.extract_iocs(transcript.text)}),
        )
        if "credential-exfil" in (entry.get("edge") or []):
            # production's own rule: credential access + encoding + outbound = critical
            label["severity_min"] = "critical"
            label["intent_accept"] = sorted(
                set(label["intent_accept"]) | {"data-theft", "credential-access"}
            )
        if entry["id"] in overrides:
            label.update(overrides[entry["id"]])
            label["rule"] = "reviewed"
        ref = reference.get(sha)
        entry["label"] = label
        entry["production_reference"] = (
            None
            if ref is None
            else {
                "intent": dict(ref["intent"]),
                "severity": dict(ref["severity"]),
                "models": ref.get("models", []),
            }
        )
        cases.append(entry)

    chosen = stratify(cases, max_cases)
    suite = {
        "suite": SUITE,
        "version": SUITE_VERSION,
        "built_from": {
            "sessions_seen": seen,
            "unique_transcripts": len(uniques),
            "contracts": contracts.session_contract_fingerprints(),
        },
        "cases": chosen,
    }
    out_path.write_text(json.dumps(suite, indent=1))
    log(
        f"[event] wrote {len(chosen)} cases to {out_path} "
        f"(rules: {dict(Counter(c['label']['rule'] for c in chosen))}, "
        f"edge: {dict(Counter(t for c in chosen for t in c.get('edge') or []))})"
    )
    return suite


_SHAPE_MASK = re.compile(
    r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b|\\x[0-9a-fA-F]{2}|\b[0-9a-f]{8,}\b|\d+"
)


def shape(case: dict) -> str:
    """The transcript with addresses, numbers and byte markers masked: two
    loader runs that differ only in their C2 have the same shape."""
    return hashlib.sha256(
        _SHAPE_MASK.sub("#", "\n".join(case["commands"])[:6000]).encode()
    ).hexdigest()[:12]


def stratify(cases: list[dict], max_cases: int) -> list[dict]:
    """Round-robin over classes (labelling rule plus edge tags), so every rare
    class and edge case is in; inside a class one transcript per shape first
    (most frequent first), so the common droppers do not crowd out variety."""
    by_class: dict[str, list[dict]] = defaultdict(list)
    for c in sorted(cases, key=lambda c: (-c["occurrences"], c["id"])):
        key = "+".join([c["label"]["rule"], *sorted(c.get("edge") or [])])
        by_class[key].append(c)
    queues = []
    for members in by_class.values():
        first, rest, shapes = [], [], set()
        for c in members:
            (rest if shape(c) in shapes else first).append(c)
            shapes.add(shape(c))
        queues.append(first + rest)
    queues.sort(key=len)
    chosen: list[dict] = []
    while len(chosen) < max_cases and any(queues):
        for q in queues:
            if q and len(chosen) < max_cases:
                chosen.append(q.pop(0))
    return sorted(chosen, key=lambda c: c["id"])


# -- run + score ----------------------------------------------------------
def messages_for(case: dict, contracts) -> list[dict]:
    transcript, _ = contracts.sanitize_commands(case["commands"], 12000)
    prompt = contracts.session_prompt(
        transcript, case["duration_seconds"], case["command_count"], case["auth_success"]
    )
    return [
        {"role": "system", "content": contracts.SYSTEM_PROMPT},
        {"role": "user", "content": prompt},
    ]


def request(case: dict, contracts) -> dict:
    return {
        "messages": messages_for(case, contracts),
        "format": contracts.SessionAnalysis.model_json_schema(),
        "options": dict(PRODUCTION_OPTIONS),
        "think": False,
    }


def score(case: dict, content: str, contracts) -> dict:
    label = case["label"]
    out: dict[str, Any] = {"schema_valid": False, "json_valid": False, "score": 0.0}
    text = re.sub(r"<think>.*?</think>", "", content or "", flags=re.DOTALL).strip()
    try:
        json.loads(text)
        out["json_valid"] = True
    except ValueError:
        return out
    try:
        ann = contracts.SessionAnalysis.model_validate_json(text)
    except Exception as exc:  # noqa: BLE001 - pydantic ValidationError and friends
        out["schema_error"] = type(exc).__name__
        return out
    out["schema_valid"] = True
    out["intent"], out["severity"] = ann.intent, ann.severity
    intent_ok = ann.intent in label["intent_accept"]
    lo, hi = severity_rank(label["severity_min"]), severity_rank(label["severity_max"])
    sev = severity_rank(ann.severity)
    severity_ok = lo <= sev <= hi
    # half credit one step off: "high" for a "critical" case is a smaller miss than "low"
    severity_score = (
        1.0 if severity_ok else (0.5 if min(abs(sev - lo), abs(sev - hi)) == 1 else 0.0)
    )
    required = set(label["mitre_required"])
    got_mitre = set(ann.mitre_attack)
    mitre_recall = (len(required & got_mitre) / len(required)) if required else 1.0
    # IDs production's post-processing has to strip because no command supports them
    evidence = "\n".join(case["commands"])
    ungrounded = sorted(
        i
        for i in got_mitre
        if i == "T1548.002"
        or (
            i == "T1563.001"
            and not re.search(r"(?i)SSH_AUTH_SOCK|tmux\s+attach|screen\s+-x", evidence)
        )
        or (i == "T1098.004" and not _KEYS.search(evidence))
        or (i == "T1098" and not _PASSWD.search(evidence))
    )
    mitre_score = max(0.0, mitre_recall - 0.5 * len(ungrounded))
    expected_iocs = {clean_ioc(i) for i in label["iocs_expected"]}
    got_iocs = {clean_ioc(i) for i in ann.iocs}
    # A bare host (or host:port) of an expected URL is a correct, if less
    # specific, indicator: it counts for precision, recall needs the URL.
    acceptable = expected_iocs | {h for u in expected_iocs for h in url_hosts(u)}
    tp_p = len(got_iocs & acceptable)
    ip = round(tp_p / len(got_iocs), 3) if got_iocs else (1.0 if not expected_iocs else 0.0)
    ir = round(len(got_iocs & expected_iocs) / len(expected_iocs), 3) if expected_iocs else 1.0
    if1 = round(2 * ip * ir / (ip + ir), 3) if ip + ir else 0.0
    out.update(
        {
            "intent_ok": intent_ok,
            "severity_ok": severity_ok,
            "severity_score": severity_score,
            "mitre_recall": round(mitre_recall, 3),
            "mitre_ungrounded": ungrounded,
            "ioc_precision": ip,
            "ioc_recall": ir,
            "ioc_f1": if1,
        }
    )
    out["score"] = round(
        0.35 * intent_ok + 0.25 * severity_score + 0.2 * mitre_score + 0.2 * if1, 4
    )
    return out


def summarize(results: list[dict]) -> dict:
    n = len(results)
    if not n:
        return {"cases": 0}
    s = [r["score"] for r in results]
    agg = lambda k: round(sum(1 for r in s if r.get(k)) / n, 3)  # noqa: E731
    return {
        "cases": n,
        "quality": round(100 * sum(x["score"].get("score", 0) for x in results) / n, 1),
        "json_valid": round(sum(1 for x in s if x.get("json_valid")) / n, 3),
        "schema_valid": agg("schema_valid"),
        "intent_acc": agg("intent_ok"),
        "severity_acc": agg("severity_ok"),
        "ioc_f1": round(sum(x.get("ioc_f1", 0) for x in s) / n, 3),
        "mitre_recall": round(sum(x.get("mitre_recall", 0) for x in s) / n, 3),
        "mitre_ungrounded": sum(len(x.get("mitre_ungrounded", [])) for x in s),
    }


def digest(case: dict) -> str:
    return hashlib.sha256(json.dumps(case["commands"]).encode()).hexdigest()[:12]
