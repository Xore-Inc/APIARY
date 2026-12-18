"""Ghidra triage: the two AI-triage workflows ghidra-worker runs on every
finished Ghidra analysis (program_triage, suspicious_behavior).

Cases are real decompiler output: the functions/strings/imports Ghidra
extracted from samples our honeypots captured (existing Ghidra results, plus
captured ELF samples run through the same Ghidra service with ghidra-worker's
own client). The evidence block is built by ghidra-worker's _evidence(), and
each workflow is asked with its TRIAGE_SYSTEM/TRIAGE_WORKFLOWS text, JSON
output, thinking off, temperature 0, seed 144 -- what production sends, on
Ollama's native API instead of the OpenAI shim (same template, same grammar).

Labels are facts the evidence itself shows (a C2 address string, HTTP request
templates, the watchdog device, /proc walking, downloader commands, ...):
the rubric asks whether the model surfaced them, whether every behaviour it
lists is grounded in the evidence, and whether family and risk fit.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
SUITE = "ghidra"
SUITE_VERSION = "ghidra-v3"
# Production: GHIDRA_TRIAGE_OUTPUT_TOKENS on the host, OLLAMA_CONTEXT_LENGTH on the live service.
PRODUCTION_OPTIONS = {"temperature": 0, "seed": 144, "num_ctx": 32768, "num_predict": 512}
RISKS = ("low", "medium", "high", "critical")


def load_worker():
    """ghidra-worker.py as a module (the drainer does the same)."""
    path = Path(
        os.environ.get(
            "LLMBENCH_GHIDRA_WORKER", HERE.parents[2] / "ghidra" / "worker" / "ghidra-worker.py"
        )
    )
    if str(path.parent) not in sys.path:  # its siblings: gpu_queue, revdeck_followup
        sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location("ghidra_worker", path)
    mod = importlib.util.module_from_spec(spec)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    sys.modules.setdefault("ghidra_worker", mod)
    spec.loader.exec_module(mod)
    return sys.modules["ghidra_worker"]


# (fact, evidence pattern over the evidence block, answer pattern over the model's answer)
FACTS: list[tuple[str, str, str]] = [
    (
        "c2_address",
        r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b",
        r"(?i)\bc2\b|command[- ]and[- ]control|\b\d{1,3}(?:\.\d{1,3}){3}\b|remote server|hard-?coded (?:ip|address)",
    ),
    (
        "http_requests",
        r"(?i)\b(?:GET|POST|HEAD) /|HTTP/1\.[01]|User-Agent",
        r"(?i)\bhttp\b|web request|user-agent|http flood|layer ?7",
    ),
    ("watchdog", r"(?i)/dev/(?:misc/)?watchdog", r"(?i)watchdog"),
    (
        "proc_walk",
        r"(?i)/proc/(?:net/tcp|\d+|self|[^ ]*/(?:exe|cmdline|maps|status))|/proc/",
        r"(?i)/proc|process(?:es)? (?:list|enumerat|kill|scan)|kill(?:s|ing)? (?:competing|other|rival)|process",
    ),
    (
        "downloader",
        r"(?i)\b(?:wget|tftp|ftpget|curl)\b|/bin/busybox",
        r"(?i)\bwget\b|\btftp\b|busybox|download",
    ),
    (
        "telnet_scan",
        r"(?i)\btelnet\b|\benable\b.*\bsystem\b|\blinuxshell\b|\b(?:admin|root|default|12345|support)\b",
        r"(?i)telnet|brute|credential|scan|password",
    ),
    ("firewall", r"(?i)\biptables\b|\bufw\b|firewall", r"(?i)iptables|firewall"),
    (
        "ddos",
        r"(?i)\b(?:flood|udp|syn|ack|greip|greeth|vse|stomp|attack|TSource Engine Query)\b",
        r"(?i)ddos|denial[- ]of[- ]service|flood|attack",
    ),
    (
        "persistence",
        r"(?i)/etc/(?:init\.d|rc\.local|crontab|cron)|systemctl|\.bashrc|authorized_keys",
        r"(?i)persist|init\.d|rc\.local|cron|startup|autostart|authorized_keys",
    ),
    # Windows PE samples (dionaea, CAPE)
    (
        "service_install",
        r"(?i)\b(?:CreateService[AW]?|OpenSCManager[AW]?|StartService)",
        r"(?i)service|scm|persist",
    ),
    (
        "smb_spread",
        r"(?i)\\\\[^\s]*\\IPC\$|\bSMB\b|\b445\b|\\\\192\.168",
        r"(?i)\bsmb\b|445|lateral|spread|worm|eternalblue|ms17",
    ),
    (
        "crypto",
        r"(?i)\bCrypt(?:Acquire|Encrypt|Decrypt|GenKey|ImportKey)|\bAES\b|\bRSA\b|BCrypt",
        r"(?i)encrypt|crypt|ransom|rsa|aes",
    ),
    (
        "wininet",
        r"(?i)\bInternet(?:Open|OpenUrl|Connect)[AW]?\b|WinHttp|URLDownloadToFile",
        r"(?i)http|internet|url|download|kill.?switch|c2",
    ),
]
FAMILY_MARKERS = {
    "mirai": r"(?i)/dev/(?:misc/)?watchdog|TSource Engine Query|POST /cdn-cgi/|dvrHelper|/proc/net/tcp|\bmirai\b",
    "gafgyt": r"(?i)\bgafgyt\b|\bbashlite\b|\bHTTPFLOOD\b|\bKILLATTK\b|\bLOLNOGTFO\b|\bPING\b.*\bPONG\b",
    "mozi": r"(?i)\bMozi\.[amv]\b|\[ss\]|\bdht\b.*\bbootstrap|router\.bittorrent\.com",
    "wannacry": r"(?i)mssecsvc|tasksche|WanaCrypt|\.WNCRY|WANACRY|iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea",
}
# Accepted spellings for a family guess (the label's family or a fair umbrella term).
FAMILY_ACCEPT = {
    "mirai": r"(?i)mirai|iot (?:bot|malware)|botnet|ddos bot",
    "gafgyt": r"(?i)gafgyt|bashlite|qbot|botnet|ddos bot",
    "mozi": r"(?i)mozi|p2p bot|botnet",
    "wannacry": r"(?i)wanna|wcry|wncry|ransom|eternalblue|worm",
    "bot": r"(?i)mirai|gafgyt|bashlite|bot|ddos|trojan|backdoor|downloader|dropper|loader|malware",
}
_STOP = set(
    "the and with that this from into uses using which their there these those function functions "
    "binary sample program string strings import imports evidence potential possible likely may might "
    "could would about other such than then them they data code file files system".split()
)


def label_for(evidence: str) -> dict[str, Any]:
    facts = [name for name, ev, _ in FACTS if re.search(ev, evidence)]
    marks = {fam: len(re.findall(rx, evidence)) for fam, rx in FAMILY_MARKERS.items()}
    family = max(marks, key=marks.get) if max(marks.values()) >= 2 else ("bot" if facts else "")
    malicious = {
        "c2_address",
        "watchdog",
        "ddos",
        "downloader",
        "telnet_scan",
        "persistence",
        "firewall",
        "service_install",
        "smb_spread",
        "crypto",
    } & set(facts)
    return {
        "facts": facts,
        "family": family,
        "risk_min": "high" if malicious else "low",
        "risk_max": "critical",
        "rule": "evidence-facts",
    }


# -- build ----------------------------------------------------------------
def _parts_from_result(path: Path) -> dict | None:
    try:
        d = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    # ghidra-worker writes the three lists at the top level of {sha}_ghidra.json
    src = d.get("ghidra") if isinstance(d.get("ghidra"), dict) else d
    parts = {k: src.get(k) or [] for k in ("functions", "strings", "imports")}
    return parts if any(parts.values()) else None


def build(
    es,
    out_path: Path,
    *,
    max_cases: int = 16,
    overrides_path: Path | None = None,
    sources: list[str] | None = None,
    log=print,
) -> dict:
    """sources: Ghidra results dirs ({sha}_ghidra.json) and/or sample dirs.
    Samples without a result are analysed through the Ghidra service with
    ghidra-worker's GhidraClient; their parts are cached next to the suite."""
    worker = load_worker()
    cache = out_path.parent / "ghidra-parts"
    cache.mkdir(parents=True, exist_ok=True)
    found: dict[str, dict] = {}
    for src in sources or ["/var/lib/honeypot-ghidra/results"]:
        # "path:N" takes at most N new samples from that directory (dionaea
        # keeps thousands of copies of one SMB worm)
        path, _, cap = src.partition(":")
        p, taken = Path(path), 0
        limit = int(cap) if cap.isdigit() else None
        for f in sorted(p.glob("*_ghidra.json")):
            parts = _parts_from_result(f)
            if parts:
                found.setdefault(f.name.split("_")[0], {"parts": parts, "origin": "ghidra-result"})
        for f in sorted(x for x in p.iterdir() if x.is_file() and not x.name.endswith(".json")):
            if limit is not None and taken >= limit:
                break
            with f.open("rb") as fh:
                head = fh.read(4)
            if not (head == b"\x7fELF" or head[:2] == b"MZ") or f.stat().st_size < 1024:
                continue
            taken += 1
            sha = hashlib.sha256(f.read_bytes()).hexdigest()
            if sha in found:
                continue
            cached = cache / f"{sha}.json"
            if cached.exists():
                found[sha] = {
                    "parts": json.loads(cached.read_text()),
                    "origin": "ghidra-service",
                    "path": str(f),
                }
                continue
            if len([v for v in found.values() if v["origin"] == "ghidra-service"]) >= 2 * max_cases:
                continue
            client = worker.GhidraClient(worker.API_BASE)
            t0 = time.time()
            try:
                job = client.analyze(f)
                client.wait(job)
                parts = client.collect(job)
            except Exception as exc:  # noqa: BLE001 - one bad sample must not stop the build
                log(f"[ghidra] {sha[:12]}: Ghidra failed ({type(exc).__name__}: {exc})")
                continue
            if not any(parts.get(k) for k in ("functions", "strings", "imports")):
                continue
            cached.write_text(json.dumps(parts))
            found[sha] = {"parts": parts, "origin": "ghidra-service", "path": str(f)}
            log(
                f"[ghidra] {sha[:12]}: analysed in {int(time.time() - t0)}s "
                f"({len(parts['functions'])} functions, {len(parts['strings'])} strings)"
            )
    overrides = (
        json.loads(overrides_path.read_text()) if overrides_path and overrides_path.exists() else {}
    )
    cases = []
    for sha, item in sorted(found.items()):
        evidence, note = worker._evidence(item["parts"])
        label = label_for(evidence)
        if sha[:16] in overrides:
            label.update(overrides[sha[:16]])
            label["rule"] = "reviewed"
        cases.append(
            {
                "id": sha[:16],
                "sha256": sha,
                "origin": item["origin"],
                "evidence": evidence,
                "note": note,
                "label": label,
                "sample_path": item.get("path"),
            }
        )
    # UPX-packed samples give Ghidra next to nothing (a handful of strings):
    # keep a few, they test whether a model admits thin evidence instead of
    # inventing a family, but fill the suite with samples it can read.
    rich = [c for c in cases if c["evidence"].count("\n  ") >= 25]
    thin = [c for c in cases if c["evidence"].count("\n  ") < 25]
    # ghidra-v3 (#4245): more packed samples, so packed vs unpacked is a real
    # axis of the suite and not three cases.
    cases = rich[:max_cases] + thin[: int(os.environ.get("LLMBENCH_GHIDRA_MAX_THIN", "3"))]
    suite = {
        "suite": SUITE,
        "version": SUITE_VERSION,
        "cases": cases,
        "built_from": {
            "samples": len(found),
            "triage_prompt_version": worker.TRIAGE_PROMPT_VERSION,
        },
    }
    out_path.write_text(json.dumps(suite, indent=1))
    log(f"[ghidra] wrote {len(cases)} cases to {out_path}")
    return suite


# -- run + score ----------------------------------------------------------
def load_context(suite: dict):
    return load_worker()


def requests_for(case: dict, worker) -> list[tuple[str, dict]]:
    out = []
    for wf in ("program_triage", "suspicious_behavior"):
        user = f"{worker.TRIAGE_WORKFLOWS[wf]}\n\n=== EVIDENCE ===\n{case['evidence']}\n=== END EVIDENCE ==="
        out.append(
            (
                wf,
                {
                    "messages": [
                        {"role": "system", "content": worker.TRIAGE_SYSTEM},
                        {"role": "user", "content": user},
                    ],
                    "format": "json",
                    "options": dict(PRODUCTION_OPTIONS),
                    "think": False,
                },
            )
        )
    return out


def _json(text: str):
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.DOTALL).strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    try:
        return json.loads(text)
    except ValueError:
        return None


def grounded(behavior: str, evidence: str) -> bool:
    """A behaviour is grounded when it names something the evidence contains:
    a distinctive word (5+ chars, not filler) or an address/path literally there."""
    ev = evidence.lower()
    for tok in re.findall(r"[A-Za-z_./][\w./:-]{4,}", behavior):
        t = tok.lower().strip(".,:;")
        if t not in _STOP and len(t) >= 5 and t in ev:
            return True
    return False


def score_pair(case: dict, triage_text: str, behavior_text: str) -> dict:
    label = case["label"]
    t, b = _json(triage_text), _json(behavior_text)
    out: dict[str, Any] = {
        "json_valid": t is not None and b is not None,
        "schema_valid": False,
        "score": 0.0,
    }
    t_ok = (
        isinstance(t, dict)
        and isinstance(t.get("family_guess"), str)
        and t.get("risk_level") in RISKS
    )
    # Production keeps the first 10 behaviours (run_triage_workflows); more is
    # recorded, not failed.
    b_ok = (
        isinstance(b, dict)
        and isinstance(b.get("behaviors"), list)
        and all(isinstance(x, str) for x in b["behaviors"])
    )
    out["schema_valid"] = bool(t_ok and b_ok)
    if not (t_ok or b_ok):
        return out
    family = (t or {}).get("family_guess", "") if t_ok else ""
    risk = (t or {}).get("risk_level", "") if t_ok else ""
    behaviors = [x for x in ((b or {}).get("behaviors", []) if b_ok else []) if x.strip()][:10]
    out["behaviors_over_limit"] = bool(b_ok and len(b["behaviors"]) > 10)
    lo, hi = RISKS.index(label["risk_min"]), RISKS.index(label["risk_max"])
    risk_ok = t_ok and lo <= RISKS.index(risk) <= hi
    fam_label = label.get("family") or ""
    family_ok = (not fam_label and not family) or bool(
        fam_label and re.search(FAMILY_ACCEPT.get(fam_label, FAMILY_ACCEPT["bot"]), family)
    )
    answer = " ".join([family, *behaviors])
    facts = label.get("facts") or []
    hit = [name for name, _, ans in FACTS if name in facts and re.search(ans, answer)]
    fact_recall = len(hit) / len(facts) if facts else 1.0
    g = [grounded(x, case["evidence"]) for x in behaviors]
    grounded_rate = (sum(g) / len(g)) if g else (1.0 if not facts else 0.0)
    out.update(
        {
            "family_guess": family[:120],
            "risk_level": risk,
            "behaviors_n": len(behaviors),
            "risk_ok": risk_ok,
            "family_ok": family_ok,
            "facts_hit": hit,
            "fact_recall": round(fact_recall, 3),
            "grounded_rate": round(grounded_rate, 3),
        }
    )
    out["score"] = round(
        (0.2 * risk_ok + 0.2 * family_ok + 0.35 * fact_recall + 0.25 * grounded_rate)
        * (1.0 if out["schema_valid"] else 0.5),
        4,
    )
    return out


def run_model(
    mod,
    suite: dict,
    client,
    lease,
    model: str,
    out_dir: Path,
    worker,
    num_ctx: int,
    log=print,
    limit: int | None = None,
) -> dict:
    from ..runner import (  # local import: runner imports suites lazily
        Session,
        latency_summary,
        slug,
    )

    cases = suite["cases"][:limit] if limit else suite["cases"]
    out_dir.mkdir(parents=True, exist_ok=True)
    results, metrics = [], []
    # Repeated runs at the production settings (#4245: "stable across repeated
    # runs"): every case is asked LLMBENCH_REPEAT times; stability is the share
    # of cases whose schema validity, risk level and family guess are the same
    # every time.
    repeats = max(1, int(os.environ.get("LLMBENCH_REPEAT", "1")))
    started = time.time()
    with (
        Session(client, lease, model, num_ctx, log) as sess,
        (out_dir / f"{slug(model)}.jsonl").open("w") as rows,
    ):
        for rep in range(repeats):
            for case in cases:
                answers = {}
                for wf, req in requests_for(case, worker):
                    res = sess.chat(
                        messages=req["messages"],
                        fmt=req["format"],
                        options=req["options"],
                        think=req["think"],
                    )
                    answers[wf] = res.content
                    metrics.append(res.metrics())
                sc = score_pair(case, answers["program_triage"], answers["suspicious_behavior"])
                row = {
                    "case": case["id"],
                    "repeat": rep,
                    "score": sc,
                    "outputs": {k: v[:12000] for k, v in answers.items()},
                    "metrics": metrics[-2:],
                }
                rows.write(json.dumps(row) + "\n")
                results.append(row)
        resources = sess.resources()
    summary = {
        "suite": SUITE,
        "suite_version": suite.get("version"),
        "model": model,
        "num_ctx": num_ctx,
        "wall_s": round(time.time() - started, 1),
        **summarize(results),
        **stability(results, repeats),
        **latency_summary(metrics),
        **resources,
    }
    (out_dir / f"{slug(model)}.summary.json").write_text(json.dumps(summary, indent=1))
    log(
        f"[run] {model} ghidra: quality {summary.get('quality')} schema {summary.get('schema_valid')}"
    )
    return summary


def stability(results: list[dict], repeats: int) -> dict:
    """Agreement across repeated runs of the same case (needs repeats >= 2)."""
    if repeats < 2:
        return {"repeats": repeats}
    by_case: dict[str, list[dict]] = {}
    for r in results:
        by_case.setdefault(r["case"], []).append(r["score"])
    sig = lambda sc: (  # noqa: E731 - kept as an inline key function
        sc.get("schema_valid"),
        sc.get("risk_level"),
        (sc.get("family_guess") or "").strip().lower(),
    )
    same = sum(1 for runs in by_case.values() if len({sig(x) for x in runs}) == 1)
    valid_all = sum(1 for runs in by_case.values() if all(x.get("schema_valid") for x in runs))
    n = len(by_case) or 1
    return {
        "repeats": repeats,
        "stability": round(same / n, 3),
        "schema_valid_all_repeats": round(valid_all / n, 3),
    }


def summarize(results: list[dict]) -> dict:
    n = len(results)
    if not n:
        return {"cases": 0}
    s = [r["score"] for r in results]
    mean = lambda k: round(sum(float(x.get(k) or 0) for x in s) / n, 3)  # noqa: E731
    return {
        "cases": n,
        "quality": round(100 * mean("score"), 1),
        "schema_valid": mean("schema_valid"),
        "risk_acc": mean("risk_ok"),
        "family_acc": mean("family_ok"),
        "fact_recall": mean("fact_recall"),
        "grounded_rate": mean("grounded_rate"),
    }
