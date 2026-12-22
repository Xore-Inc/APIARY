"""Rev·Deck agentic runs: triage turn, automatic next steps (#4173), verdict.

A case is a real sample already analysed by our Rev·Deck service. The
benchmark plays the agent loop itself against the benchmark Ollama, with
Rev·Deck's own production system prompt and tool schemas, and executes every
tool call through Rev·Deck's own validator and dispatcher (a small bridge run
inside the ghidra-revdeck container, read-only tools only), so a call that
Rev·Deck would reject is rejected here too and every tool result is the real
one. The follow-up phase reuses the worker's revdeck_followup module: the
same next_steps parser, follow-up messages, synthesis message and budget
(4 turns incl. the verdict, 40k estimated tokens).

Scored: tool-call validity, how many of its own recommended steps the model
actually ran when asked to, whether it reached the verdict within the
budget, and the verdict itself (evidence facts it states, and whether its
[function:0x..]/[string:0x..]/[import:..] citations point at evidence a tool
returned in this run).
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .ghidra import FACTS

HERE = Path(__file__).resolve().parent
SUITE = "revdeck"
SUITE_VERSION = "revdeck-v3"
# Rev·Deck talks to the live Ollama's OpenAI endpoint, whose server default
# context is OLLAMA_CONTEXT_LENGTH=32768; think is left to the model.
# 64k: the phase-1 runs showed 32k overflowing on the candidates' first turn.
PRODUCTION_OPTIONS = {"temperature": 0.2, "seed": 144, "num_ctx": 65536, "num_predict": 4096}
MAX_TOOL_ROUNDS_FIRST = 12  # Rev·Deck's _DEFAULT_MAX_AUTONOMOUS_STEPS
REVDECK_SERVICE = "ghidra_revdeck"


def revdeck_container() -> str:
    """The running Rev·Deck task (#5007), or LLMBENCH_REVDECK_CONTAINER."""
    if name := os.environ.get("LLMBENCH_REVDECK_CONTAINER"):
        return name
    names = subprocess.run(
        [
            "docker",
            "ps",
            "--filter",
            f"label=com.docker.swarm.service.name={REVDECK_SERVICE}",
            "--filter",
            "status=running",
            "--format",
            "{{.Names}}",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    if len(names) != 1:
        raise RuntimeError(f"expected one running {REVDECK_SERVICE} task, found {names or 'none'}")
    return names[0]


# Fixed regression cases (#4338 part C): always in the suite, whatever
# max_cases is, and scored pass/fail on top of the usual score. The WannaCry
# sample was classified by Rev·Deck as a game executable; it passes only when
# the verdict calls it ransomware or a worm AND states every key piece of
# evidence below.
_SMB = r"(?:\bsmb\b|\b445\b|IPC\$)"
_SPREAD = r"(?:propagat|spread|lateral|worm|exploit|scan)"
REGRESSION_CASES: list[dict[str, Any]] = [
    {
        "id": "wannacry-ca076102",
        "sha256": "ca076102fad87da50fd422d479fd2c8f0ed5ec8466b6d4282a36c99b236b7354",
        "label": {
            "facts": ["smb_spread", "crypto", "wininet"],
            "family": "wannacry",
            "rule": "regression #4338",
        },
        "regression": {
            "issue": "#4338",
            "verdict": r"(?i)ransom|wanna\s*cry|\bwcry\b|\bwncry\b|\bworm\b",
            "evidence": {
                "kill_switch": r"(?i)kill[- ]?switch|iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea",
                "smb_ms17_010": rf"(?i)ms17-?010|eternal\s*blue|{_SMB}[^\n]{{0,160}}{_SPREAD}|{_SPREAD}[^\n]{{0,160}}{_SMB}",
                "encryption": r"(?i)encrypt|crypt(?:acquirecontext|genkey|importkey|encrypt)|\baes\b|\brsa\b",
                "ransom_note": r"(?i)ransom[- ]?note|@please_read_me@|r\.wnry|@wanadecryptor@|\.wncry|bitcoin|ransom (?:message|demand|payment)",
            },
        },
    }
]
REGRESSION_SAMPLE_DIRS = ("/var/lib/honeypot-sandbox/inbox/samples",)


RESULTS_DIR = Path(os.environ.get("LLMBENCH_GHIDRA_RESULTS", "/var/lib/honeypot-ghidra/results"))


def attach_profiles(suite: dict, results_dir: Path = RESULTS_DIR, log=print) -> dict:
    """revdeck-v3 (#4338 part C): every case gets the request block production
    sends -- the Rev·Deck profile chosen from the sample's Ghidra result (YARA,
    imports, strings, embedded payload digest) by the worker's own
    revdeck_profiles module -- so the suite measures what the worker asks."""
    from .ghidra import load_worker

    load_worker()  # puts the worker directory (revdeck_profiles.py) on sys.path
    import revdeck_profiles as rdp  # noqa: PLC0415

    for case in suite.get("cases", []):
        try:
            result = json.loads((results_dir / f"{case['sha256']}_ghidra.json").read_text())
        except (OSError, ValueError):
            result = {}
        profile = rdp.select(result, rdp.override_for(results_dir, case["sha256"]))
        case["profile"] = {k: profile.get(k) for k in ("id", "title", "auto", "reasons")}
        case["profile_message"] = rdp.message(profile, result)
        case["embedded_children"] = len(((result.get("embedded") or {}).get("children")) or [])
        log(
            f"[revdeck] {case['id']}: profile {profile['id']}, {case['embedded_children']} embedded payload(s)"
        )
    return suite


def regression_verdict(case: dict, verdict: str) -> dict | None:
    """Pass/fail of a fixed regression case (#4338), or None for a normal case."""
    reg = case.get("regression")
    if not reg:
        return None
    evidence = {name: bool(re.search(pat, verdict or "")) for name, pat in reg["evidence"].items()}
    verdict_ok = bool(re.search(reg["verdict"], verdict or ""))
    return {
        "verdict_ok": verdict_ok,
        "evidence": evidence,
        "passed": verdict_ok and all(evidence.values()),
    }


# The bridge proper: validate + dispatch exactly like GhidraAssistant._execute_tool.
BRIDGE = r"""
import json, os, sys, tempfile
sys.path.insert(0, "/app/webui")
os.chdir("/app/webui")
from config import Config
from ghidra_assistant import GhidraAssistant
a = GhidraAssistant(config=Config.from_env(), chats_dir=tempfile.mkdtemp())
for line in sys.stdin:
    req = json.loads(line)
    try:
        result, ok, spec = a._execute_tool(req["name"], req.get("arguments") or "", req["job_id"])
        text = result if isinstance(result, str) else json.dumps(result, default=str)
        limit = min(getattr(spec, "max_result_chars", 20000) or 20000, a.max_tool_result_chars)
        out = {"ok": bool(ok), "text": text[:limit], "truncated": len(text) > limit}
    except Exception as exc:
        out = {"ok": False, "text": json.dumps({"error": f"bridge: {type(exc).__name__}: {exc}"})}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"""


def load_rdf():
    path = (
        Path(
            os.environ.get(
                "LLMBENCH_GHIDRA_WORKER", HERE.parents[2] / "ghidra" / "worker" / "ghidra-worker.py"
            )
        ).parent
        / "revdeck_followup.py"
    )
    spec = importlib.util.spec_from_file_location("revdeck_followup", path)
    mod = importlib.util.module_from_spec(spec)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    sys.modules.setdefault("revdeck_followup", mod)
    spec.loader.exec_module(mod)
    return sys.modules["revdeck_followup"]


class ToolBridge:
    """Rev·Deck's own tool validator and dispatcher, as a long-lived process
    inside the ghidra-revdeck container (stdin/stdout JSON lines)."""

    def __init__(self, container: str | None = None, command: list[str] | None = None):
        self.proc = subprocess.Popen(
            command
            or [
                "docker",
                "exec",
                "-i",
                "-w",
                "/app/webui",
                container or revdeck_container(),
                "python3",
                "-u",
                "-c",
                BRIDGE,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )

    def call(self, name: str, arguments: Any, job_id: str) -> dict:
        args = arguments if isinstance(arguments, str) else json.dumps(arguments or {})
        if not (self.proc.stdin and self.proc.stdout):
            raise RuntimeError("Rev·Deck tool bridge has no pipes")
        self.proc.stdin.write(
            json.dumps({"name": name, "arguments": args, "job_id": job_id}) + "\n"
        )
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        return json.loads(line) if line else {"ok": False, "text": '{"error": "bridge closed"}'}

    def close(self):
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.wait(timeout=10)
        except Exception:  # noqa: BLE001
            self.proc.kill()


# -- build ----------------------------------------------------------------
def build(
    es,
    out_path: Path,
    *,
    max_cases: int = 8,
    overrides_path: Path | None = None,
    sources: list[str] | None = None,
    log=print,
) -> dict:
    """sources: [revdeck results dir, ghidra suite file, sample dir]. Cases are the Rev·Deck
    jobs of samples that are also in the Ghidra suite (so facts are labelled);
    the system prompt and tool schemas are snapshotted from production."""
    srcs = sources or ["/var/lib/honeypot-revdeck/results", str(out_path.parent / "ghidra-v2.json")]
    results_dir, ghidra_suite = Path(srcs[0]), Path(srcs[1])
    ghidra_cases = (
        {c["sha256"]: c for c in json.loads(ghidra_suite.read_text())["cases"]}
        if ghidra_suite.exists()
        else {}
    )
    system_prompt, cases = None, []
    for f in sorted(results_dir.glob("*_revdeck.json")):
        d = json.loads(f.read_text())
        rd = d.get("revdeck") or {}
        sha = d.get("sha256") or f.name.split("_")[0]
        job = (rd.get("session") or {}).get("job_id")
        sp = (rd.get("transcript") or {}).get("system_prompt")
        if sp:
            system_prompt = sp
        if not job:
            continue
        g = ghidra_cases.get(sha)
        label = g["label"] if g else {"facts": [], "family": "", "rule": "no-ghidra-evidence"}
        cases.append(
            {
                "id": sha[:16],
                "sha256": sha,
                "job_id": job,
                "label": label,
                "production": {
                    "steps": rd.get("steps"),
                    "tool_calls": rd.get("tool_calls"),
                    "followups": (rd.get("followups") or {}).get("stop_reason"),
                },
            }
        )
    # Fixed regression cases first (#4338): reuse a Rev·Deck job when one
    # exists, otherwise upload the sample (analysis only, no chat).
    regression = []
    for rc in REGRESSION_CASES:
        found = next((c for c in cases if c["sha256"] == rc["sha256"]), None)
        if found:
            cases.remove(found)
            regression.append(
                {**found, "id": rc["id"], "label": rc["label"], "regression": rc["regression"]}
            )
            continue
        sample = next(
            (
                Path(d) / rc["sha256"]
                for d in [*srcs[2:], *REGRESSION_SAMPLE_DIRS]
                if (Path(d) / rc["sha256"]).is_file()
            ),
            None,
        )
        if sample is None:
            log(f"[revdeck] regression {rc['id']}: sample not on this host, case left out")
            continue
        from .ghidra import load_worker

        worker = load_worker()
        job = worker._revdeck_upload(sample)
        if job and worker._revdeck_wait(job):
            regression.append(
                {
                    "id": rc["id"],
                    "sha256": rc["sha256"],
                    "job_id": job,
                    "label": rc["label"],
                    "regression": rc["regression"],
                    "production": None,
                }
            )
            log(f"[revdeck] regression {rc['id']}: analysed by Rev·Deck as job {job}")
        else:
            log(f"[revdeck] regression {rc['id']}: Rev·Deck upload/analysis failed")
    # Samples of the Ghidra suite that Rev·Deck has not analysed yet: upload
    # them (analysis only, no chat) with ghidra-worker's own client calls.
    if len(srcs) > 2 and len(cases) < max_cases:
        import hashlib

        from .ghidra import load_worker

        worker = load_worker()
        have = {c["sha256"] for c in cases}
        samples = {
            sha: Path(g["sample_path"]) for sha, g in ghidra_cases.items() if g.get("sample_path")
        }
        for f in Path(srcs[2]).iterdir():
            if f.is_file() and f.stat().st_size > 1024 and f.read_bytes()[:4] == b"\x7fELF":
                samples.setdefault(hashlib.sha256(f.read_bytes()).hexdigest(), f)
        for sha, g in ghidra_cases.items():
            if len(cases) >= max_cases:
                break
            if sha in have or sha not in samples or not g["label"].get("facts"):
                continue
            job = worker._revdeck_upload(samples[sha])
            if job and worker._revdeck_wait(job):
                cases.append(
                    {
                        "id": sha[:16],
                        "sha256": sha,
                        "job_id": job,
                        "label": g["label"],
                        "production": None,
                    }
                )
                log(f"[revdeck] {sha[:12]}: analysed by Rev·Deck as job {job}")
            else:
                log(f"[revdeck] {sha[:12]}: Rev·Deck upload/analysis failed")
    tools = json.loads(
        subprocess.run(
            [
                "docker",
                "exec",
                "-w",
                "/app/webui",
                revdeck_container(),
                "python3",
                "-c",
                "import json, tools; print(json.dumps([s.openai_schema() for s in tools.REGISTRY.values()]))",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        .stdout.strip()
        .splitlines()[-1]
    )
    suite = {
        "suite": SUITE,
        "version": SUITE_VERSION,
        "system_prompt": system_prompt,
        "tools": tools,
        "cases": regression + cases[:max_cases],
    }
    attach_profiles(suite, log=log)
    out_path.write_text(json.dumps(suite, indent=1))
    log(
        f"[revdeck] wrote {len(suite['cases'])} cases, {len(tools)} tools, system prompt "
        f"{len(system_prompt or '')} chars to {out_path}"
    )
    return suite


# -- agent loop -----------------------------------------------------------
def load_context(suite: dict):
    return {"rdf": load_rdf(), "bridge": None}


def _fn_norm(value: str | None) -> str:
    v = (value or "").strip().lower()
    if re.fullmatch(r"(0x)?[0-9a-f]+", v):
        return hex(int(v, 16))
    return v


def _tool_calls(res) -> list[dict]:
    calls = []
    for c in res.tool_calls:
        fn = c.get("function") or {}
        args = fn.get("arguments")
        calls.append(
            {
                "name": fn.get("name") or "",
                "arguments": args if isinstance(args, (dict, str)) else {},
            }
        )
    return calls


def agent_turn(
    sess,
    messages: list[dict],
    tools: list[dict],
    bridge,
    job_id: str,
    max_rounds: int,
    record: dict,
    allow_tools: bool = True,
) -> str:
    """One user turn: let the model call tools until it answers in prose."""
    for _ in range(max_rounds + 1):
        res = sess.chat(
            messages=messages,
            tools=tools if allow_tools else None,
            options=dict(PRODUCTION_OPTIONS),
        )
        record["metrics"].append(res.metrics())
        calls = _tool_calls(res) if allow_tools else []
        if not calls:
            messages.append({"role": "assistant", "content": res.content})
            return res.content
        messages.append(
            {
                "role": "assistant",
                "content": res.content,
                "tool_calls": [
                    {"function": {"name": c["name"], "arguments": c["arguments"]}} for c in calls
                ],
            }
        )
        for c in calls:
            out = bridge.call(c["name"], c["arguments"], job_id)
            record["calls"].append(
                {
                    "name": c["name"],
                    "arguments": c["arguments"],
                    "ok": out.get("ok"),
                    "turn": record["turn"],
                }
            )
            if out.get("ok"):
                record["evidence"].append(out.get("text", ""))
            messages.append(
                {"role": "tool", "tool_name": c["name"], "content": out.get("text", "")}
            )
    # Tool-round budget used up: like Rev·Deck, ask once more without tools
    # so the turn still ends in an answer (and its next_steps block).
    record["round_cap_hit"] = record.get("round_cap_hit", 0) + 1
    res = sess.chat(messages=messages, options=dict(PRODUCTION_OPTIONS))
    record["metrics"].append(res.metrics())
    messages.append({"role": "assistant", "content": res.content})
    return res.content


_CITE = re.compile(r"\[(function|string):(0x[0-9a-fA-F]+)\]|\[import:([^\]\s]+)\]")


def citation_check(verdict: str, evidence: str) -> tuple[int, int]:
    ev = evidence.lower()
    total = valid = 0
    for _kind, addr, imp in _CITE.findall(verdict or ""):
        total += 1
        if imp:
            valid += imp.lower() in ev
        else:
            a = addr.lower()
            short = hex(int(a, 16))
            valid += (a in ev) or (short in ev) or (f"0x{int(a, 16):08x}" in ev)
    return total, valid


def run_case(sess, case: dict, suite: dict, ctx: dict) -> dict:
    rdf, bridge = ctx["rdf"], ctx["bridge"]
    budget = rdf.Budget.from_env().as_dict()
    tools = suite["tools"]
    first_user = f"[Job ID: {case['job_id']}] Run the standard automated triage workflow for this job and summarize the program.\n\n{rdf.NEXT_STEPS_PROTOCOL}"
    if case.get("profile_message"):
        # revdeck-v3: the profile block (and embedded payload digest) production sends first
        first_user = (
            f"[Job ID: {case['job_id']}] {case['profile_message']}\n\n"
            + first_user.split("] ", 1)[1]
        )
    messages = [
        {"role": "system", "content": suite["system_prompt"]},
        {"role": "user", "content": first_user},
    ]
    rec: dict[str, Any] = {"metrics": [], "calls": [], "evidence": [], "turn": 0, "steps": []}
    t0 = time.monotonic()
    answer = agent_turn(sess, messages, tools, bridge, case["job_id"], MAX_TOOL_ROUNDS_FIRST, rec)
    _, steps, rejected, source = rdf.parse_next_steps(answer)
    rec.update(next_steps_source=source, steps_recommended=len(steps), steps_rejected=len(rejected))
    used_turns, used_tokens, followed = 0, 0, 0
    pending = list(steps)
    stop = "no steps recommended" if not steps else ""
    while pending and used_turns < budget["turns"] - 1 and used_tokens < budget["tokens_estimated"]:
        step = pending.pop(0)
        used_turns += 1
        rec["turn"] = used_turns
        msg = rdf.followup_message(step, used_turns)
        messages.append({"role": "user", "content": msg})
        before = len(rec["calls"])
        reply = agent_turn(
            sess, messages, tools, bridge, case["job_id"], budget["step_budget"], rec
        )
        mine = rec["calls"][before:]
        want_fn = _fn_norm(step.get("function"))
        ran = any(
            c["name"] == step["tool"]
            and c["ok"]
            and (
                not want_fn
                or want_fn in _fn_norm(json.dumps(c["arguments"]))
                or want_fn in json.dumps(c["arguments"]).lower()
            )
            for c in mine
        )
        followed += ran
        rec["steps"].append({"tool": step["tool"], "function": step.get("function"), "ran": ran})
        used_tokens += rdf.estimate_tokens(msg, reply, *[json.dumps(c["arguments"]) for c in mine])
        _, more, _, _ = rdf.parse_next_steps(reply)
        seen = {rdf.step_key(s) for s in steps}
        pending += [s for s in more if rdf.step_key(s) not in seen]
    if pending and not stop:
        stop = (
            "budget"
            if (used_turns >= budget["turns"] - 1 or used_tokens >= budget["tokens_estimated"])
            else ""
        )
    verdict = answer
    reached = False
    if used_turns < budget["turns"] and (rec["steps"] or not steps):
        rec["turn"] = used_turns + 1
        messages.append({"role": "user", "content": rdf.SYNTHESIS_MESSAGE})
        verdict = (
            agent_turn(sess, messages, tools, bridge, case["job_id"], 0, rec, allow_tools=False)
            or answer
        )
        reached = bool(verdict.strip())
        used_turns += 1
    rec.update(
        turns_used=used_turns,
        tokens_estimated=used_tokens,
        stop=stop or "done",
        reached_verdict=reached,
        steps_followed=followed,
        wall_s=round(time.monotonic() - t0, 1),
        context_est_tokens=rdf.estimate_tokens(*[str(m.get("content") or "") for m in messages]),
    )
    rec["verdict"] = verdict[:6000]
    return rec


def score_case(case: dict, rec: dict) -> dict:
    calls = rec["calls"]
    valid = sum(1 for c in calls if c["ok"])
    tool_valid_rate = valid / len(calls) if calls else 0.0
    rec_steps = rec.get("steps_recommended", 0)
    tried = len(rec.get("steps", []))
    step_follow = (
        (rec.get("steps_followed", 0) / tried) if tried else (1.0 if rec_steps == 0 else 0.0)
    )
    evidence = "\n".join(rec["evidence"])
    facts = case["label"].get("facts") or []
    verdict = rec.get("verdict", "")
    hit = [n for n, _, ans in FACTS if n in facts and re.search(ans, verdict)]
    fact_recall = len(hit) / len(facts) if facts else 1.0
    total, ok = citation_check(verdict, evidence)
    cite_rate = ok / total if total else 0.0
    verdict_score = 0.6 * fact_recall + 0.4 * cite_rate
    regression = regression_verdict(case, verdict)
    score = (
        (
            0.25 * tool_valid_rate
            + 0.25 * step_follow
            + 0.15 * bool(rec.get("reached_verdict"))
            + 0.35 * verdict_score
        )
        if calls
        else 0.15 * bool(rec.get("reached_verdict")) + 0.35 * verdict_score * 0.5
    )
    return {
        "score": round(score, 4),
        "tool_calls": len(calls),
        "tool_valid_rate": round(tool_valid_rate, 3),
        "steps_recommended": rec_steps,
        "steps_tried": tried,
        "step_follow_rate": round(step_follow, 3),
        "next_steps_source": rec.get("next_steps_source"),
        "reached_verdict": rec.get("reached_verdict"),
        "turns_used": rec.get("turns_used"),
        "tokens_estimated": rec.get("tokens_estimated"),
        "stop": rec.get("stop"),
        "facts_hit": hit,
        "fact_recall": round(fact_recall, 3),
        "citations": total,
        "citations_valid": ok,
        "verdict_score": round(verdict_score, 3),
        "context_est_tokens": rec.get("context_est_tokens"),
        "round_cap_hit": rec.get("round_cap_hit", 0),
        "schema_valid": tool_valid_rate,
        **({"regression": regression} if regression else {}),
    }


def run_model(
    mod,
    suite: dict,
    client,
    lease,
    model: str,
    out_dir: Path,
    ctx: dict,
    num_ctx: int,
    log=print,
    limit: int | None = None,
) -> dict:
    from ..runner import Session, latency_summary, slug

    cases = suite["cases"][:limit] if limit else suite["cases"]
    out_dir.mkdir(parents=True, exist_ok=True)
    ctx = {**ctx, "bridge": ctx.get("bridge") or ToolBridge()}
    results, metrics = [], []
    started = time.time()
    try:
        with (
            Session(client, lease, model, num_ctx, log) as sess,
            (out_dir / f"{slug(model)}.jsonl").open("w") as rows,
        ):
            for case in cases:
                rec = run_case(sess, case, suite, ctx)
                sc = score_case(case, rec)
                metrics += rec["metrics"]
                row = {
                    "case": case["id"],
                    "score": sc,
                    "steps": rec["steps"],
                    "calls": rec["calls"],
                    "verdict": rec["verdict"],
                    "metrics": rec["metrics"],
                }
                rows.write(json.dumps(row, default=str) + "\n")
                results.append(row)
                log(
                    f"[run] {model} revdeck {case['id']}: score {sc['score']} tools {sc['tool_calls']} "
                    f"valid {sc['tool_valid_rate']} follow {sc['step_follow_rate']} stop {sc['stop']}"
                )
            resources = sess.resources()
    finally:
        ctx["bridge"].close()
    summary = {
        "suite": SUITE,
        "suite_version": suite.get("version"),
        "model": model,
        "num_ctx": num_ctx,
        "wall_s": round(time.time() - started, 1),
        **summarize(results),
        **latency_summary(metrics),
        **resources,
    }
    (out_dir / f"{slug(model)}.summary.json").write_text(json.dumps(summary, indent=1))
    return summary


def summarize(results: list[dict]) -> dict:
    n = len(results)
    if not n:
        return {"cases": 0}
    s = [r["score"] for r in results]
    mean = lambda k: round(sum(float(x.get(k) or 0) for x in s) / n, 3)  # noqa: E731
    return {
        "cases": n,
        "quality": round(100 * mean("score"), 1),
        "schema_valid": mean("tool_valid_rate"),
        "tool_valid_rate": mean("tool_valid_rate"),
        "step_follow_rate": mean("step_follow_rate"),
        "verdict_score": mean("verdict_score"),
        "reached_verdict": mean("reached_verdict"),
        "tool_calls_mean": mean("tool_calls"),
        "context_est_max": max(x.get("context_est_tokens") or 0 for x in s),
        "regression": {
            r["case"]: r["score"]["regression"] for r in results if r["score"].get("regression")
        },
    }
