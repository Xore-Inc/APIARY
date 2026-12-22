#!/usr/bin/env python3
"""Rev·Deck transcript and automatic next steps (#4173).

Two halves. The pure half drives revdeck_followup.py directly: the
next-steps block and its prose fallback, the read-only tool guardrail, the
budget, the size bound and the citation re-check. The integration half runs
ghidra-worker.py's real Rev·Deck code against a stub that keeps per-thread
chat history the way webui/chat_store.py does and answers /chat as an SSE
stream: one first run, then its recommended steps as follow-up turns (with the
GPU queue off, so they run inline in turn), then the closing verdict. The stub
model always recommends one more step, so the budget is what stops it.

Hermetic: no Rev·Deck, no GPU, no Elasticsearch.
"""

import ast
import importlib.util
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import hermetic  # noqa: F401 - closes every live default (#4172)

HERE = Path(__file__).resolve().parent
WORKER_DIR = HERE.parent
sys.path.insert(0, str(WORKER_DIR))
import revdeck_followup as rdf  # noqa: E402

fails = []


def check(cond, label):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        fails.append(label)


# ── pure ────────────────────────────────────────────────────────────────────

ANSWER_WITH_BLOCK = """### Summary
The binary manipulates iptables [function:0x10a4c].

```next_steps
[{"tool": "get_security_summary", "why": "rank functions by attack surface"},
 {"tool": "decompile_function", "function": "0x10A4C", "why": "the iptables handler"},
 {"tool": "run_shell", "why": "not a read-only tool"},
 {"tool": "get_security_summary", "why": "duplicate"},
 {"tool": "list_strings", "args": {"min_length": 6, "job_id": "other", "nested": {"x": 1}}, "why": "URLs"}]
```
"""

ANSWER_PROSE = """### Conclusion
Networked firmware.

### **Next Steps**
To refine the triage:
1. Use `get_security_summary` to prioritize functions by **attack-surface risk**.
2. Use `list_security_functions` to identify **high-risk functions**.
3. Decompile specific functions (e.g. those interacting with `iptables` or handling HTTP requests).
4. Decompile FUN_00010a4c to confirm intent.

---
Done.
"""


def test_parse_block():
    cleaned, steps, rejected, source = rdf.parse_next_steps(ANSWER_WITH_BLOCK)
    check(source == "block", "a next_steps block is the source when present")
    check(
        "```" not in cleaned and cleaned.endswith("[function:0x10a4c]."),
        "the block is cut from the answer the dashboard shows",
    )
    tools = [s["tool"] for s in steps]
    check(
        tools == ["get_security_summary", "decompile_function", "list_strings"],
        f"read-only steps kept in order, duplicate dropped (got {tools})",
    )
    check(
        steps[1]["function"] == "0x10a4c", "a function address is normalised to lower-case 0x form"
    )
    check(steps[2]["args"] == {"min_length": 6}, "args keep flat scalars only, and never a job_id")
    check(
        len(rejected) == 1 and "read-only" in rejected[0]["reason"],
        "a tool outside the read-only set is rejected with the reason",
    )


ANSWER_BARE_LABEL = """5. **Potential Attack Surface**: HTTP handling [string:0x3d0d8].

```mermaid
graph TD
    A[entry] --> B[FUN_000080d4]
```

next_steps
[
  {"tool": "decompile_function", "function": "0x8194", "args": {"addr": "0x8194"}, "why": "entry point"},
  {"tool": "query_artifacts", "function": "", "args": {"query": "iptables", "regex": true}, "why": "iptables code"}
]
"""


def test_parse_bare_label_block():
    # Captured live from qwen3:14b on 12013662 (#4173): the label as a bare
    # line, the array under it, no fences.
    cleaned, steps, rejected, source = rdf.parse_next_steps(ANSWER_BARE_LABEL)
    check(
        source == "block",
        "a bare next_steps label line with a JSON array is the machine-readable block",
    )
    check(
        cleaned.rstrip().endswith("```") and "next_steps" not in cleaned,
        "the label and array are cut, the mermaid block stays",
    )
    check(
        [(s["tool"], s["function"]) for s in steps]
        == [("decompile_function", "0x8194"), ("query_artifacts", None)]
        and steps[1]["args"] == {"query": "iptables", "regex": True},
        f"steps parsed (got {steps})",
    )
    check(
        rdf.parse_next_steps("Next steps\nsee above")[3] == "none",
        "a label without an array is not a block",
    )
    # Second shape seen live: a ```json fence holding `next_steps: [...]`.
    fenced_key = (
        'Verdict text.\n\n---\n\n```json\nnext_steps: [\n  {"tool": "get_security_summary", "function": "", '
        '"args": {}, "why": "bands"},\n  {"tool": "get_xrefs", "function": "0x8194", "why": "entry"}\n]\n```'
    )
    cleaned, steps, _rejected, source = rdf.parse_next_steps(fenced_key)
    check(
        source == "block"
        and [s["tool"] for s in steps] == ["get_security_summary", "get_xrefs"]
        and cleaned == "Verdict text.\n\n---",
        f"`next_steps: [...]` in a json fence is the block, fence and all cut (got {cleaned!r})",
    )
    prose_mention = "Use the next_steps below.\n\nnext_steps\n[]"
    check(
        rdf.parse_next_steps(prose_mention)[3] == "block"
        and rdf.parse_next_steps(prose_mention)[0] == "Use the next_steps below.",
        "a next_steps word inside prose is not taken for the label",
    )


def test_dangling_next_steps_heading_is_dropped():
    # Seen on the #4173 proof run (12013662): the answer ends with a Next
    # Steps heading right above the block, and the cut leaves it empty (#4247).
    block = '```next_steps\n[{"tool": "get_security_summary", "function": "", "args": {}, "why": "bands"}]\n```'
    for label in (
        "### Next Steps",
        "## Next steps",
        "**Next steps**",
        "**Next Steps:**",
        "Next steps:",
        "6. **Next steps**",
        "__Next steps__",
    ):
        cleaned, steps, _rejected, source = rdf.parse_next_steps(
            f"Verdict: a router implant [function:0x10a4c].\n\n{label}\n\n{block}\n"
        )
        check(source == "block" and len(steps) == 1, f"{label!r}: the block still parses")
        check(
            cleaned == "Verdict: a router implant [function:0x10a4c].",
            f"{label!r}: no empty heading is left (got {cleaned!r})",
        )
    # The bare-label shape (no fences) gets the same treatment.
    bare = 'Verdict.\n\n### Next Steps\n\nnext_steps\n[{"tool": "get_xrefs", "function": "0x8194", "why": "entry"}]\n'
    cleaned, steps, _rejected, source = rdf.parse_next_steps(bare)
    check(
        source == "block" and cleaned == "Verdict." and len(steps) == 1,
        f"bare label shape (got {cleaned!r})",
    )
    # A heading with content under it, or a sentence that mentions the words, stays.
    kept = "Verdict.\n\n### Next Steps\n\nRead the strings first."
    check(
        rdf.parse_next_steps(kept)[0] == kept,
        "a Next Steps section with text under it is not touched",
    )
    sentence = "The next steps are unclear"
    check(
        rdf.parse_next_steps(sentence)[0] == sentence, "a sentence naming the steps is not a label"
    )
    check(
        rdf.drop_dangling_next_steps_heading("A\n\n## Next steps\n### Next Steps") == "A",
        "stacked empty headings all go",
    )


def test_parse_prose_fallback():
    cleaned, steps, rejected, source = rdf.parse_next_steps(ANSWER_PROSE)
    check(
        source == "prose" and cleaned == ANSWER_PROSE,
        "without a block the Next Steps list is read, the answer left as is",
    )
    check(
        [s["tool"] for s in steps]
        == [
            "get_security_summary",
            "list_security_functions",
            "decompile_function",
            "decompile_function",
        ],
        f"backticked tools and decompile requests become steps (got {[s['tool'] for s in steps]})",
    )
    check(
        steps[2]["function"] is None and steps[3]["function"] == "FUN_00010a4c",
        "a descriptive decompile step names no function; one naming FUN_… targets exactly it",
    )
    check(
        rdf.parse_next_steps("Just prose, nothing recommended.")[3] == "none",
        "no recommendation is source none",
    )
    check(
        rdf.parse_next_steps("x\n```next_steps\n[]\n```")[1] == [],
        "an empty block means nothing to follow up",
    )


def test_budget_env():
    old = dict(os.environ)
    os.environ.update(
        {
            "REVDECK_FOLLOWUP_MAX_TURNS": "2",
            "REVDECK_FOLLOWUP_MAX_TOKENS": "100",
            "REVDECK_FOLLOWUP_MAX_SECONDS": "30",
            "REVDECK_FOLLOWUP_STEP_BUDGET": "99",
            "REVDECK_FOLLOWUP_ENABLED": "0",
        }
    )
    try:
        b = rdf.Budget.from_env()
    finally:
        os.environ.clear()
        os.environ.update(old)
    check(
        (b.enabled, b.turns, b.tokens, b.seconds, b.step_budget) == (False, 2, 100, 30, 12),
        "budget comes from env, step budget capped at 12",
    )
    d = rdf.Budget.from_env()
    check(d.enabled and d.turns == 4 and d.tokens == 40000 and d.seconds == 1500, "sane defaults")


def test_shim_carries_the_same_protocol():
    shim = WORKER_DIR.parent / "revdeck-proxyfix" / "wsgi_proxyfix.py"
    tree = ast.parse(shim.read_text())
    values = [
        ast.literal_eval(n.value)
        for n in tree.body
        if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "NEXT_STEPS_PROTOCOL"
    ]
    check(
        values == [rdf.NEXT_STEPS_PROTOCOL],
        "the Rev·Deck system-prompt shim appends exactly the worker's protocol",
    )


def test_shrink_and_citations():
    store = rdf.ArtifactStore()
    big = "A" * 5000
    out = rdf._bounded(big, 2000, store)
    check(
        out["truncated"]
        and out["ref"] == "o1"
        and store.outputs["o1"] == big
        and len(out["text"]) == 2000,
        "a long output is cut in the transcript and kept whole in the artifact",
    )
    transcript = {
        "messages": [
            {
                "role": "assistant",
                "tool_calls": [
                    {"result": "B" * 3000, "result_ref": None, "result_truncated": False}
                    for _ in range(4)
                ],
            }
        ]
    }
    old = rdf.TRANSCRIPT_MAX_BYTES
    rdf.TRANSCRIPT_MAX_BYTES = 4000
    try:
        rdf.shrink_to_fit(transcript, store)
    finally:
        rdf.TRANSCRIPT_MAX_BYTES = old
    calls = transcript["messages"][0]["tool_calls"]
    check(
        transcript.get("shrunk")
        and all(
            c["result_ref"] in store.outputs and store.outputs[c["result_ref"]] == "B" * 3000
            for c in calls
            if c["result_truncated"]
        ),
        "shrinking moves results into the artifact, never drops one",
    )
    cites = {
        "valid": [],
        "invalid": [
            {"raw": "[function:0x10a4c]", "value": "0x10a4c"},
            {"raw": "[string:0x999]", "value": "0x999"},
        ],
    }
    out = rdf.revalidate_citations(cites, set(), "decompiled 0x10a4c here")
    check(
        [c["raw"] for c in out["valid"]] == ["[function:0x10a4c]"] and len(out["invalid"]) == 1,
        "a synthesis citation is valid when a recorded tool result holds what it cites",
    )


# ── integration: the worker against a stateful Rev·Deck stub ───────────────


class Stub(BaseHTTPRequestHandler):
    threads: dict = {}
    chats: list = []
    created = 0
    first_without_block = False

    def log_message(self, *a):
        pass

    def _j(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query)
        if url.path.startswith("/status/"):
            return self._j({"status": "done"})
        if url.path.startswith("/chat/history/"):
            return self._j(Stub.threads.get((q.get("thread_id") or ["main"])[0], []))
        if url.path.startswith("/chat/threads/"):
            return self._j({"threads": [{"thread_id": t} for t in Stub.threads]})
        if url.path.endswith("/functions"):
            wanted = (q.get("q") or [""])[0].lower()
            rows = [
                {"address": "0x00010a4c", "name": "FUN_00010a4c"},
                {"address": "0x00020000", "name": "main"},
            ]
            return self._j(
                {
                    "functions": [
                        r for r in rows if wanted in r["address"] or wanted in r["name"].lower()
                    ]
                }
            )
        if url.path.endswith("/decompile"):
            return self._j(
                {
                    "address": q.get("addr", [""])[0],
                    "pseudocode": "int f(void) { return iptables(); }",
                }
            )
        if url.path.startswith("/recovery/"):
            return self._j({})
        self._j({"error": "nope"}, 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        if self.path == "/upload":
            return self._j({"job_id": "a" * 32, "status": "done"})
        data = json.loads(raw or b"{}")
        if self.path.startswith("/chat/threads/"):
            Stub.created += 1
            tid = f"{Stub.created:032x}"
            Stub.threads[tid] = [{"role": "system", "content": "SYSTEM PROMPT"}]
            return self._j({"thread_id": tid}, 201)
        if self.path == "/chat":
            return self._chat(data)
        self._j({"error": "nope"}, 404)

    def _chat(self, data):
        Stub.chats.append(data)
        n = len(Stub.chats)
        history = Stub.threads.setdefault(data.get("thread_id") or "main", [])
        history.append({"role": "user", "content": f"[Job ID: {data['job_id']}] {data['message']}"})
        events = [{"type": "activity_start"}]
        synthesis = "final" in data["message"] and "Do not call any tool" in data["message"]
        steps_only = "Reply with only one fenced code block" in data["message"]
        if not synthesis and not steps_only:
            tool, args = (
                ("decompile_function", {"addr": data["target"]})
                if data.get("target")
                else ("get_security_summary", {})
            )
            if data.get("target") == "0x20000":
                tool, args = "get_xrefs", {"addr": "0x20000"}  # the model "forgets" to decompile
            history.append(
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": f"c{n}",
                            "type": "function",
                            "function": {"name": tool, "arguments": json.dumps(args)},
                        }
                    ],
                }
            )
            result = json.dumps({"bands": {"high": 3}, "blob": "x" * 3000})
            history.append(
                {"role": "tool", "tool_call_id": f"c{n}", "name": tool, "content": result}
            )
            events += [
                {"type": "tool_call", "tool": tool, "step": 1, "arguments": json.dumps(args)},
                {
                    "type": "tool_result",
                    "tool": tool,
                    "step": 1,
                    "status": "done",
                    "duration_ms": 12,
                },
            ]
        if Stub.first_without_block and n == 1:
            answer = "Answer 1 cites [function:0x10a4c].\n\n**Next Steps**:"
            history.append({"role": "assistant", "content": answer})
            events += [
                {"type": "token", "content": answer},
                {"type": "done", "status": "complete", "steps": 1},
            ]
            body = "".join(f"data: {json.dumps(e)}\n\n" for e in events).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if "Reply with only one fenced code block" in data["message"]:
            n = 1  # answer the steps request with the first run's block
        if n == 1:
            nxt = [
                {"tool": "get_security_summary", "why": "rank"},
                {"tool": "decompile_function", "function": "0x10a4c", "why": "iptables"},
                {"tool": "decompile_function", "function": "main", "why": "entry"},
            ]
        else:
            nxt = [{"tool": "list_strings", "args": {"min_length": 4 + n}, "why": f"more {n}"}]
        answer = (
            f"Answer {n} cites [function:0x10a4c].\n\n- point one\n- point two\n\n"
            f"```next_steps\n{json.dumps(nxt)}\n```"
        )
        history.append({"role": "assistant", "content": answer})
        events += [
            {"type": "token", "content": answer},
            {
                "type": "citations",
                "valid": [] if synthesis else [{"raw": "[function:0x10a4c]", "value": "0x10a4c"}],
                "invalid": [{"raw": "[function:0x10a4c]", "value": "0x10a4c"}] if synthesis else [],
            },
            {"type": "done", "status": "complete", "steps": 1},
        ]
        body = "".join(f"data: {json.dumps(e)}\n\n" for e in events).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def load_worker(env):
    os.environ.update(env)
    spec = importlib.util.spec_from_file_location(
        "ghidra_worker_fu", WORKER_DIR / "ghidra-worker.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_followups_run_and_stop_at_the_budget():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tmp = Path(tempfile.mkdtemp(prefix="rdfu-"))
    for d in ("req", "res", "ghidra", "samples"):
        (tmp / d).mkdir()
    sha = "b" * 64
    sample = tmp / "samples" / sha
    sample.write_bytes(b"\x7fELF fake")
    w = load_worker(
        {
            "REVDECK_API_BASE": f"http://127.0.0.1:{srv.server_port}",
            "REVDECK_REQUEST_DIR": str(tmp / "req"),
            "REVDECK_RESULTS_DIR": str(tmp / "res"),
            "GHIDRA_RESULTS_DIR": str(tmp / "ghidra"),
            "GPU_QUEUE_ENABLED": "false",
            "REVDECK_FOLLOWUP_MAX_TURNS": "4",
            "REVDECK_FOLLOWUP_STEP_BUDGET": "3",
        }
    )
    info = w.revdeck_triage(sample)
    check(
        info is not None and info["next_steps_source"] == "block" and len(info["next_steps"]) == 3,
        "the first run parses three recommended steps from its block",
    )
    check(
        "```" not in info["answer"] and "- point one\n- point two" in info["answer"],
        "the stored answer keeps its line breaks and loses the block",
    )
    check(
        Stub.chats[0].get("thread_id") and rdf.NEXT_STEPS_PROTOCOL in Stub.chats[0]["message"],
        "the run gets its own thread and asks for the block",
    )
    (tmp / "req" / f"{sha}.request.running").write_text("{}")
    w.complete_standalone_revdeck(
        sha, "2026-12-01T12:00:00+00:00", "2026-12-01T12:00:01+00:00", info, None
    )
    doc = json.loads((tmp / "res" / f"{sha}_revdeck.json").read_text())
    rd = doc["revdeck"]
    fu = rd["followups"]
    kinds = [d["kind"] for d in fu["done"]]
    check(
        kinds == ["step", "step", "step", "synthesis"] and fu["status"] == "done",
        f"turn budget 4: three steps run, the fourth turn kept for the verdict (got {kinds}, {fu['status']})",
    )
    # 4 turns: steps 1..3 would leave none for synthesis. With turns=4 the
    # worker runs 3 steps (turns-1) and then the verdict.
    check(
        fu["used"]["turns"] == 4 and rd.get("verdict_source") == "synthesis",
        f"the closing synthesis turn writes the verdict (used {fu['used']}, source {rd.get('verdict_source')})",
    )
    check(
        "stopped at the turn budget" in (fu.get("stop_reason") or "") and fu["not_run"],
        f"the model's ever-growing list is stopped at the budget, the reason recorded ({fu.get('stop_reason')!r})",
    )
    step2 = Stub.chats[2]
    check(
        step2.get("workflow") == "selected_function" and step2.get("target") == "0x10a4c",
        "a step naming a function runs selected_function on exactly that function",
    )
    step3 = fu["done"][2]
    msgs = rd["transcript"]["messages"]
    worker_decompiles = [
        c
        for m in msgs
        if m.get("actor") == "worker"
        for c in m["tool_calls"]
        if c["tool"] == "decompile_function"
    ]
    check(
        step3["resolved_function"] == "0x20000"
        and worker_decompiles
        and json.loads(worker_decompiles[0]["arguments"]) == {"addr": "0x20000"},
        "when the model does not decompile the named function, the worker decompiles exactly it",
    )
    check(
        rd["answer"].startswith("Answer 5") and rd["initial_answer"].startswith("Answer 1"),
        "the verdict is the synthesis; the first answer is kept beside it",
    )
    check(
        rd["citations"]["valid"] and not rd["citations"]["invalid"],
        "synthesis citations already validated earlier in the run are counted valid",
    )
    followup_users = [m for m in msgs if m["role"] == "user" and m.get("followup")]
    check(
        len(followup_users) == 4 and followup_users[-1]["followup"]["kind"] == "synthesis",
        "every follow-up turn and the verdict are in the transcript",
    )
    long_calls = [c for m in msgs for c in m.get("tool_calls") or [] if c["result_truncated"]]
    art = json.loads((tmp / "res" / f"{sha}_revdeck_transcript.json").read_text())
    check(
        long_calls
        and all(c["result_ref"] in art["outputs"] for c in long_calls)
        and rd["transcript"]["artifact"]["filename"] == f"{sha}_revdeck_transcript.json",
        "long tool outputs are kept whole in the transcript artifact the result references",
    )
    check(
        "_artifact_outputs" not in rd and "_events" not in json.dumps(doc),
        "internal keys never reach the stored result",
    )
    check(len(json.dumps(doc)) < 32 * 1024 * 1024, "the result stays far under the 32 MiB read cap")
    srv.shutdown()


def test_missing_block_is_requested_once():
    # Seen live (#4173): the answer ended with an empty "Next Steps:" heading (#4247 drops it once the steps arrive).
    # One tool-less turn asks for the block alone; its steps then run.
    Stub.threads.clear()
    Stub.chats.clear()
    Stub.first_without_block = True
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tmp = Path(tempfile.mkdtemp(prefix="rdfu2-"))
    sample = tmp / ("c" * 64)
    sample.write_bytes(b"\x7fELF fake")
    w = load_worker(
        {"REVDECK_API_BASE": f"http://127.0.0.1:{srv.server_port}", "GPU_QUEUE_ENABLED": "false"}
    )
    try:
        info = w.revdeck_triage(sample)
    finally:
        Stub.first_without_block = False
        srv.shutdown()
    check(
        info is not None
        and info["next_steps_source"] == "block-requested"
        and len(info["next_steps"]) == 3,
        f"a missing block is asked for once and its steps are kept (got {info and info.get('next_steps_source')})",
    )
    check(
        info["answer"].startswith("Answer 1") and "Next Steps" not in info["answer"],
        "the first answer stays the answer without its empty heading (#4247); the block request is its own message",
    )
    requested = [m for m in info["transcript"]["messages"] if m.get("steps_request")]
    check(
        len(requested) == 1
        and len(Stub.chats) == 2
        and Stub.chats[1]["mode"] == "copilot"
        and Stub.chats[1].get("step_budget") == 1,
        "one tool-less copilot turn, recorded in the transcript",
    )


if __name__ == "__main__":
    test_parse_block()
    test_parse_bare_label_block()
    test_dangling_next_steps_heading_is_dropped()
    test_parse_prose_fallback()
    test_budget_env()
    test_shim_carries_the_same_protocol()
    test_shrink_and_citations()
    test_followups_run_and_stop_at_the_budget()
    test_missing_block_is_requested_once()
    if fails:
        print(f"\n{len(fails)} failure(s)")
        sys.exit(1)
    print("\nall revdeck follow-up tests passed")
