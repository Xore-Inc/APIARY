"""Rev·Deck transcript and automatic next steps (#4173).

ghidra-worker.py drives Rev·Deck (biniamf/ai-reverse-engineering) through its
/chat route. This module holds the parts of that which are pure data work, so
they can be tested without a Rev·Deck, a GPU or the queue:

* the next-steps protocol: the instruction that makes the model end its answer
  with a fenced ```next_steps JSON block, and the parser that reads it back
  (with a fallback that reads a "Next steps" list when the model ignored the
  block);
* the follow-up budget (extra turns, estimated tokens, run time), read from the
  environment, and the bookkeeping that stops a loop of ever more recommended
  steps at that budget with the reason written down;
* the transcript: Rev·Deck's persisted thread history plus the SSE events of
  each turn, turned into a list of messages (prompt, model turns, tool calls
  with arguments and results, follow-ups, the final verdict), size-bounded.
  Long tool outputs are cut to a preview in the transcript and kept whole in a
  separate artifact file the transcript references by id, so the result stays
  far under the 32 MiB the backend reads (#4209) and nothing is dropped.

Guardrails live here too: a step may only name one of Rev·Deck's read-only
analysis tools (READ_ONLY_TOOLS mirrors its tool registry, which has no tool
that starts, re-runs or changes an analysis); anything else is rejected and
recorded, never sent. Nothing in this module or its callers executes the
sample.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any

# Rev·Deck's tool registry (webui/tools.py REGISTRY at the pinned upstream
# commit): every entry is a read-only query over the job's stored analysis
# artifacts. `analyze` is deliberately absent upstream, and absent here.
READ_ONLY_TOOLS = frozenset(
    {
        "status",
        "get_program_summary",
        "list_functions",
        "decompile_function",
        "get_xrefs",
        "get_callgraph",
        "list_imports",
        "list_strings",
        "list_types",
        "list_globals",
        "get_hexdump",
        "get_annotations",
        "query_artifacts",
        "get_security_summary",
        "list_security_functions",
        "get_security_function",
    }
)
# Tools whose natural subject is one function: a step that names a function
# for one of these is run as Rev·Deck's selected_function workflow on exactly
# that function.
FUNCTION_TOOLS = frozenset(
    {"decompile_function", "get_xrefs", "get_callgraph", "get_security_function"}
)

NEXT_STEPS_FENCE = "next_steps"
MAX_STEPS_PER_ANSWER = 5

# Appended to Rev·Deck's system prompt by revdeck-proxyfix/wsgi_proxyfix.py and
# repeated in the worker's own request, so the block arrives whether or not the
# shim is deployed. Keep the two in sync (test_revdeck_followup.py checks the
# shim imports this text rather than a copy).
NEXT_STEPS_PROTOCOL = (
    "Machine-readable next steps: end every final answer with one fenced code "
    "block whose info string is next_steps and whose body is a JSON array of at "
    f"most {MAX_STEPS_PER_ANSWER} read-only follow-up steps you recommend, most "
    'useful first. Each step is an object: {"tool": "<exact name of one of '
    'your tools>", "function": "<function entry address like 0x401000 or exact '
    'function name, only when the step is about one specific function>", '
    '"args": {<optional tool arguments>}, "why": "<one sentence>"}. Name a '
    "function only if a tool result in this conversation showed it. Write [] when "
    "no further step is worth running. Do not mention the block in your prose."
)

_FENCE_RE = re.compile(r"```[ \t]*([A-Za-z_][\w-]*)?[ \t]*\n(.*?)\n?```", re.S)
_SYMBOL_RE = re.compile(r"^[A-Za-z_.$@?][\w.$@?:<>~-]{0,199}$")
_HEX_IN_TEXT = re.compile(r"\b0x[0-9a-fA-F]{3,16}\b")
_FUN_IN_TEXT = re.compile(r"\b(?:FUN|thunk_FUN|sub)_[0-9a-fA-F]{3,16}\b")
_BACKTICK = re.compile(r"`([A-Za-z_]\w*)`")
_NEXT_HEADING = re.compile(
    r"^\s{0,3}(?:#{1,6}\s*)?(?:\*\*|__)?\s*(?:recommended\s+)?next\s+steps?\b.*$", re.I | re.M
)
_LIST_ITEM = re.compile(r"^\s{0,6}(?:\d+[.)]|[-*+])\s+(.+)$")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


@dataclass(frozen=True)
class Budget:
    """What the automatic follow-ups may spend after the first answer.

    turns:   follow-up model turns, the closing synthesis turn included.
    tokens:  estimated tokens (characters / 4) of everything the follow-ups
             add to the conversation: model text, tool arguments, tool results.
             Rev·Deck's stream reports no token usage, so this is an estimate
             and is recorded as one.
    seconds: summed run time of the follow-up turns. Time a follow-up waits in
             the GPU queue behind other work is not counted, so yielding the
             card to a Ghidra job never eats the budget.
    step_budget: tool calls Rev·Deck may make inside one follow-up turn.
    """

    enabled: bool
    turns: int
    tokens: int
    seconds: int
    step_budget: int

    @classmethod
    def from_env(cls) -> Budget:
        return cls(
            enabled=os.environ.get("REVDECK_FOLLOWUP_ENABLED", "1").strip().lower()
            not in ("0", "false", "no", "off", ""),
            turns=max(0, _env_int("REVDECK_FOLLOWUP_MAX_TURNS", 4)),
            tokens=max(0, _env_int("REVDECK_FOLLOWUP_MAX_TOKENS", 40000)),
            seconds=max(0, _env_int("REVDECK_FOLLOWUP_MAX_SECONDS", 1500)),
            step_budget=max(1, min(_env_int("REVDECK_FOLLOWUP_STEP_BUDGET", 4), 12)),
        )

    def as_dict(self) -> dict:
        return {
            "turns": self.turns,
            "tokens_estimated": self.tokens,
            "seconds": self.seconds,
            "step_budget": self.step_budget,
        }


def estimate_tokens(*texts: str) -> int:
    return sum(len(t or "") for t in texts) // 4


# ── next steps ──────────────────────────────────────────────────────────────


def _clean_args(raw: Any) -> dict:
    """Tool arguments the model suggested: flat scalars only, bounded. Rev·Deck
    validates and normalises every argument again before running the tool."""
    if not isinstance(raw, dict):
        return {}
    out = {}
    for key, value in list(raw.items())[:8]:
        if not isinstance(key, str) or not re.fullmatch(r"[a-z_]{1,32}", key) or key == "job_id":
            continue
        if isinstance(value, bool) or isinstance(value, (int, float)):
            out[key] = value
        elif isinstance(value, str):
            out[key] = value[:200]
    return out


def normalize_function(value: Any) -> str:
    """A step's function as "0x<hex>" (an address) or a plain symbol name, or ""
    when it is neither. A bare hex run is read as an address only when it has a
    digit in it, so a name such as "add" stays a name."""
    if isinstance(value, int) and not isinstance(value, bool):
        return hex(value)
    if not isinstance(value, str):
        return ""
    value = value.strip().strip("`")[:200]
    if re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", value):
        return "0x" + value[2:].lower()
    if re.fullmatch(r"[0-9a-fA-F]{4,16}", value) and re.search(r"\d", value):
        return "0x" + value.lower()
    return value if _SYMBOL_RE.match(value) else ""


def normalize_step(raw: Any) -> tuple[dict | None, str | None]:
    """One parsed step as {tool, function, args, why}, or (None, why rejected)."""
    if isinstance(raw, str):
        raw = {"why": raw}
    if not isinstance(raw, dict):
        return None, "not an object"
    tool = raw.get("tool")
    tool = tool.strip() if isinstance(tool, str) else ""
    why = raw.get("why") or raw.get("reason") or raw.get("description") or ""
    why = " ".join(str(why).split())[:300]
    function = raw.get("function") or raw.get("address") or raw.get("target") or ""
    function = normalize_function(function)
    if not tool and function:
        tool = "decompile_function"
    if not tool:
        return None, "names no tool"
    if tool not in READ_ONLY_TOOLS:
        return None, f"tool {tool!r} is not one of Rev·Deck's read-only analysis tools"
    return {
        "tool": tool,
        "function": function or None,
        "args": _clean_args(raw.get("args")),
        "why": why,
    }, None


def step_key(step: dict) -> str:
    function = (step.get("function") or "").lower()
    args = json.dumps(step.get("args") or {}, sort_keys=True)
    return f"{step.get('tool')}|{function}|{args}"


def describe_step(step: dict) -> str:
    text = f"`{step['tool']}`"
    if step.get("function"):
        text += f" on {step['function']}"
    if step.get("args"):
        text += " " + json.dumps(step["args"], sort_keys=True)
    return text


def _from_block(body: str) -> list | None:
    try:
        data = json.loads(body)
    except ValueError:
        return None
    if isinstance(data, dict):
        data = data.get("next_steps")
    return data if isinstance(data, list) else None


def _from_prose(answer: str) -> list[dict]:
    """The model's own "Next steps" list when it wrote no block: each item that
    names a read-only tool in backticks, or asks to decompile, becomes a step."""
    heading = None
    for heading in _NEXT_HEADING.finditer(answer):  # noqa: B007 - keeps the last match
        pass
    if heading is None:
        return []
    steps: list[dict] = []
    for line in answer[heading.end() :].splitlines():
        if re.match(r"^\s{0,3}(#{1,6}\s|---|\*\*[^*]+\*\*\s*$)", line) and steps:
            break
        item = _LIST_ITEM.match(line)
        if not item:
            continue
        text = item.group(1).strip()
        tools = [t for t in _BACKTICK.findall(text) if t in READ_ONLY_TOOLS]
        functions = _HEX_IN_TEXT.findall(text) + _FUN_IN_TEXT.findall(text)
        if not tools and re.search(r"\bdecompil", text, re.I):
            tools = ["decompile_function"]
        if not tools:
            continue
        tool = tools[0]
        clean = re.sub(r"[*_`]", "", text)
        if functions and tool in FUNCTION_TOOLS | {"decompile_function"}:
            for function in functions[:3]:
                steps.append({"tool": tool, "function": function, "why": clean})
        else:
            steps.append({"tool": tool, "why": clean})
    return steps


_LABEL = re.compile(r"[\"']?next[_ -]steps[\"']?[ \t*_`]*[:=]?[ \t]*", re.I)


def _from_bare_label(answer: str) -> tuple[list, str] | None:
    """The block in the shapes qwen3:14b wrote live (#4173) instead of the
    ```next_steps fence: a bare "next_steps" label line with the JSON array
    under it, or `next_steps: [...]` inside a ```json fence. The last
    "next_steps" label that is directly followed by a JSON array (or an object
    with a next_steps key) with nothing but closing fences or braces after it.
    The cut starts at the fence that opened it, else at the label's line."""
    for label in reversed(list(_LABEL.finditer(answer))):
        rest = answer[label.end() :].lstrip()
        if rest[:1] not in ("[", "{"):
            continue
        try:
            data, end = json.JSONDecoder().raw_decode(rest)
        except ValueError:
            continue
        if rest[end:].strip().strip("`}").strip():
            continue
        if isinstance(data, dict):
            data = data.get("next_steps")
        if not isinstance(data, list):
            continue
        line_start = answer.rfind("\n", 0, label.start()) + 1
        if answer[line_start : label.start()].strip(" \t>#*_`{\"'"):
            continue  # the label sits inside prose, not on its own line
        cut = line_start
        # Cut from the fence that opens the block: the line right above the
        # label, and an opener (an even number of fences before it).
        fence = re.search(r"(?:^|\n)([ \t]*```[ \t]*[A-Za-z_-]*[ \t]*)\n$", answer[:line_start])
        if fence and answer[: fence.start(1)].count("```") % 2 == 0:
            cut = fence.start(1)
        return data, answer[:cut].rstrip()
    return None


# A line that only names the next steps: a Markdown heading, a bold label, a
# numbered one or a bare "Next steps:" line (#4247).
_NEXT_STEPS_LABEL_LINE = re.compile(
    r"^[ \t>]*(?:#{1,6}[ \t]*)?(?:\d+[.)][ \t]*)?(?:\*\*|__)?[ \t]*(?:\d+[.)][ \t]*)?(?:(?:recommended|suggested)[ \t]+)?"
    r"next[ \t_-]*steps?[ \t]*:?[ \t]*(?:\*\*|__)?[ \t]*:?[ \t]*#*[ \t]*$",
    re.I,
)


def drop_dangling_next_steps_heading(text: str) -> str:
    """Remove a trailing line that only names the next steps. The model writes
    that heading right above the machine-readable block; once the block is cut
    the verdict would end with an empty heading. A heading with anything under
    it is not touched, and text with no such line comes back exactly as it was."""
    kept = text.rstrip()
    dropped = False
    while True:
        line_start = kept.rfind("\n") + 1
        if not _NEXT_STEPS_LABEL_LINE.match(kept[line_start:]):
            return kept if dropped else text
        kept = kept[:line_start].rstrip()
        dropped = True


def parse_next_steps(answer: str) -> tuple[str, list[dict], list[dict], str]:
    """Split an answer into (answer without the block, steps, rejected, source).

    source is "block" when the model wrote the machine-readable block (the
    intended path), "prose" when only its Markdown "Next steps" list could be
    read, and "none" when it recommended nothing usable. The block is removed
    from the answer the dashboard shows; the steps are returned structured.
    """
    answer = answer or ""
    raw_steps = None
    source = "none"
    cleaned = answer
    for match in reversed(list(_FENCE_RE.finditer(answer))):
        lang = (match.group(1) or "").lower()
        body = match.group(2).strip()
        if lang in (NEXT_STEPS_FENCE, "next-steps") or (
            lang in ("json", "") and '"next_steps"' in body
        ):
            parsed = _from_block(body)
            if parsed is not None:
                raw_steps = parsed
                source = "block"
                cleaned = (answer[: match.start()] + answer[match.end() :]).rstrip()
                break
    if raw_steps is None:
        # Seen live on qwen3:14b (#4173): the block's label written as a bare
        # line ("next_steps", sometimes as a heading or bold) with the JSON
        # array under it and no fences. Still the machine-readable block.
        bare = _from_bare_label(answer)
        if bare is not None:
            raw_steps, cleaned = bare
            source = "block"
    if raw_steps is None:
        raw_steps = _from_prose(answer)
        source = "prose" if raw_steps else "none"
    steps: list[dict] = []
    rejected: list[dict] = []
    seen = set()
    for raw in raw_steps[: MAX_STEPS_PER_ANSWER * 2]:
        step, problem = normalize_step(raw)
        if step is None:
            rejected.append(
                {
                    "step": raw if isinstance(raw, (dict, str)) else repr(raw)[:200],
                    "reason": problem,
                }
            )
            continue
        key = step_key(step)
        if key in seen:
            continue
        seen.add(key)
        steps.append(step)
        if len(steps) >= MAX_STEPS_PER_ANSWER:
            break
    if source != "none" and not steps and not rejected:
        source = "block" if source == "block" else "none"
    if source == "block":
        # The model writes a Next Steps heading right above the block (#4247):
        # with the block cut it would end the verdict as an empty heading.
        cleaned = drop_dangling_next_steps_heading(cleaned)
    return cleaned, steps, rejected, source


# ── follow-up messages ─────────────────────────────────────────────────────


def followup_message(step: dict, index: int, resolved_function: str | None = None) -> str:
    """The request a follow-up turn sends: which recommended step this is, the
    exact tool, and the arguments, plus the protocol reminder."""
    why = f" Reason given: {step['why']}" if step.get("why") else ""
    if step.get("function") and not resolved_function:
        body = (
            f"Automatic follow-up {index}: the step `{step['tool']}` on {step['function']}. Resolve "
            f"{step['function']} with list_functions or query_artifacts, then run `{step['tool']}` on "
            f"exactly that function and report what it shows.{why}"
        )
    elif resolved_function:
        body = (
            f"Automatic follow-up {index}: explain the function at {resolved_function} "
            f"(the step `{step['tool']}` on {step.get('function')}). Decompile exactly this "
            f"function, check its immediate callers and callees, and report what it does.{why}"
        )
    elif step["tool"] == "decompile_function":
        body = (
            f"Automatic follow-up {index}: {step.get('why') or 'decompile the functions your answer pointed at'}. "
            "Locate the relevant functions with list_functions, query_artifacts or "
            "list_security_functions, decompile the most relevant one or two, and report "
            "what they do."
        )
    else:
        args = (
            f" with arguments {json.dumps(step['args'], sort_keys=True)}"
            if step.get("args")
            else ""
        )
        body = (
            f"Automatic follow-up {index}: call `{step['tool']}`{args} now and report what it "
            f"shows.{why}"
        )
    return (
        f"{body} Cite the evidence. Then end with the next_steps block: list only steps "
        f"that are still worth running, or []."
    )


STEPS_ONLY_MESSAGE = (
    "Your answer above ended without the machine-readable next steps. Reply with "
    "only one fenced code block whose info string is next_steps and whose body is "
    f"a JSON array of at most {MAX_STEPS_PER_ANSWER} read-only follow-up steps, "
    'most useful first, each {"tool": "<exact tool name>", "function": '
    '"<entry address or exact name, only for one specific function>", "args": '
    '{}, "why": "<one sentence>"}, or [] if nothing is worth running. Do not '
    "call any tool and write nothing else."
)

SYNTHESIS_MESSAGE = (
    "Automatic follow-up, final: write the consolidated verdict for this binary, "
    "taking in your first answer and every follow-up finding above. Do not call any "
    "tool. Lead with a one-line verdict, then the key findings with citations, then "
    "what remains uncertain. End with the next_steps block listing only steps still "
    "worth running, or []."
)


# ── transcript ─────────────────────────────────────────────────────────────

TRANSCRIPT_VERSION = 1
INLINE_TOOL_CHARS = _env_int("REVDECK_TRANSCRIPT_INLINE_CHARS", 2000)
INLINE_TEXT_CHARS = _env_int("REVDECK_TRANSCRIPT_TEXT_CHARS", 16000)
TRANSCRIPT_MAX_BYTES = _env_int("REVDECK_TRANSCRIPT_MAX_BYTES", 4 * 1024 * 1024)
# The importer indexes binary artifacts up to 20 MiB (es_importer.rs
# MAX_TTYLOG_BYTES); stay below it.
ARTIFACT_MAX_BYTES = _env_int("REVDECK_TRANSCRIPT_ARTIFACT_MAX_BYTES", 16 * 1024 * 1024)
_JOB_PREFIX = re.compile(r"^\[Job ID: [0-9a-fA-F-]+\]\s*")


def pretty_tool_text(content: Any) -> str:
    """A tool result as display text: JSON pretty-printed when it is JSON."""
    if not isinstance(content, str):
        content = json.dumps(content, ensure_ascii=False)
    try:
        return json.dumps(json.loads(content), indent=2, ensure_ascii=False)
    except ValueError:
        return content


class ArtifactStore:
    """Full-length outputs the transcript refers to by id."""

    def __init__(self, outputs: dict | None = None):
        self.outputs: dict[str, str] = dict(outputs or {})
        self.size = sum(len(v.encode("utf-8")) for v in self.outputs.values())
        self.overflow = 0

    def put(self, text: str) -> str | None:
        ident = f"o{len(self.outputs) + 1}"
        size = len(text.encode("utf-8"))
        if self.size + size > ARTIFACT_MAX_BYTES:
            self.overflow += 1
            return None
        self.outputs[ident] = text
        self.size += size
        return ident


def _bounded(text: str, limit: int, store: ArtifactStore) -> dict:
    """{text, chars, truncated, ref}: text cut to `limit` with the whole of it
    in the artifact store when longer."""
    text = text or ""
    if len(text) <= limit:
        return {"text": text, "chars": len(text), "truncated": False, "ref": None}
    ref = store.put(text)
    return {"text": text[:limit], "chars": len(text), "truncated": True, "ref": ref}


def turn_messages(
    history_slice: list,
    events: list,
    store: ArtifactStore,
    *,
    turn: int,
    started_at: str,
    finished_at: str,
) -> list[dict]:
    """One /chat exchange as transcript messages.

    history_slice is the part of Rev·Deck's persisted thread history this
    exchange added (user message, assistant messages with their tool_calls,
    tool messages with the results). events are the SSE events the worker
    received, in order: tool_call/tool_result give each call's status,
    duration and time. When the history is missing the events alone are used.
    """
    tool_events = [e for e in events if e.get("type") in ("tool_call", "tool_result")]
    calls_seen = [e for e in tool_events if e.get("type") == "tool_call"]
    results_seen = [e for e in tool_events if e.get("type") == "tool_result"]
    messages: list[dict] = []
    if history_slice:
        results_by_id = {
            m.get("tool_call_id"): m
            for m in history_slice
            if isinstance(m, dict) and m.get("role") == "tool"
        }
        call_index = 0
        for m in history_slice:
            if not isinstance(m, dict):
                continue
            role = m.get("role")
            if role == "user":
                text = _JOB_PREFIX.sub("", m.get("content") or "")
                body = _bounded(text, INLINE_TEXT_CHARS, store)
                messages.append(
                    {
                        "role": "user",
                        "turn": turn,
                        "at": started_at,
                        "text": body["text"],
                        "text_chars": body["chars"],
                        "text_ref": body["ref"],
                    }
                )
            elif role == "assistant":
                calls = []
                for tc in m.get("tool_calls") or []:
                    fn = tc.get("function") or {} if isinstance(tc, dict) else {}
                    result_msg = results_by_id.get(tc.get("id")) if isinstance(tc, dict) else None
                    ev_call = calls_seen[call_index] if call_index < len(calls_seen) else {}
                    ev_result = results_seen[call_index] if call_index < len(results_seen) else {}
                    call_index += 1
                    result_text = pretty_tool_text(result_msg.get("content")) if result_msg else ""
                    executed = result_msg is not None
                    failed = ev_result.get("status") == "failed" or (
                        executed
                        and '"error"' in result_text[:200]
                        and result_text.lstrip().startswith("{")
                    )
                    out = _bounded(result_text, INLINE_TOOL_CHARS, store)
                    args = fn.get("arguments") or ""
                    if not isinstance(args, str):
                        args = json.dumps(args, ensure_ascii=False)
                    calls.append(
                        {
                            "tool": fn.get("name") or ev_call.get("tool") or "",
                            "arguments": pretty_tool_text(args)[:4000] if args.strip() else "{}",
                            "result": out["text"],
                            "result_chars": out["chars"],
                            "result_truncated": out["truncated"],
                            "result_ref": out["ref"],
                            "status": "failed" if failed else ("done" if executed else "not_run"),
                            "duration_ms": ev_result.get("duration_ms"),
                            "at": ev_call.get("_at") or started_at,
                            "actor": "revdeck",
                        }
                    )
                text = m.get("content") or ""
                body = _bounded(text, INLINE_TEXT_CHARS, store)
                if body["text"] or calls:
                    messages.append(
                        {
                            "role": "assistant",
                            "turn": turn,
                            "at": calls[0]["at"] if calls else finished_at,
                            "text": body["text"],
                            "text_chars": body["chars"],
                            "text_ref": body["ref"],
                            "tool_calls": calls,
                        }
                    )
        return messages
    # No history: the stream is all there is.
    calls = []
    for i, ev in enumerate(calls_seen):
        res = results_seen[i] if i < len(results_seen) else {}
        evidence = res.get("evidence") or ""
        calls.append(
            {
                "tool": ev.get("tool") or "",
                "arguments": ev.get("arguments") or "{}",
                "result": str(evidence)[:INLINE_TOOL_CHARS],
                "result_chars": len(str(evidence)),
                "result_truncated": False,
                "result_ref": None,
                "status": "failed"
                if res.get("status") == "failed"
                else ("done" if res else "not_run"),
                "duration_ms": res.get("duration_ms"),
                "at": ev.get("_at") or started_at,
                "actor": "revdeck",
                "summary_only": True,
            }
        )
    if calls:
        messages.append(
            {
                "role": "assistant",
                "turn": turn,
                "at": calls[0]["at"],
                "text": "",
                "text_chars": 0,
                "text_ref": None,
                "tool_calls": calls,
            }
        )
    return messages


def worker_call(
    tool: str,
    arguments: dict,
    result: Any,
    store: ArtifactStore,
    *,
    at: str,
    ok: bool,
    duration_ms: int | None = None,
) -> dict:
    """A read-only call the worker made itself (resolving or decompiling the
    exact function a step named), recorded in the transcript like Rev·Deck's."""
    text = pretty_tool_text(
        result if isinstance(result, str) else json.dumps(result, ensure_ascii=False)
    )
    out = _bounded(text, INLINE_TOOL_CHARS, store)
    return {
        "tool": tool,
        "arguments": json.dumps(arguments, indent=2),
        "result": out["text"],
        "result_chars": out["chars"],
        "result_truncated": out["truncated"],
        "result_ref": out["ref"],
        "status": "done" if ok else "failed",
        "duration_ms": duration_ms,
        "at": at,
        "actor": "worker",
    }


def messages_chars(messages: list[dict]) -> int:
    total = 0
    for m in messages:
        total += m.get("text_chars") or len(m.get("text") or "")
        for c in m.get("tool_calls") or []:
            total += len(c.get("arguments") or "") + (c.get("result_chars") or 0)
    return total


def shrink_to_fit(transcript: dict, store: ArtifactStore) -> dict:
    """Keep the transcript under TRANSCRIPT_MAX_BYTES: inline tool results that
    are already in the artifact store go first (preview kept), then long ones
    are moved there, oldest first. Never drops a result outright."""

    def size() -> int:
        return len(json.dumps(transcript, ensure_ascii=False).encode("utf-8"))

    if size() <= TRANSCRIPT_MAX_BYTES:
        return transcript
    for preview in (400, 120):
        for m in transcript.get("messages", []):
            for c in m.get("tool_calls") or []:
                if len(c.get("result") or "") <= preview:
                    continue
                if not c.get("result_ref"):
                    ref = store.put(c["result"]) if not c.get("result_truncated") else None
                    if ref is None and not c.get("result_truncated"):
                        continue
                    c["result_ref"] = ref or c.get("result_ref")
                c["result"] = c["result"][:preview]
                c["result_truncated"] = True
                if size() <= TRANSCRIPT_MAX_BYTES:
                    transcript["shrunk"] = True
                    return transcript
    transcript["shrunk"] = True
    return transcript


def revalidate_citations(
    citations: dict | None, earlier_valid: set[str], evidence_text: str
) -> dict | None:
    """Rev·Deck validates citations against what was retrieved in the same
    turn, so a synthesis turn that runs no tool marks everything invalid. A
    citation counts as valid when an earlier turn of this run validated it, or
    the value it cites appears in a tool result recorded in this transcript."""
    if not citations:
        return citations
    valid = list(citations.get("valid") or [])
    still_invalid = []
    for c in citations.get("invalid") or []:
        raw = c.get("raw") if isinstance(c, dict) else str(c)
        value = (c.get("value") if isinstance(c, dict) else None) or ""
        if raw in earlier_valid or (value and value.lower() in evidence_text):
            if isinstance(c, dict):
                c = {**c, "valid": True, "revalidated": True}
            valid.append(c)
        else:
            still_invalid.append(c)
    return {"valid": valid, "invalid": still_invalid}


def citation_raws(citations: dict | None) -> set[str]:
    out = set()
    for c in (citations or {}).get("valid") or []:
        out.add(c.get("raw") if isinstance(c, dict) else str(c))
    return out


def evidence_text(messages: list[dict], store: ArtifactStore) -> str:
    parts = []
    for m in messages:
        for c in m.get("tool_calls") or []:
            ref = c.get("result_ref")
            parts.append(
                store.outputs.get(ref, c.get("result") or "") if ref else (c.get("result") or "")
            )
    return "\n".join(parts).lower()
