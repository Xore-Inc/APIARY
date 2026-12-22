#!/usr/bin/env python3
"""Interactive Rev·Deck (#4338 part C): analyst actions (ask, approve, skip,
continue, finish, stop, mode, budget) reach a run through the request spool
and the run's action inbox, and the follow-up engine honours them -- manual
mode waits for the analyst, a question runs as its own turn."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
from pathlib import Path

import hermetic  # noqa: F401 - closes every live default (#4172)

HERE = Path(__file__).resolve().parent
WORKER = HERE.parent / "ghidra-worker.py"
fails: list[str] = []


def check(cond, label):
    print(("  PASS  " if cond else "  FAIL  ") + label)
    if not cond:
        fails.append(label)


def load_worker():
    spec = importlib.util.spec_from_file_location("ghidra_worker_interactive", WORKER)
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(HERE.parent))
    spec.loader.exec_module(mod)
    return mod


w = load_worker()
STEP_A = {"tool": "decompile_function", "function": "0x10001016", "args": {}, "why": "drop routine"}
STEP_B = {"tool": "get_xrefs", "function": "0x100010ab", "args": {}, "why": "who launches it"}


def test_validation():
    v = w.validate_revdeck_action
    check(
        v({"action": "ask", "text": "  where is the kill switch?  "})["text"]
        == "where is the kill switch?",
        "a question is trimmed",
    )
    check(
        v({"action": "ask", "text": "   "}) is None and v({"action": "rm -rf"}) is None,
        "empty questions and unknown actions are refused",
    )
    check(
        len(v({"action": "ask", "text": "x" * 9000})["text"]) <= w.REVDECK_QUESTION_CHARS,
        "a question is capped",
    )
    b = v({"action": "budget", "budget": {"turns": 99, "seconds": 5, "bogus": 1}})["budget"]
    check(
        b == {"turns": 12, "seconds": 60},
        "a budget is clamped to the caps and unknown keys are dropped",
    )
    check(
        v(
            {
                "action": "approve",
                "step": {"tool": "decompile_function", "function": "0x10001016", "args": {}},
            }
        )["step_key"]
        == w.rdf.step_key(STEP_A),
        "a step named by its object gets the worker's own key",
    )
    check(
        v({"action": "mode", "mode": "manual"})["mode"] == "manual"
        and v({"action": "mode", "mode": "yolo"}) is None,
        "only the three modes are accepted",
    )


def test_apply():
    fu = {
        "status": "done",
        "pending": [dict(STEP_A), dict(STEP_B)],
        "done": [],
        "budget": {"turns": 4},
    }
    acts = [
        w.validate_revdeck_action(a)
        for a in (
            {"action": "mode", "mode": "manual"},
            {"action": "ask", "text": "Does it check a kill-switch domain?"},
            {"action": "approve", "step_key": w.rdf.step_key(STEP_B)},
            {"action": "skip", "step_key": w.rdf.step_key(STEP_A)},
            {"action": "budget", "budget": {"turns": 8}},
        )
    ]
    w.apply_revdeck_actions(fu, acts)
    check(fu["mode"] == "manual" and fu["budget"]["turns"] == 8, "mode and budget are set")
    check(
        fu["pending"][0]["kind"] == "question" and fu["pending"][0]["approved"],
        "a question goes first, approved by being asked",
    )
    check(
        fu["pending"][1]["tool"] == "get_xrefs" and fu["pending"][1]["approved"],
        "the approved step stays, marked",
    )
    check(
        fu["not_run"][0]["tool"] == "decompile_function" and fu["not_run"][0]["skipped_by_analyst"],
        "the skipped step is recorded as skipped",
    )
    check(
        fu["status"] == "pending" and len(fu["analyst_actions"]) == 5,
        "a finished run with new work is pending again; actions are logged",
    )
    check(w._next_followup_index(fu) == 0, "manual mode runs the first approved item")
    fu2 = {"status": "pending", "mode": "manual", "pending": [dict(STEP_A)]}
    check(w._next_followup_index(fu2) is None, "manual mode runs nothing unapproved")
    w.apply_revdeck_actions(fu2, [w.validate_revdeck_action({"action": "stop"})])
    check(
        fu2["status"] == "stopped" and not fu2["pending"] and fu2["not_run"],
        "stop ends the run and keeps what was not run",
    )


def _doc(td: Path, sha: str, fu: dict) -> Path:
    path = td / f"{sha}_ghidra.json"
    path.write_text(
        json.dumps(
            {
                "sha256": sha,
                "revdeck": {
                    "answer": "first answer",
                    "session": {"job_id": "a" * 32, "thread_id": "t1"},
                    "transcript": {"messages": []},
                    "followups": fu,
                },
            }
        )
    )
    return path


def test_drain_markers_and_manual_wait():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        w.RESULTS_DIR = td
        w.REQUEST_DIR = td / "pending"
        w.REQUEST_DIR.mkdir()
        sha = "c" * 64
        _doc(
            td,
            sha,
            {
                "status": "done",
                "pending": [dict(STEP_A)],
                "done": [],
                "budget": {"turns": 4, "seconds": 900, "tokens_estimated": 40000, "step_budget": 4},
                "used": {"turns": 0, "seconds": 0, "tokens_estimated": 0},
            },
        )
        (w.REQUEST_DIR / f"{sha}.revdeck-action-1").write_text(
            json.dumps({"action": "mode", "mode": "manual", "target": "embedded"})
        )
        (w.REQUEST_DIR / f"{sha}.revdeck-action-2").write_text("{not json")
        w._save_revdeck_doc = lambda target, s, path, payload, report: path.write_text(
            json.dumps(payload)
        )
        w.revdeck_via_queue = lambda: True
        enq = []
        w.enqueue_revdeck_followup = lambda s, target, at: enq.append(s) or "job1"
        handled = w.drain_revdeck_actions()
        doc = json.loads((td / f"{sha}_ghidra.json").read_text())
        fu = doc["revdeck"]["followups"]
        check(
            handled == 1
            and (w.REQUEST_DIR / f"{sha}.revdeck-action-2.claimed.invalid").exists()
            or (w.REQUEST_DIR / f"{sha}.revdeck-action-2.invalid").exists(),
            "a bad marker is set aside, a good one handled",
        )
        check(
            fu["mode"] == "manual" and fu["status"] == "awaiting" and not enq,
            "manual mode with nothing approved waits for the analyst and queues nothing",
        )
        # the analyst asks a question: it is approved by being asked, so a turn is queued
        (w.REQUEST_DIR / f"{sha}.revdeck-action-3").write_text(
            json.dumps({"action": "ask", "text": "Where is the kill switch?"})
        )
        w.drain_revdeck_actions()
        fu = json.loads((td / f"{sha}_ghidra.json").read_text())["revdeck"]["followups"]
        check(
            enq == [sha] and fu["status"] == "queued" and fu["pending"][0]["kind"] == "question",
            "a question queues a follow-up turn",
        )


def test_question_turn_and_manual_gate():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        w.RESULTS_DIR = td
        sha = "d" * 64
        budget = {"turns": 4, "seconds": 900, "tokens_estimated": 40000, "step_budget": 4}
        _doc(
            td,
            sha,
            {
                "status": "queued",
                "mode": "manual",
                "budget": budget,
                "used": {"turns": 0, "seconds": 0, "tokens_estimated": 0},
                "done": [],
                "pending": [
                    {
                        "tool": "question",
                        "kind": "question",
                        "text": "Kill switch?",
                        "approved": True,
                    },
                    dict(STEP_A),
                ],
            },
        )
        w._save_revdeck_doc = lambda target, s, path, payload, report: path.write_text(
            json.dumps(payload)
        )
        w.REVDECK_API_BASE = "http://127.0.0.1:19500"
        w.endpoint_is_local = lambda url: True
        w._revdeck_history = lambda job_id, thread_id=None: []
        sent = []

        def fake_chat(job_id, message=None, **kw):
            sent.append((message, kw))
            return {
                "answer": "It queries iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com first.\n```next_steps\n[]\n```",
                "_raw_answer": "It queries iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com first.\n```next_steps\n[]\n```",
                "citations": {},
                "_events": [],
            }

        w._revdeck_chat = fake_chat
        ok, msg, more = w.run_revdeck_followup(sha, "embedded")
        doc = json.loads((td / f"{sha}_ghidra.json").read_text())["revdeck"]["followups"]
        check(
            ok
            and sent
            and "Question: Kill switch?" in sent[0][0]
            and sent[0][1].get("mode") == "copilot",
            "a question runs as a copilot turn with the analyst's text",
        )
        check(
            doc["done"][0]["kind"] == "question" and "iuqerf" in doc["done"][0]["answer"],
            "the answer is recorded as a question turn",
        )
        sent.clear()
        ok, msg, more = w.run_revdeck_followup(sha, "embedded")
        doc = json.loads((td / f"{sha}_ghidra.json").read_text())["revdeck"]["followups"]
        check(
            not sent
            and doc["status"] == "awaiting"
            and doc["pending"][0]["tool"] == "decompile_function",
            "in manual mode the unapproved step waits; no verdict is written without 'finish'",
        )

        # A question on a finished run (budget spent, verdict written) gets one
        # more turn; the verdict is not rewritten.
        sha2 = "e" * 64
        done = [
            {"index": 1, "kind": "step", "status": "done", "step": dict(STEP_A), "answer": "x"},
            {
                "index": 2,
                "kind": "synthesis",
                "status": "done",
                "step": {"tool": "synthesis"},
                "answer": "verdict",
            },
        ]
        path2 = _doc(
            td,
            sha2,
            {
                "status": "queued",
                "mode": "auto",
                "budget": dict(budget),
                "used": {"turns": 4, "seconds": 135, "tokens_estimated": 3954},
                "done": done,
                "pending": [
                    {
                        "tool": "question",
                        "kind": "question",
                        "text": "Kill switch?",
                        "approved": True,
                    }
                ],
            },
        )
        seeded = json.loads(path2.read_text())
        seeded["revdeck"].update(
            answer="# Consolidated verdict",
            verdict_source="synthesis",
            initial_answer="first answer",
        )
        path2.write_text(json.dumps(seeded))
        ok, msg, more = w.run_revdeck_followup(sha2, "embedded")
        doc = json.loads((td / f"{sha2}_ghidra.json").read_text())["revdeck"]["followups"]
        check(
            ok
            and sent
            and doc["done"][-1]["kind"] == "question"
            and doc["budget"]["turns"] == 5
            and not doc.get("not_run"),
            "a question on a spent budget runs: the budget grows by one turn",
        )
        sent.clear()
        w.run_revdeck_followup(sha2, "embedded")
        doc = json.loads((td / f"{sha2}_ghidra.json").read_text())["revdeck"]["followups"]
        rd = json.loads((td / f"{sha2}_ghidra.json").read_text())["revdeck"]
        check(
            not sent
            and sum(d["kind"] == "synthesis" for d in doc["done"]) == 1
            and doc["status"] == "done"
            and rd["answer"] == "# Consolidated verdict"
            and rd["verdict_source"] == "synthesis",
            "the written verdict is kept, not replaced by the fallback verdict",
        )
        check(
            "verdict written before stands" in doc["stop_reason"],
            "the stop reason says the question was answered",
        )


if __name__ == "__main__":
    test_validation()
    test_apply()
    test_drain_markers_and_manual_wait()
    test_question_turn_and_manual_gate()
    if fails:
        print(f"\n{len(fails)} failure(s)")
        sys.exit(1)
    print("\nall interactive revdeck tests passed")
