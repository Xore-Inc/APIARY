"""Minimal Ollama client that measures what the benchmark reports.

Requests carry keep_alive 5m: long enough between the cases of one run,
short enough that a crashed run cannot pin the card for long (the drainer
only unloads the live Ollama, never this one).

Every request is streamed so time-to-first-token is measured on the client
side, and so a run can be abandoned between chunks when the GPU queue needs
the card back (closing the stream is what makes Ollama cancel the inference
task). Token counts and durations come from Ollama's own final chunk.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

NS = 1_000_000_000


class Stopped(Exception):
    """The caller's stop predicate fired mid-generation."""


@dataclass
class ChatResult:
    content: str = ""
    thinking: str = ""
    tool_calls: list[dict] = field(default_factory=list)
    done_reason: str = ""
    error: str = ""
    ttft_s: float | None = None
    e2e_s: float = 0.0
    load_s: float = 0.0
    prompt_tokens: int = 0
    output_tokens: int = 0
    prefill_s: float = 0.0
    gen_s: float = 0.0

    @property
    def gen_tps(self) -> float | None:
        return round(self.output_tokens / self.gen_s, 2) if self.gen_s > 0 else None

    @property
    def prefill_tps(self) -> float | None:
        return round(self.prompt_tokens / self.prefill_s, 2) if self.prefill_s > 0 else None

    @property
    def context_tokens(self) -> int:
        return self.prompt_tokens + self.output_tokens

    def metrics(self) -> dict[str, Any]:
        return {
            "ttft_s": None if self.ttft_s is None else round(self.ttft_s, 3),
            "e2e_s": round(self.e2e_s, 3),
            "load_s": round(self.load_s, 3),
            "prompt_tokens": self.prompt_tokens,
            "output_tokens": self.output_tokens,
            "context_tokens": self.context_tokens,
            "prefill_tps": self.prefill_tps,
            "gen_tps": self.gen_tps,
            "done_reason": self.done_reason,
            "error": self.error,
        }


def parse_stream(
    lines, on_first_token: Callable[[], None], should_stop: Callable[[], bool] | None
) -> ChatResult:
    """Fold Ollama's NDJSON chat stream into one ChatResult.

    Split out from Client.chat so it can be tested against recorded streams
    without a server."""
    res = ChatResult()
    content: list[str] = []
    thinking: list[str] = []
    first = False
    for raw in lines:
        if should_stop is not None and should_stop():
            raise Stopped()
        line = raw.decode("utf-8", "replace").strip() if isinstance(raw, bytes) else raw.strip()
        if not line:
            continue
        try:
            chunk = json.loads(line)
        except ValueError:
            continue
        if chunk.get("error"):
            res.error = str(chunk["error"])[:500]
            break
        msg = chunk.get("message") or {}
        piece, think = msg.get("content") or "", msg.get("thinking") or ""
        calls = msg.get("tool_calls") or []
        if not first and (piece or think or calls):
            first = True
            on_first_token()
        content.append(piece)
        thinking.append(think)
        res.tool_calls.extend(c for c in calls if isinstance(c, dict))
        if chunk.get("done"):
            res.done_reason = str(chunk.get("done_reason") or "")
            res.prompt_tokens = int(chunk.get("prompt_eval_count") or 0)
            res.output_tokens = int(chunk.get("eval_count") or 0)
            res.prefill_s = (chunk.get("prompt_eval_duration") or 0) / NS
            res.gen_s = (chunk.get("eval_duration") or 0) / NS
            res.load_s = (chunk.get("load_duration") or 0) / NS
            break
    res.content = "".join(content)
    res.thinking = "".join(thinking)
    return res


class Client:
    def __init__(self, base_url: str, timeout: float = 900.0):
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        # No proxies, no redirects: the benchmark Ollama is a local address.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _post(self, path: str, body: dict, timeout: float | None = None):
        req = urllib.request.Request(
            f"{self.base}{path}", data=json.dumps(body).encode(), method="POST"
        )
        req.add_header("Content-Type", "application/json")
        return self._opener.open(req, timeout=timeout or self.timeout)

    def _get(self, path: str, timeout: float = 15) -> dict:
        with self._opener.open(f"{self.base}{path}", timeout=timeout) as r:
            return json.loads(r.read())

    def version(self) -> str:
        return str(self._get("/api/version").get("version", ""))

    def tags(self) -> list[dict]:
        return list(self._get("/api/tags").get("models") or [])

    def ps(self) -> list[dict]:
        return list(self._get("/api/ps").get("models") or [])

    def show(self, model: str) -> dict:
        with self._post("/api/show", {"model": model}, timeout=60) as r:
            return json.loads(r.read())

    def unload(self, model: str) -> None:
        try:
            with self._post("/api/generate", {"model": model, "keep_alive": 0}, timeout=60) as r:
                r.read()
        except (urllib.error.URLError, OSError):
            pass

    def unload_all(self, wait_s: float = 60) -> None:
        for m in self.ps():
            self.unload(m.get("name") or m.get("model"))
        deadline = time.monotonic() + wait_s
        while self.ps() and time.monotonic() < deadline:
            time.sleep(1)

    def load(self, model: str, num_ctx: int, keep_alive: str = "5m") -> float:
        """Load `model` with a `num_ctx` KV cache and return the load time."""
        t0 = time.monotonic()
        with self._post(
            "/api/generate",
            {
                "model": model,
                "prompt": "",
                "keep_alive": keep_alive,
                "options": {"num_ctx": num_ctx},
            },
            timeout=1800,
        ) as r:
            r.read()
        return time.monotonic() - t0

    def chat(
        self,
        model: str,
        messages: list[dict],
        *,
        options: dict | None = None,
        fmt: dict | str | None = None,
        tools: list[dict] | None = None,
        think: bool | str | None = None,
        keep_alive: str = "5m",
        should_stop: Callable[[], bool] | None = None,
    ) -> ChatResult:
        suffix = os.environ.get("LLMBENCH_SYSTEM_SUFFIX", "")
        if suffix and messages and messages[0].get("role") == "system":
            # per-run model adaptation (e.g. a reasoning-strength line for a model whose
            # template has no think switch); recorded in the run notes, never the default
            messages = [
                {**messages[0], "content": messages[0]["content"] + "\n" + suffix},
                *messages[1:],
            ]
        body: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": True,
            "keep_alive": keep_alive,
            "options": options or {},
        }
        if fmt is not None:
            body["format"] = fmt
        if tools:
            body["tools"] = tools
        override = os.environ.get("LLMBENCH_THINK", "").lower()
        if override in ("true", "false"):
            # per-run override of the suites' thinking switch (e.g. to measure a switchable
            # model with thinking on under the same budget); unset by default
            think = override == "true"
        if think is not None:
            body["think"] = think
        t0 = time.monotonic()
        marks: dict[str, float] = {}
        try:
            with self._post("/api/chat", body) as r:
                res = parse_stream(
                    r, lambda: marks.setdefault("first", time.monotonic()), should_stop
                )
        except urllib.error.HTTPError as exc:
            res = ChatResult(
                error=f"HTTP {exc.code}: {exc.read()[:300].decode('utf-8', 'replace')}"
            )
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            res = ChatResult(error=f"{type(exc).__name__}: {exc}"[:300])
        res.e2e_s = time.monotonic() - t0
        if "first" in marks:
            res.ttft_s = marks["first"] - t0
        return res
