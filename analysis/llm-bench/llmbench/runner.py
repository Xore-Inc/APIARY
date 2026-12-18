"""Run suites against the benchmark Ollama while holding a GPU lease."""

from __future__ import annotations

import json
import re
import statistics
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import gpu
from .ollama import ChatResult, Client, Stopped


def slug(model: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", model)[-120:]


def pct(values: list[float], q: float) -> float | None:
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return None
    k = min(len(vals) - 1, max(0, round(q * (len(vals) - 1))))
    return round(vals[k], 3)


class Watcher:
    """Polls the lease in the background so the request path never waits on
    Elasticsearch: `reason` is set the moment the card has to go back."""

    def __init__(self, lease, interval: float):
        self.lease, self.interval = lease, interval
        self.reason: str | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _run(self):
        while not self._stop.is_set():
            r = self.lease.should_yield(force=True)
            if r:
                self.reason = r
                return
            self._stop.wait(self.interval)

    def start(self):
        self.reason = None
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=30)


class Session:
    """One model loaded on the benchmark Ollama inside lease windows. Takes
    care of yielding and coming back: a case cut off by a yield is re-run."""

    def __init__(
        self,
        client: Client,
        lease,
        model: str,
        num_ctx: int,
        log: Callable[[str], None] = print,
        poll_s: float = 10.0,
    ):
        self.client, self.lease, self.model, self.num_ctx, self.log = (
            client,
            lease,
            model,
            num_ctx,
            log,
        )
        self.poll_s = poll_s
        self.watcher: Watcher | None = None
        self.sampler: gpu.PeakSampler | None = None
        self.peaks: list[int] = []
        self.baseline_mib: int | None = None
        self.load_s: list[float] = []
        self.placement: dict = {}
        self.yields: list[str] = []
        self.tainted = 0

    def _open_window(self):
        if self.lease is not None:
            if not self.lease.acquire(model=self.model):
                raise RuntimeError("could not get a GPU lease")
        self.client.unload_all()
        used = gpu.nvidia_used_total_mib()
        self.baseline_mib = used[0] if used else None
        self.sampler = gpu.PeakSampler().start()
        self.load_s.append(self.client.load(self.model, self.num_ctx))
        self.placement = gpu.placement(self.client.ps(), self.model)
        if self.lease is not None:
            self.watcher = Watcher(self.lease, self.poll_s).start()

    def _close_window(self, reason: str = ""):
        if self.watcher:
            self.watcher.stop()
            self.watcher = None
        if self.sampler:
            self.peaks.append(self.sampler.stop())
            self.sampler = None
        self.client.unload_all()
        # A clean end keeps the lease for the next model (the window bound
        # still applies); only a yield gives the card back here.
        if self.lease is not None and reason:
            self.lease.release(reason)
        if reason:
            self.yields.append(reason)

    def __enter__(self):
        self._open_window()
        return self

    def __exit__(self, *exc):
        self._close_window()

    def stop_requested(self) -> bool:
        return bool(self.watcher and self.watcher.reason)

    def heartbeat(self):
        if self.lease is not None:
            self.lease.heartbeat(self.model)

    def chat(self, **kwargs) -> ChatResult:
        """chat() that survives yields: on a yield, give the card back, wait
        for the next window, reload, and ask again from scratch. Every
        request uses the session's num_ctx: a different value would make
        Ollama reload the model at that size behind our back."""
        kwargs["options"] = {**(kwargs.get("options") or {}), "num_ctx": self.num_ctx}
        while True:
            if self.stop_requested():
                reason = self.watcher.reason if self.watcher else "stop"
                self.log(f"[run] yielding the GPU: {reason}")
                self._close_window(reason)
                self._open_window()
                continue
            self.heartbeat()
            try:
                res = self.client.chat(self.model, should_stop=self.stop_requested, **kwargs)
            except Stopped:
                continue
            if (
                res.error
                and "does not support thinking" in res.error
                and kwargs.get("think") is not None
            ):
                kwargs = {**kwargs, "think": None}
                continue
            if self.lease is not None and self.lease.live_busy():
                # Something loaded a model on the live Ollama while this case
                # ran: the card was shared, so the timings are not this
                # model's. Empty it again and repeat the case.
                self.tainted += 1
                self.log(
                    f"[run] live Ollama busy during a case ({self.lease.live_busy()}); re-running it"
                )
                if self.tainted > 5:
                    self._close_window("live Ollama kept loading models during the window")
                    self._open_window()
                    self.tainted = 0
                else:
                    self.lease.settle()
                continue
            return res

    def resources(self) -> dict:
        peaks = self.peaks + ([self.sampler.peak_mib] if self.sampler else [])
        peak = max(peaks) if peaks else None
        return {
            **self.placement,
            "peak_vram_mib": peak,
            "baseline_vram_mib": self.baseline_mib,
            "peak_vram_over_baseline_mib": (peak - self.baseline_mib)
            if peak is not None and self.baseline_mib is not None
            else None,
            "load_s": round(statistics.median(self.load_s), 2) if self.load_s else None,
            "windows": len(self.peaks) + (1 if self.sampler else 0),
            "yields": list(self.yields),
        }


def latency_summary(metrics: list[dict]) -> dict:
    ok = [m for m in metrics if not m.get("error")]
    return {
        "requests": len(metrics),
        "request_errors": len(metrics) - len(ok),
        "ttft_p50_s": pct([m.get("ttft_s") for m in ok], 0.5),
        "ttft_p95_s": pct([m.get("ttft_s") for m in ok], 0.95),
        "e2e_p50_s": pct([m.get("e2e_s") for m in ok], 0.5),
        "e2e_p95_s": pct([m.get("e2e_s") for m in ok], 0.95),
        "gen_tps_mean": round(statistics.mean([m["gen_tps"] for m in ok if m.get("gen_tps")]), 2)
        if any(m.get("gen_tps") for m in ok)
        else None,
        "prefill_tps_mean": round(
            statistics.mean([m["prefill_tps"] for m in ok if m.get("prefill_tps")]), 1
        )
        if any(m.get("prefill_tps") for m in ok)
        else None,
        "context_max_tokens": max((m.get("context_tokens") or 0 for m in ok), default=0),
        "output_tokens_mean": round(statistics.mean([m.get("output_tokens") or 0 for m in ok]), 1)
        if ok
        else None,
    }


def run_single_turn_suite(
    mod,
    suite: dict,
    client: Client,
    lease,
    model: str,
    out_dir: Path,
    ctx,
    num_ctx: int,
    log=print,
    limit: int | None = None,
) -> dict:
    """Event and Ghidra triage: one request per case, scored by the suite."""
    cases = suite["cases"][:limit] if limit else suite["cases"]
    out_dir.mkdir(parents=True, exist_ok=True)
    rows_path = out_dir / f"{slug(model)}.jsonl"
    results, metrics = [], []
    started = time.time()
    with Session(client, lease, model, num_ctx, log) as sess, rows_path.open("w") as rows:
        for i, case in enumerate(cases, 1):
            req = mod.request(case, ctx)
            res = sess.chat(
                messages=req["messages"],
                fmt=req.get("format"),
                options=req["options"],
                think=req.get("think"),
                tools=req.get("tools"),
            )
            m = res.metrics()
            sc = (
                mod.score(case, res.content, ctx)
                if not res.error
                else {"score": 0.0, "json_valid": False, "schema_valid": False}
            )
            row = {
                "case": case["id"],
                "metrics": m,
                "score": sc,
                "output": res.content[:12000],
                "thinking_chars": len(res.thinking),
            }
            rows.write(json.dumps(row) + "\n")
            rows.flush()
            results.append(row)
            metrics.append(m)
            if i % 10 == 0:
                log(f"[run] {model} {mod.SUITE}: {i}/{len(cases)}")
        resources = sess.resources()
    summary = {
        "suite": mod.SUITE,
        "suite_version": suite.get("version"),
        "model": model,
        "num_ctx": num_ctx,
        "wall_s": round(time.time() - started, 1),
        **mod.summarize(results),
        **latency_summary(metrics),
        **resources,
    }
    (out_dir / f"{slug(model)}.summary.json").write_text(json.dumps(summary, indent=1))
    log(
        f"[run] {model} {mod.SUITE}: quality {summary.get('quality')} schema {summary.get('schema_valid')} "
        f"e2e p50 {summary.get('e2e_p50_s')}s gen {summary.get('gen_tps_mean')} tok/s "
        f"peak {summary.get('peak_vram_mib')} MiB gpu {summary.get('gpu_fraction')}"
    )
    return summary


def model_info(client: Client, model: str) -> dict[str, Any]:
    try:
        d = client.show(model)
    except Exception:  # noqa: BLE001
        return {}
    details = d.get("details") or {}
    info = d.get("model_info") or {}
    arch = info.get("general.architecture", "")
    return {
        "family": details.get("family"),
        "parameter_size": details.get("parameter_size"),
        "quantization": details.get("quantization_level"),
        "architecture": arch,
        "native_context": info.get(f"{arch}.context_length"),
        "capabilities": d.get("capabilities"),
    }
