"""Hold the shared GPU only while nothing live needs it.

The benchmark never competes with production for the RTX 4000 Ada. It takes
the card through the shared GPU queue (gpu_queue.create_lease), which is what
makes every live consumer step aside without knowing about benchmarks:

* llm-worker skips its cycles while any queue job is running;
* the drainer asks a running lease to yield before it starts a queued job,
  and its stale sweep releases a lease whose holder stopped heartbeating.

In return the holder gives the card back at the first sign of live demand:
anything queued, any other running job, an abort request from the drainer or
an operator (the dashboard's queue view can abort it like any job), a model
resident in the live Ollama (a caller that bypassed the queue), or the end
of its window. Windows are bounded and separated by a gap so llm-worker's
backlog drains between them.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import threading
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_gpu_queue():
    """The canonical analysis/gpu-queue/gpu_queue.py (stdlib only)."""
    path = Path(
        os.environ.get("LLMBENCH_GPU_QUEUE", HERE.parent.parent / "gpu-queue" / "gpu_queue.py")
    )
    spec = importlib.util.spec_from_file_location("gpu_queue", path)
    mod = importlib.util.module_from_spec(spec)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    sys.modules.setdefault("gpu_queue", mod)
    spec.loader.exec_module(mod)
    mod = sys.modules["gpu_queue"]
    direct = os.environ.get("LLMBENCH_ES_DIRECT", "")
    if direct and not getattr(mod, "_llmbench_direct", False):
        # Host side: TLS straight to the shim instead of a curl container per
        # call (those time out under load and made the lease yield for no
        # reason). Same user (the GPU queue's curl config), CA and SNI.
        from .es import _Direct

        mod._request = _Direct(
            direct,
            os.environ.get(
                "GPU_QUEUE_ES_CURL_CONFIG", "/etc/apiary/es-clients/apiary-gpu-queue.curlrc"
            ),
        )._request
        mod._llmbench_direct = True
    return mod


def live_resident(live_base: str) -> list[str]:
    """Models resident in the live Ollama right now ([] when unreachable)."""
    if not live_base:
        return []
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"{live_base.rstrip('/')}/api/ps", timeout=10) as r:
            models = json.loads(r.read()).get("models") or []
        return [m.get("name") or m.get("model") for m in models if isinstance(m, dict)]
    except (OSError, ValueError):
        return []


def unload_live(live_base: str, names: list[str]) -> None:
    """keep_alive 0 on the live Ollama: frees VRAM, never touches model files."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for name in names:
        req = urllib.request.Request(
            f"{live_base.rstrip('/')}/api/generate",
            method="POST",
            data=json.dumps({"model": name, "keep_alive": 0}).encode(),
        )
        req.add_header("Content-Type", "application/json")
        try:
            with opener.open(req, timeout=60) as r:
                r.read()
        except OSError:
            pass


class Lease:
    def __init__(
        self,
        es_host: str,
        run_id: str,
        *,
        queue=None,
        live_base: str = "",
        window_s: int = 1800,
        gap_s: int = 600,
        heartbeat_s: int = 60,
        poll_s: int = 10,
        needed_mib: int = 18000,
        log: Callable[[str], None] = print,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        resident: Callable[[str], list[str]] = live_resident,
        unload: Callable[[str, list[str]], None] = unload_live,
        settle_quiet_s: float = 75,
    ):
        self.es_host, self.run_id = es_host, run_id
        self.q = queue or load_gpu_queue()
        self.live_base = live_base
        self.window_s, self.gap_s, self.heartbeat_s, self.poll_s = (
            window_s,
            gap_s,
            heartbeat_s,
            poll_s,
        )
        self.needed_mib = needed_mib
        self.log, self.clock, self.sleep = log, clock, sleep
        self.resident, self.unload = resident, unload
        self.settle_quiet_s = settle_quiet_s
        self._lock = threading.Lock()
        self.job_id: str | None = None
        self.acquired_at = 0.0
        self.released_at: float | None = None
        self._beat_at = 0.0
        self._checked_at = 0.0
        self._yield_reason: str | None = None
        self.windows = 0
        self.yields: list[str] = []

    # -- queue state -----------------------------------------------------
    def _live_demand(self) -> str | None:
        queued = self.q.list_queue(self.es_host, status="queued", size=20)
        if queued:
            j = queued[0]
            return f"queued {j.get('job_type')} job {j.get('_id')}"
        others = [
            j
            for j in self.q.list_queue(self.es_host, status="running", size=20)
            if j.get("_id") != self.job_id
        ]
        if others:
            j = others[0]
            return f"running {j.get('job_type')} job {j.get('_id')}"
        return None

    @property
    def held(self) -> bool:
        return self.job_id is not None

    # -- lifecycle -------------------------------------------------------
    def acquire(self, max_wait_s: float = 6 * 3600, model: str = "") -> bool:
        """Block until the queue is idle (and the gap since the last window
        has passed), then take the lease and empty the live Ollama."""
        if self.held:
            return True
        deadline = self.clock() + max_wait_s
        while True:
            gap_left = (
                0.0 if self.released_at is None else self.gap_s - (self.clock() - self.released_at)
            )
            demand = None
            if gap_left <= 0:
                try:
                    demand = self._live_demand()
                except Exception as exc:  # noqa: BLE001 - an unreadable queue means "not idle"
                    demand = f"queue unreadable ({type(exc).__name__})"
            if gap_left <= 0 and demand is None:
                break
            if self.clock() >= deadline:
                self.log(f"[lease] gave up waiting for an idle GPU queue ({demand or 'gap'})")
                return False
            self.sleep(
                max(1.0, min(self.poll_s * 3, gap_left if gap_left > 0 else self.poll_s * 3))
            )
        self.job_id = self.q.create_lease(
            self.es_host,
            f"llm-bench:{self.run_id}",
            self.needed_mib,
            ttl_seconds=self.window_s,
            model=model,
            payload={"run_id": self.run_id},
        )
        self.acquired_at = self._beat_at = self._checked_at = self.clock()
        self._yield_reason = None
        self.windows += 1
        self.log(f"[lease] acquired {self.job_id} (window {self.windows}, up to {self.window_s}s)")
        self.settle()
        return True

    def settle(self, quiet_s: float | None = None, max_s: float = 420) -> bool:
        """Empty the live Ollama and wait until it stays empty.

        llm-worker reads the queue once per cycle (POLL_INTERVAL, 60 s by
        default) and a cycle already under way keeps sending until it ends,
        reloading the model we just unloaded. Only a quiet stretch longer
        than one poll interval proves it has seen the lease."""
        quiet_s = self.settle_quiet_s if quiet_s is None else quiet_s
        deadline = self.clock() + max_s
        quiet_since = None
        while self.clock() < deadline:
            names = self.resident(self.live_base)
            if names:
                self.unload(self.live_base, names)
                quiet_since = None
            else:
                quiet_since = quiet_since if quiet_since is not None else self.clock()
                if self.clock() - quiet_since >= quiet_s:
                    return True
            self.sleep(3)
        self.log(f"[lease] live Ollama did not stay empty for {quiet_s}s within {max_s}s")
        return False

    def heartbeat(self, model: str | None = None) -> None:
        with self._lock:
            if self.held and self.clock() - self._beat_at >= self.heartbeat_s:
                self._beat_at = self.clock()
                try:
                    self.q.heartbeat_lease(self.es_host, self.job_id, model)
                except Exception as exc:  # noqa: BLE001
                    self.log(f"[lease] heartbeat failed ({type(exc).__name__}); will retry")
                    self._beat_at = 0.0

    def live_busy(self) -> list[str]:
        """Models resident in the live Ollama (cheap: one local HTTP call)."""
        return self.resident(self.live_base) if self.held else []

    def should_yield(self, force: bool = False) -> str | None:
        """Why the card must go back now, or None. Cheap to call between
        chunks: the queue is only read every poll_s seconds."""
        if not self.held:
            return "no lease held"
        if self._yield_reason:
            return self._yield_reason
        if self.clock() - self.acquired_at >= self.window_s:
            self._yield_reason = f"window of {self.window_s}s used up"
            return self._yield_reason
        if not force and self.clock() - self._checked_at < self.poll_s:
            return None
        self._checked_at = self.clock()
        self.heartbeat()
        try:
            job = self.q.get_job(self.es_host, self.job_id)
            if job is None or job.get("status") != "running":
                reason = "lease document gone or no longer running"
            elif job.get("abort_requested"):
                reason = "abort requested (drainer or operator)"
            else:
                reason = self._live_demand()
            if reason is None:
                names = self.resident(self.live_base)
                if names:
                    reason = f"live Ollama loaded {', '.join(names)} outside the queue"
        except Exception as exc:  # noqa: BLE001 - cannot see the queue: give way
            reason = f"queue unreadable ({type(exc).__name__})"
        self._yield_reason = reason
        return reason

    def release(self, reason: str = "") -> None:
        if not self.held:
            return
        status = "aborted" if reason.startswith("abort") else "completed"
        try:
            self.q.update_status(
                self.es_host, self.job_id, status, error=(f"yielded: {reason}" if reason else None)
            )
        except Exception as exc:  # noqa: BLE001 - the drainer's sweep releases it anyway
            self.log(
                f"[lease] release write failed ({type(exc).__name__}); the stale sweep will release it"
            )
        self.log(
            f"[lease] released {self.job_id} after {int(self.clock() - self.acquired_at)}s"
            + (f" ({reason})" if reason else "")
        )
        if reason:
            self.yields.append(reason)
        self.job_id = None
        self.released_at = self.clock()
