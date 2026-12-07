"""GPU telemetry: peak VRAM while a model runs, and where its weights live."""

from __future__ import annotations

import subprocess
import threading
import time


def nvidia_used_total_mib() -> tuple[int, int] | None:
    try:
        out = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.used,memory.total", "--format=csv,noheader,nounits"],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.splitlines()[0]
        used, total = (int(x.strip()) for x in out.split(","))
        return used, total
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return None


class PeakSampler:
    """Samples nvidia-smi in the background; `peak_mib` is the highest
    memory.used seen between start() and stop()."""

    def __init__(self, interval: float = 0.5, probe=nvidia_used_total_mib):
        self.interval, self.probe = interval, probe
        self.peak_mib = 0
        self.total_mib = 0
        self.samples = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _run(self) -> None:
        while not self._stop.is_set():
            got = self.probe()
            if got:
                self.peak_mib = max(self.peak_mib, got[0])
                self.total_mib = got[1]
                self.samples += 1
            self._stop.wait(self.interval)

    def start(self) -> PeakSampler:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> int:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        return self.peak_mib

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()


def placement(ps_models: list[dict], model: str) -> dict:
    """GPU-only vs offloaded for `model`, from Ollama's /api/ps."""
    for m in ps_models:
        if (m.get("name") or m.get("model")) == model:
            size = int(m.get("size") or 0)
            vram = int(m.get("size_vram") or 0)
            frac = round(vram / size, 3) if size else None
            return {
                "loaded_mib": size // (1 << 20),
                "vram_mib": vram // (1 << 20),
                "gpu_fraction": frac,
                "fully_on_gpu": bool(size) and vram >= size,
                "context_length": m.get("context_length"),
            }
    return {
        "loaded_mib": None,
        "vram_mib": None,
        "gpu_fraction": None,
        "fully_on_gpu": False,
        "context_length": None,
    }


def wait_free(min_free_mib: int, timeout_s: float = 120, probe=nvidia_used_total_mib) -> bool:
    deadline = time.monotonic() + timeout_s
    while True:
        got = probe()
        if got is None or got[1] - got[0] >= min_free_mib:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(2)
