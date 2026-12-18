"""llm-worker yields the GPU while the shared queue holds Ghidra's jobs.

A resident model kept the GPU's headroom out of reach of queued Ghidra
triage for days; the worker now pauses (unloads its model and skips the
cycle) while any job is queued or running, and fails open on a queue it
cannot read.
"""

from __future__ import annotations

import sys
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import requests  # noqa: E402
import worker  # noqa: E402


class GpuQueueCounts(unittest.TestCase):
    def test_counts_waiting_and_running_jobs_separately(self) -> None:
        jobs = {"queued": [{"job_id": "a"}, {"job_id": "b"}], "running": [{"job_id": "c"}]}

        def fake_list(es_host, status=None, job_type=None, size=100):
            return jobs[status]

        with unittest.mock.patch.object(worker.gpu_queue, "list_queue", side_effect=fake_list):
            self.assertEqual(worker.gpu_queue_counts("http://es:9200"), (2, 1))

    def test_an_unreadable_queue_fails_open_to_zero(self) -> None:
        with unittest.mock.patch.object(
            worker.gpu_queue, "list_queue", side_effect=OSError("down")
        ):
            self.assertEqual(worker.gpu_queue_counts("http://es:9200"), (0, 0))


class UnloadOllamaModel(unittest.TestCase):
    def test_asks_ollama_to_evict_the_model(self) -> None:
        with unittest.mock.patch.object(worker.requests, "post") as post:
            worker.unload_ollama_model("http://ollama:11434", "qwen3:14b")
        post.assert_called_once()
        self.assertEqual(post.call_args.args[0], "http://ollama:11434/api/generate")
        self.assertEqual(post.call_args.kwargs["json"], {"model": "qwen3:14b", "keep_alive": 0})

    def test_a_failed_unload_is_not_fatal(self) -> None:
        with unittest.mock.patch.object(
            worker.requests, "post", side_effect=requests.ConnectionError("no route")
        ):
            worker.unload_ollama_model("http://ollama:11434", "qwen3:14b")


if __name__ == "__main__":
    unittest.main()
