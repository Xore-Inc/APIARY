"""Read-only Elasticsearch access for suite builders.

Reuses gpu_queue's transport (in-container urllib, or on the host a
throwaway curl container on the ES client network with a root-only curl
config), so the builders need no ES client and no credential handling of
their own. Point GPU_QUEUE_ES_CURL_CONFIG at a user that may read the
source indices; the values are never printed.
"""

from __future__ import annotations

from typing import Iterator

from .lease import load_gpu_queue


class ES:
    def __init__(self, host: str, queue=None):
        self.host = host
        self.q = queue or load_gpu_queue()

    def search(self, index: str, body: dict) -> dict:
        return self.q._request(self.host, "POST", f"/{index}/_search", body)

    def scan(self, index: str, query: dict, size: int = 1000, source: list[str] | None = None) -> Iterator[dict]:
        body: dict = {"size": size, "query": query, "sort": ["_doc"]}
        if source is not None:
            body["_source"] = source
        res = self.q._request(self.host, "POST", f"/{index}/_search?scroll=2m", body)
        scroll_id = res.get("_scroll_id")
        try:
            while True:
                hits = res.get("hits", {}).get("hits", [])
                if not hits:
                    break
                yield from hits
                res = self.q._request(self.host, "POST", "/_search/scroll",
                                      {"scroll": "2m", "scroll_id": scroll_id})
                scroll_id = res.get("_scroll_id", scroll_id)
        finally:
            if scroll_id:
                try:
                    self.q._request(self.host, "DELETE", "/_search/scroll", {"scroll_id": scroll_id})
                except Exception:  # noqa: BLE001 - scrolls expire on their own
                    pass
