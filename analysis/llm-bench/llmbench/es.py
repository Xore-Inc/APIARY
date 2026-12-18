"""Read-only Elasticsearch access for suite builders.

Reuses gpu_queue's transport (in-container urllib, or on the host a
throwaway curl container on the ES client network with a root-only curl
config), so the builders need no ES client and no credential handling of
their own. Point GPU_QUEUE_ES_CURL_CONFIG at a user that may read the
source indices; the values are never printed.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import re
import socket
import ssl
from collections.abc import Iterator

from .lease import load_gpu_queue


def _curlrc_basic(path: str) -> str:
    """Basic-auth token from a curl config `user = "name:password"` line.
    Read only into memory, never logged."""
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = re.match(r'\s*(?:user|-u)\s*[=\s]\s*"?([^"\n]+)"?\s*$', line)
            if m:
                return base64.b64encode(m.group(1).encode()).decode()
    raise ValueError(f"no user line in {path}")


class _Direct:
    """TLS straight to the ES shim's bridge address (host side): no curl
    container per request, so a full-retention scroll is minutes, not an
    hour. Same CA, same SNI and the same least-privilege user as the curl
    path (LLMBENCH_ES_DIRECT=addr:port, GPU_QUEUE_ES_CURL_CONFIG)."""

    def __init__(self, addr: str, curlrc: str, ca: str = "/etc/apiary/es-ca.crt"):
        host, _, port = addr.rpartition(":")
        self.addr = (host, int(port))
        self.auth = _curlrc_basic(curlrc)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ctx.load_verify_locations(cafile=ca)

    def _request(self, _host: str, method: str, path: str, body: dict | None = None) -> dict:
        sock = socket.create_connection(self.addr, timeout=300)
        conn = http.client.HTTPConnection("elasticsearch", timeout=300)
        conn.sock = self.ctx.wrap_socket(sock, server_hostname="elasticsearch")
        conn.request(
            method,
            path,
            body=json.dumps(body) if body is not None else None,
            headers={"Content-Type": "application/json", "Authorization": "Basic " + self.auth},
        )
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        if resp.status >= 400:
            raise RuntimeError(f"ES {method} {path.split('?')[0]} -> {resp.status}: {data[:200]!r}")
        return json.loads(data)


class ES:
    def __init__(self, host: str, queue=None):
        self.host = host
        direct = os.environ.get("LLMBENCH_ES_DIRECT", "")
        if queue is None and direct:
            queue = _Direct(direct, os.environ.get("GPU_QUEUE_ES_CURL_CONFIG", ""))
        self.q = queue or load_gpu_queue()

    def search(self, index: str, body: dict) -> dict:
        return self.q._request(self.host, "POST", f"/{index}/_search", body)

    def scan(
        self, index: str, query: dict, size: int = 1000, source: list[str] | None = None
    ) -> Iterator[dict]:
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
                res = self.q._request(
                    self.host, "POST", "/_search/scroll", {"scroll": "2m", "scroll_id": scroll_id}
                )
                scroll_id = res.get("_scroll_id", scroll_id)
        finally:
            if scroll_id:
                try:
                    self.q._request(
                        self.host, "DELETE", "/_search/scroll", {"scroll_id": scroll_id}
                    )
                except Exception:  # noqa: BLE001 - scrolls expire on their own
                    pass
