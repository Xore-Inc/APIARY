"""mitmproxy addon for the detonation gateway (#4102 phase 3, #4159).

Runs inside the gateway's mitmdump (transparent mode). It does two things and
nothing else:

* records every completed HTTP exchange, every failed one and every TLS
  handshake the guest refused or the server refused, as one JSON object per
  line in the run's netgw output directory. The export step turns these into
  the run report's HTTP tab, with every header in full;
* in the fake-internet modes (NETGW_PIN_UPSTREAM set), points every upstream
  connection at the gateway's own INetSim, whatever address the guest dialed,
  so intercepted traffic never leaves the gateway namespace.

The SSL key log is written by mitmproxy itself (SSLKEYLOGFILE).
"""

import base64
import hashlib
import json
import os
import time

from cryptography import x509
from mitmproxy import certs, ctx

PREVIEW_BYTES = 4096


def _tolerate_bad_extensions(name, empty):
    """The server writes its own certificate. cryptography parses all extensions
    at once and refuses a malformed one (51.0: also an empty subjectAltName);
    mitmproxy lets that ValueError end the handshake with the guest, so the
    connection would be lost. Read such a certificate as having no such field."""
    original = getattr(certs.Cert, name).fget

    def read(self):
        try:
            return original(self)
        except ValueError:
            return empty()

    setattr(certs.Cert, name, property(read))


_tolerate_bad_extensions("altnames", lambda: x509.GeneralNames([]))
_tolerate_bad_extensions("crl_distribution_points", list)


def _headers(message):
    return [[k.decode("latin-1"), v.decode("latin-1")] for k, v in message.headers.fields]


def _body(message):
    try:
        raw = message.raw_content or b""
    except Exception:  # noqa: BLE001 - a body that cannot be read is recorded as empty
        raw = b""
    try:
        decoded = message.get_content(strict=False) or b""
    except Exception:  # noqa: BLE001
        decoded = raw
    return {
        "size": len(raw),
        "decoded_size": len(decoded),
        "sha256": hashlib.sha256(raw).hexdigest() if raw else "",
        "preview_b64": base64.b64encode(decoded[:PREVIEW_BYTES]).decode(),
        "truncated": len(decoded) > PREVIEW_BYTES,
    }


class Netgw:
    def __init__(self):
        self.path = ""
        self.pin = os.environ.get("NETGW_PIN_UPSTREAM", "")
        self.first = None

    def load(self, loader):
        loader.add_option("netgw_out", str, "", "JSON lines file for the decoded flows")

    def configure(self, updated):
        self.path = ctx.options.netgw_out

    def _emit(self, record):
        if not self.path:
            return
        if self.first is None:
            self.first = record.get("ts_start") or time.time()
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    def server_connect(self, data):
        if self.pin:
            data.server.address = (self.pin, data.server.address[1])

    def response(self, flow):
        self._flow(flow, None)

    def error(self, flow):
        self._flow(flow, flow.error.msg if flow.error else "error")

    def _flow(self, flow, error):
        request = flow.request
        response = flow.response
        client = flow.client_conn
        self._emit(
            {
                "kind": "http",
                "ts_start": request.timestamp_start,
                "ts_end": (response.timestamp_end if response else None) or request.timestamp_end,
                "client": f"{client.peername[0]}:{client.peername[1]}" if client.peername else "",
                "server_addr": f"{flow.server_conn.peername[0]}:{flow.server_conn.peername[1]}"
                if flow.server_conn and flow.server_conn.peername
                else "",
                "sni": client.sni or "",
                "tls_version": client.tls_version or "",
                "cipher": client.cipher or "",
                "http_version": request.http_version,
                "method": request.method,
                "scheme": request.scheme,
                "host": request.pretty_host,
                "port": request.port,
                "path": request.path,
                "url": request.pretty_url,
                "status": response.status_code if response else 0,
                "reason": response.reason if response else "",
                "content_type": (response.headers.get("content-type", "") if response else ""),
                "request_headers": _headers(request),
                "response_headers": _headers(response) if response else [],
                "request_body": _body(request),
                "response_body": _body(response) if response else {"size": 0},
                "error": error or "",
            }
        )

    def _tls_failure(self, data, side):
        conn = data.conn
        self._emit(
            {
                "kind": f"tls_failed_{side}",
                "ts_start": time.time(),
                "sni": getattr(conn, "sni", "") or "",
                "client": f"{data.context.client.peername[0]}:{data.context.client.peername[1]}"
                if data.context.client.peername
                else "",
                "error": getattr(data, "error", "") or "",
            }
        )

    def tls_failed_client(self, data):
        self._tls_failure(data, "client")

    def tls_failed_server(self, data):
        self._tls_failure(data, "server")


addons = [Netgw()]
