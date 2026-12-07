#!/usr/bin/env python3
"""activation-proxy.py: allow-list HTTP proxy for activating win11-cape (#4049).

The image is built and activated with no route out (QEMU user networks with
restrict=on). Windows activation is the one thing it needs from outside: an
evaluation installed offline stays unactivated and shuts down every hour.
During activate-golden.py's activation boot, QEMU's guestfwd hands the guest
one address (10.0.5.4:3128) whose connections are piped to this proxy on
127.0.0.1. It lets through only:

  * CONNECT host:443 and plain http://host/ (GET/HEAD, port 80, for CRLs)
  * where host is one of ALLOWED or a subdomain of one of them

and refuses everything else with 403. Every request, allowed or not, is one
JSON line in the log. activate-golden.py starts it and stops it with the
activation boot. Stdlib only.

Usage: activation-proxy.py --log FILE [--port 3128]
"""

import argparse
import json
import select
import socket
import socketserver
import sys
import threading
import time
from urllib.parse import urlsplit

# Windows licensing (SLS activation/validation), the Microsoft licensing
# service, and the certificate revocation lists their TLS chains point at.
ALLOWED = (
    "sls.microsoft.com",
    "licensing.mp.microsoft.com",
    "crl.microsoft.com",
    "www.microsoft.com",
)

lock = threading.Lock()
log_file = None


def log(**entry):
    entry["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with lock:
        log_file.write(json.dumps(entry, sort_keys=True) + "\n")
        log_file.flush()


def allowed(host):
    host = host.lower().rstrip(".")
    return any(host == a or host.endswith("." + a) for a in ALLOWED)


def pipe(a, b):
    sockets = [a, b]
    while True:
        readable, _, errored = select.select(sockets, [], sockets, 300)
        if errored or not readable:
            return
        for s in readable:
            data = s.recv(65536)
            if not data:
                return
            (b if s is a else a).sendall(data)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline(8192).decode("latin-1").strip()
        headers = []
        while True:
            h = self.rfile.readline(8192)
            if h in (b"\r\n", b"\n", b""):
                break
            headers.append(h)
        try:
            method, target, version = line.split(" ", 2)
        except ValueError:
            log(verdict="bad-request", line=line[:200])
            return
        if method == "CONNECT":
            host, _, port = target.rpartition(":")
            if port != "443" or not allowed(host):
                log(verdict="denied", method=method, target=target)
                self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            try:
                upstream = socket.create_connection((host, 443), timeout=20)
            except OSError as error:
                log(verdict="upstream-error", method=method, target=target, error=str(error))
                self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return
            log(verdict="allowed", method=method, target=target)
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            with upstream:
                pipe(self.connection, upstream)
            return
        url = urlsplit(target)
        if (
            method not in ("GET", "HEAD")
            or url.scheme != "http"
            or (url.port or 80) != 80
            or not allowed(url.hostname or "")
        ):
            log(verdict="denied", method=method, target=target[:300])
            self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        path = url.path or "/"
        if url.query:
            path += "?" + url.query
        request = f"{method} {path} HTTP/1.0\r\nHost: {url.hostname}\r\n".encode()
        for h in headers:
            name = h.split(b":", 1)[0].strip().lower()
            if name not in (b"host", b"proxy-connection", b"connection", b"keep-alive"):
                request += h
        request += b"Connection: close\r\n\r\n"
        try:
            with socket.create_connection((url.hostname, 80), timeout=20) as upstream:
                upstream.sendall(request)
                log(verdict="allowed", method=method, target=target[:300])
                while True:
                    data = upstream.recv(65536)
                    if not data:
                        break
                    self.wfile.write(data)
        except OSError as error:
            log(verdict="upstream-error", method=method, target=target[:300], error=str(error))


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    global log_file
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", required=True)
    parser.add_argument("--port", type=int, default=3128)
    args = parser.parse_args()
    log_file = open(args.log, "a", encoding="utf-8")
    log(verdict="start", listen=f"127.0.0.1:{args.port}", allowed=list(ALLOWED))
    with Server(("127.0.0.1", args.port), Handler) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
