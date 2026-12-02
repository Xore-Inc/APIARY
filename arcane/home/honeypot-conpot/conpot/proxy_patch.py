#!/usr/bin/env python3
"""Append a PROXY-protocol v1 shim to Conpot's asyncio TCP accept loop.

Ported for conpot v1.0.0: mushorg/conpot#645 ("migrate from gevent to
asyncio") replaced the gevent `StreamServer` this shim used to patch with
`conpot/utils/asyncio_serve.py`'s `serve_tcp_sync_handler` -- confirmed by
grep: conpot/__init__.py is now just `__version__ = "0.6.0"`, no gevent
import anywhere a TCP listener touches. There is no gevent reactor left to
wedge, so the shim's job is now only to inject the address override before
each protocol's `handle(sock, address)` runs.

`serve_tcp_sync_handler`'s `_run_handler` accepts a connection, flips it to
blocking, and hands it to `loop.run_in_executor(None, handler_obj.handle,
conn, peer)` -- a plain blocking call in a thread-pool thread, so the PROXY
header peek can simply block with a bounded socket timeout, no greenlet
trickery required. This patches that one call site so every TCP protocol
(s7comm, modbus, enip, ftp, http) gets the rewritten peer address with no
change to the individual protocol servers; UDP listeners (snmp/bacnet/ipmi)
use a different code path (`serve_udp_datagram`) and are unaffected, as
before.

Conpot has no PROXY-protocol support, so behind portbridge (VPS ->
WireGuard) every session would be logged from the tunnel peer 10.8.0.1
without this shim. Active only with CONPOT_PROXY_PROTOCOL=1 in the
container environment (unchanged contract from the gevent-era shim).
"""
from pathlib import Path

MARKER = "honeypot-stack: PROXY protocol v1 shim (asyncio, conpot/proxy_patch.py)"
TARGET = Path(
    "/usr/local/lib/python3.15/site-packages/conpot/utils/asyncio_serve.py"
)

HELPER = '''

# --- {marker} ---
# Active only with CONPOT_PROXY_PROTOCOL=1 in the container environment.
import os as _proxy_os

_PROXY_ENABLED = _proxy_os.environ.get("CONPOT_PROXY_PROTOCOL", "0") == "1"
_PROXY_PEEK_TIMEOUT = float(_proxy_os.environ.get("CONPOT_PROXY_PEEK_TIMEOUT", "1.0"))


def _conpot_proxy_peer(sock, address):
    """Peek for a "PROXY TCP4/TCP6 <src> <dst> <sport> <dport>" header
    (emitted by portbridge's ":pp" rules) and return the parsed (ip, port)
    if present, else the original address unchanged. Bounded by
    _PROXY_PEEK_TIMEOUT so a connection with no header (local probes,
    healthchecks) is not held up."""
    import socket as _proxy_socket

    original_timeout = sock.gettimeout()
    try:
        sock.settimeout(_PROXY_PEEK_TIMEOUT)
        peek = sock.recv(5, _proxy_socket.MSG_PEEK)
        if peek != b"PROXY":
            return address
        data = b""
        while not data.endswith(b"\\r\\n") and len(data) < 108:
            chunk = sock.recv(1)
            if not chunk:
                return address
            data += chunk
        f = data.split()
        # PROXY TCP4/TCP6 <src> <dst> <sport> <dport>
        if len(f) >= 6 and f[1] in (b"TCP4", b"TCP6"):
            try:
                return (f[2].decode("ascii"), int(f[4]))
            except ValueError:
                pass
    except Exception:
        pass
    finally:
        try:
            sock.settimeout(original_timeout)
        except Exception:
            pass
    return address


def _conpot_proxy_dispatch(handler_obj, conn, peer):
    """Runs in the executor thread in place of handler_obj.handle: peeks the
    PROXY header (blocking is fine here, this thread owns the connection),
    then calls the real handler with the rewritten peer address."""
    if _PROXY_ENABLED:
        try:
            peer = _conpot_proxy_peer(conn, peer)
        except Exception:
            pass
    return handler_obj.handle(conn, peer)
# --- end {marker} ---
'''.format(marker=MARKER)

OLD_CALL = """    async def _run_handler(conn: socket.socket, peer) -> None:
        # Blocking recv/send/timeouts belong in the worker thread.
        conn.setblocking(True)
        try:
            await loop.run_in_executor(None, handler_obj.handle, conn, peer)"""

NEW_CALL = """    async def _run_handler(conn: socket.socket, peer) -> None:
        # Blocking recv/send/timeouts belong in the worker thread.
        conn.setblocking(True)
        try:
            await loop.run_in_executor(
                None, _conpot_proxy_dispatch, handler_obj, conn, peer
            )"""

def apply_patch(target: Path) -> str:
    """Idempotently patch target; returns a one-line status message.
    Factored out (as json_log_rotation_patch.py does) so
    tests/test_proxy_patch.py can exercise it against a fixture instead of
    only against a live container's real file."""
    text = target.read_text()
    if MARKER in text:
        return f"proxy_patch: {target} already patched, skipping"

    if text.count(OLD_CALL) != 1:
        raise SystemExit(
            "proxy_patch: expected exactly one occurrence of the _run_handler executor call, refusing to patch blind"
        )
    text = text.replace(OLD_CALL, NEW_CALL, 1)

    import_anchor = "from types import SimpleNamespace\n"
    if text.count(import_anchor) != 1:
        raise SystemExit("proxy_patch: import anchor not found, refusing to patch blind")
    text = text.replace(import_anchor, import_anchor + HELPER, 1)

    target.write_text(text)
    return f"proxy_patch: appended asyncio PROXY v1 shim to {target}"


if __name__ == "__main__":
    print(apply_patch(TARGET))
