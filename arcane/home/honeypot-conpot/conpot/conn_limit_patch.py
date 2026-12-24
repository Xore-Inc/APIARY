#!/usr/bin/env python3
"""Bound client connections in Conpot's asyncio TCP server.

Apply after proxy_patch.py. Three bounds in the accept loop: connection handlers
get a thread pool of their own, one source address gets a number of concurrent
connections, and one connection gets a longest life. The source address is the
one proxy_patch.py reads from the PROXY header.

The defaults are far above what a client needs: 32 is the size of the pool all
connections shared before, so below it nothing behaves differently.
"""

from pathlib import Path

MARKER = "honeypot-stack: connection limits (conpot/conn_limit_patch.py)"
TARGET = Path("/usr/local/lib/python3.15/site-packages/conpot/utils/asyncio_serve.py")

HELPER = f'''
# --- {MARKER} ---
import concurrent.futures as _limit_futures
import os as _limit_os
import threading as _limit_threading

_CONN_PER_SOURCE = int(_limit_os.environ.get("CONPOT_CONN_PER_SOURCE", "32"))
_CONN_LIFETIME = float(_limit_os.environ.get("CONPOT_CONN_LIFETIME", "3600"))
_CONN_POOL = _limit_futures.ThreadPoolExecutor(
    max_workers=int(_limit_os.environ.get("CONPOT_CONN_THREADS", "512")),
    thread_name_prefix="conn",
)
_conn_count: dict = {{}}
_conn_lock = _limit_threading.Lock()


class _ConpotLimited:
    """Stands in for a protocol server for one connection."""

    def __init__(self, handler_obj):
        self.handler_obj = handler_obj

    def handle(self, conn, peer):
        source = peer[0]
        with _conn_lock:
            if _conn_count.get(source, 0) >= _CONN_PER_SOURCE:
                logging.getLogger(__name__).info("connection limit for %s", source)
                return None
            _conn_count[source] = _conn_count.get(source, 0) + 1
        try:
            return self.handler_obj.handle(conn, peer)
        finally:
            with _conn_lock:
                _conn_count[source] -= 1
                if not _conn_count[source]:
                    del _conn_count[source]


def _conpot_end_connection(conn):
    """The handler's next recv() returns end of stream and its thread is free."""
    try:
        conn.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
# --- end {MARKER} ---
'''

OLD_CALL = """        conn.setblocking(True)
        try:
            await loop.run_in_executor(
                None, _conpot_proxy_dispatch, handler_obj, conn, peer
            )"""

NEW_CALL = """        conn.setblocking(True)
        deadline = loop.call_later(_CONN_LIFETIME, _conpot_end_connection, conn)
        try:
            await loop.run_in_executor(
                _CONN_POOL, _conpot_proxy_dispatch, _ConpotLimited(handler_obj), conn, peer
            )"""

OLD_CLOSE = """        finally:
            try:
                conn.close()"""

NEW_CLOSE = """        finally:
            deadline.cancel()
            try:
                conn.close()"""

ANCHOR = "logger = logging.getLogger(__name__)\n"


def apply_patch(target: Path) -> str:
    """Idempotently patch target; returns a one-line status message."""
    text = target.read_text()
    if MARKER in text:
        return f"conn_limit_patch: {target} already patched, skipping"

    for old, label in ((OLD_CALL, "executor call"), (OLD_CLOSE, "close block"), (ANCHOR, "logger")):
        if text.count(old) != 1:
            raise SystemExit(
                f"conn_limit_patch: expected exactly one {label}, refusing to patch blind"
            )
    text = text.replace(OLD_CALL, NEW_CALL, 1)
    text = text.replace(OLD_CLOSE, NEW_CLOSE, 1)
    text = text.replace(ANCHOR, ANCHOR + HELPER, 1)

    target.write_text(text)
    return f"conn_limit_patch: bounded connections in {target}"


if __name__ == "__main__":
    print(apply_patch(TARGET))
