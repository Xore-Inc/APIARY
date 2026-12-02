#!/usr/bin/env python3
"""Fix a busy-loop DoS in Conpot's s7comm handler, ported for conpot v1.0.0.

s7_server.py still reads each frame with `sock.recv(n, socket.MSG_WAITALL)`
(confirmed against this v1.0.0 checkout: only the `cleanse_byte_string`
anchor the previous patch inserted after is gone -- #637/#645 rewrote the
module's accept loop onto asyncio's `serve_tcp_sync_handler`, but
`handle(sock, address)` itself still runs as a plain blocking call, now in
a thread-pool executor instead of a gevent greenlet).

MSG_WAITALL against a peer that opens a connection and never completes the
requested byte count spins the underlying recv retry loop rather than
blocking cooperatively -- in the old gevent reactor that froze every other
protocol sharing the one event loop (#111); under v1.0.0's thread-pool
executor it instead pins one executor thread per such connection forever,
which still exhausts the pool (default size: `min(32, os.cpu_count() + 4)`)
given enough concurrent bad connections, so the fix is still worth having.

This patch replaces both MSG_WAITALL reads with a manual accumulate-until-n
loop using plain sock.recv() -- the handler's own `sock.settimeout(self.timeout)`
at the top of handle() still bounds a peer that goes silent, raising
socket.timeout into the handler's existing `except socket.timeout` clause
instead of spinning.
"""
from pathlib import Path

MARKER = "honeypot-stack: s7comm MSG_WAITALL patch"
TARGET = Path(
    "/usr/local/lib/python3.15/site-packages/conpot/protocols/s7comm/s7_server.py"
)

HELPER = '''

# --- {marker} (conpot/s7comm_patch.py) ---
# See #111: MSG_WAITALL is not safe against a connection that never
# completes its requested byte count -- it can only block, never return a
# partial read short of the full amount, so a peer that trickles bytes or
# stops mid-frame pins the recv loop (and, under v1.0.0's thread-pool
# executor, the worker thread serving it) forever.
def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf
# --- end {marker} ---
'''.format(marker=MARKER)

text = TARGET.read_text()
if MARKER in text:
    print(f"s7comm_patch: {TARGET} already patched, skipping")
else:
    anchor = "logger = logging.getLogger(__name__)\n"
    if text.count(anchor) != 1:
        raise SystemExit("s7comm_patch: anchor line not found, refusing to patch blind")
    text = text.replace(anchor, anchor + HELPER, 1)

    old_first = "data = sock.recv(4, socket.MSG_WAITALL)"
    old_second = "data += sock.recv(length - 4, socket.MSG_WAITALL)"
    if text.count(old_first) != 1 or text.count(old_second) != 1:
        raise SystemExit("s7comm_patch: expected exactly one occurrence of each MSG_WAITALL call")
    text = text.replace(old_first, "data = _recv_exact(sock, 4)", 1)
    text = text.replace(old_second, "data += _recv_exact(sock, length - 4)", 1)

    TARGET.write_text(text)
    print(f"s7comm_patch: replaced MSG_WAITALL reads in {TARGET}")
