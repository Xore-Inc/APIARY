#!/usr/bin/env python3
"""Test conpot/proxy_patch.py against representative fixtures.

Ported for conpot v1.0.0's move from gevent to asyncio (#4119): the shim no
longer patches a gevent StreamServer (conpot/__init__.py is now just a
version string), it patches asyncio_serve.py's serve_tcp_sync_handler
instead. Three things are checked without needing a real container:

1. The patch applies cleanly to a pristine fixture built from the module's
   own SNIPPET/OLD_CALL text, is idempotent, and the result is valid Python.
2. `_conpot_proxy_peer`'s header-parsing logic -- extracted from the applied
   HELPER and exec'd standalone against a minimal fake socket -- correctly
   parses a PROXY v1 header, passes through unrecognised traffic unchanged,
   and does not hang or raise on a socket that never sends anything.
3. `_conpot_proxy_dispatch` -- the function the patched `_run_handler` now
   calls instead of `handler_obj.handle` directly -- rewrites the peer
   address when PROXY_ENABLED and a header is present, and leaves it alone
   both when disabled and when the connection carries no header.

End-to-end proof that the patched `serve_tcp_sync_handler` itself hands a
real PROXY-prefixed connection through correctly (a live asyncio server, a
real client socket, no mocks) lives in evidence/sensor-majors-*/conpot (ran
once by hand against this exact module, #4119); this suite is what CI runs
on every build.

Usage: conpot/tests/test_proxy_patch.py
"""

import importlib.util
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent.parent / "proxy_patch.py"
SPEC = importlib.util.spec_from_file_location("proxy_patch", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

FIXTURE = (
    "from __future__ import annotations\n\n"
    "import asyncio\n"
    "import logging\n"
    "import socket\n"
    "from types import SimpleNamespace\n\n"
    "logger = logging.getLogger(__name__)\n\n\n"
    "async def serve_tcp_sync_handler(\n"
    "    host,\n"
    "    port,\n"
    "    handler_obj,\n"
    "    *,\n"
    "    stop_event,\n"
    "    ready_event=None,\n"
    '    name="TCPServer",\n'
    "    ssl_context=None,\n"
    "):\n"
    "    loop = asyncio.get_running_loop()\n\n"
    "    async def _run_handler(conn: socket.socket, peer) -> None:\n"
    "        # Blocking recv/send/timeouts belong in the worker thread.\n"
    "        conn.setblocking(True)\n"
    "        try:\n"
    "            await loop.run_in_executor(None, handler_obj.handle, conn, peer)\n"
    "        except Exception:\n"
    '            logger.exception("boom")\n'
)


class ApplyPatchTest(unittest.TestCase):
    def test_patches_a_pristine_fixture(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "asyncio_serve.py"
            target.write_text(FIXTURE)
            msg = MODULE.apply_patch(target)
            self.assertIn("appended asyncio PROXY v1 shim", msg)
            patched = target.read_text()
            self.assertIn(MODULE.MARKER, patched)
            self.assertIn("_conpot_proxy_dispatch", patched)
            self.assertNotIn("None, handler_obj.handle, conn, peer", patched)
            compile(patched, str(target), "exec")  # still valid Python

    def test_second_run_is_a_no_op(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "asyncio_serve.py"
            target.write_text(FIXTURE)
            MODULE.apply_patch(target)
            once = target.read_text()
            msg = MODULE.apply_patch(target)
            self.assertIn("already patched", msg)
            self.assertEqual(target.read_text(), once)

    def test_refuses_to_patch_blind_when_the_call_site_already_changed(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "asyncio_serve.py"
            target.write_text(
                FIXTURE.replace(
                    "handler_obj.handle, conn, peer", "handler_obj.handle, conn, peer, extra"
                )
            )
            with self.assertRaises(SystemExit):
                MODULE.apply_patch(target)


class FakeSocket:
    """Minimal recv(n, flags)-only stand-in with the settimeout/gettimeout
    pair _conpot_proxy_peer also calls. buf is consumed byte-by-byte for
    plain recv() calls; MSG_PEEK calls never advance the cursor."""

    def __init__(self, data: bytes):
        self.buf = data
        self.pos = 0
        self._timeout = None

    def settimeout(self, value):
        self._timeout = value

    def gettimeout(self):
        return self._timeout

    def recv(self, n, flags=0):
        MSG_PEEK = 2  # socket.MSG_PEEK on Linux; avoid importing socket for a constant
        if flags & MSG_PEEK:
            return self.buf[self.pos : self.pos + n]
        chunk = self.buf[self.pos : self.pos + n]
        self.pos += len(chunk)
        return chunk


def _load_helper_namespace():
    """Exec the HELPER standalone so its module-level functions can be
    tested without a real asyncio server."""
    ns: dict = {}
    exec(compile(MODULE.HELPER, "proxy_patch_helper", "exec"), ns)
    return ns


HELPER_NS = _load_helper_namespace()
PEER = HELPER_NS["_conpot_proxy_peer"]
DISPATCH = HELPER_NS["_conpot_proxy_dispatch"]


class ProxyPeerParsingTest(unittest.TestCase):
    """Exercises _conpot_proxy_peer's parsing logic directly, against fake
    sockets."""

    peer = staticmethod(PEER)

    def test_parses_proxy_v1_header(self):
        sock = FakeSocket(b"PROXY TCP4 203.0.113.9 10.8.0.5 41234 502\r\n")
        result = self.peer(sock, ("127.0.0.1", 9999))
        self.assertEqual(result, ("203.0.113.9", 41234))

    def test_non_proxy_traffic_passes_through(self):
        sock = FakeSocket(b"\x00\x01\x00\x00\x00\x06\x01\x03")  # modbus, not PROXY
        result = self.peer(sock, ("127.0.0.1", 9999))
        self.assertEqual(result, ("127.0.0.1", 9999))

    def test_empty_socket_falls_through_without_raising(self):
        sock = FakeSocket(b"")
        result = self.peer(sock, ("127.0.0.1", 9999))
        self.assertEqual(result, ("127.0.0.1", 9999))

    def test_malformed_header_falls_through(self):
        sock = FakeSocket(b"PROXY GARBAGE\r\n")
        result = self.peer(sock, ("127.0.0.1", 9999))
        self.assertEqual(result, ("127.0.0.1", 9999))

    def test_restores_the_original_timeout(self):
        sock = FakeSocket(b"PROXY TCP4 203.0.113.9 10.8.0.5 41234 502\r\n")
        sock.settimeout(30.0)
        self.peer(sock, ("127.0.0.1", 9999))
        self.assertEqual(sock.gettimeout(), 30.0)


class ProxyDispatchTest(unittest.TestCase):
    """_conpot_proxy_dispatch is what the patched _run_handler now calls
    instead of handler_obj.handle directly."""

    def _handler(self):
        seen = []

        class Handler:
            def handle(self, sock, address):
                seen.append(address)

        return Handler(), seen

    def test_rewrites_the_address_when_enabled_and_header_present(self):
        HELPER_NS["_PROXY_ENABLED"] = True
        handler, seen = self._handler()
        sock = FakeSocket(b"PROXY TCP4 203.0.113.9 10.8.0.5 41234 502\r\n")
        DISPATCH(handler, sock, ("10.8.0.1", 51336))
        self.assertEqual(seen, [("203.0.113.9", 41234)])

    def test_keeps_the_real_address_when_disabled(self):
        HELPER_NS["_PROXY_ENABLED"] = False
        handler, seen = self._handler()
        sock = FakeSocket(b"PROXY TCP4 203.0.113.9 10.8.0.5 41234 502\r\n")
        DISPATCH(handler, sock, ("10.8.0.1", 51336))
        self.assertEqual(seen, [("10.8.0.1", 51336)])

    def test_keeps_the_real_address_when_no_header_present(self):
        HELPER_NS["_PROXY_ENABLED"] = True
        handler, seen = self._handler()
        sock = FakeSocket(b"\x00\x01\x00\x00\x00\x06\x01\x03")
        DISPATCH(handler, sock, ("127.0.0.1", 9999))
        self.assertEqual(seen, [("127.0.0.1", 9999)])


if __name__ == "__main__":
    unittest.main()
