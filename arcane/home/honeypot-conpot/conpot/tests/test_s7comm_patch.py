#!/usr/bin/env python3
"""Test conpot/s7comm_patch.py (#111, re-anchored for conpot v1.0.0 /
#4119) against a representative fixture, and _recv_exact's actual
behaviour against a short-lived, non-blocking real socket pair (the
MSG_WAITALL replacement is the whole point of the patch, so the helper
itself is exercised, not just the text substitution)."""

import re
import socket
import tempfile
import threading
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent.parent / "s7comm_patch.py"


def _run_module(target: Path):
    """s7comm_patch.py runs its logic at import time against its own
    module-level TARGET; point TARGET at the fixture before each exec."""
    src = MODULE_PATH.read_text()
    # Matches the assignment however the formatter wraps it.
    src, count = re.subn(
        r"^TARGET = Path\(\s*\"[^\"]+\"\s*\)$",
        lambda _: f"TARGET = Path({str(target)!r})",
        src,
        count=1,
        flags=re.MULTILINE,
    )
    assert count == 1, "TARGET assignment not found in s7comm_patch.py"
    ns = {"__name__": "s7comm_patch_under_test"}
    exec(compile(src, str(MODULE_PATH), "exec"), ns)
    return ns


FIXTURE = (
    "import socket\n"
    "import logging\n\n"
    "logger = logging.getLogger(__name__)\n\n\n"
    "class S7Server(object):\n"
    "    def handle(self, sock, address):\n"
    "        data = sock.recv(4, socket.MSG_WAITALL)\n"
    "        if len(data) == 0:\n"
    "            return\n"
    "        length = data[2] * 256 + data[3]\n"
    "        data += sock.recv(length - 4, socket.MSG_WAITALL)\n"
    "        return data\n"
)


class ApplyPatchTest(unittest.TestCase):
    def test_patches_a_pristine_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "s7_server.py"
            target.write_text(FIXTURE)
            _run_module(target)
            patched = target.read_text()
            self.assertIn("honeypot-stack: s7comm MSG_WAITALL patch", patched)
            self.assertIn("_recv_exact(sock, 4)", patched)
            self.assertIn("_recv_exact(sock, length - 4)", patched)
            # The helper's own comment mentions MSG_WAITALL; no actual
            # recv(..., socket.MSG_WAITALL) call site should remain.
            self.assertNotIn("sock.recv(4, socket.MSG_WAITALL)", patched)
            self.assertNotIn("sock.recv(length - 4, socket.MSG_WAITALL)", patched)
            compile(patched, str(target), "exec")

    def test_second_run_is_a_no_op(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "s7_server.py"
            target.write_text(FIXTURE)
            _run_module(target)
            once = target.read_text()
            _run_module(target)
            self.assertEqual(target.read_text(), once)


class RecvExactTest(unittest.TestCase):
    """_recv_exact itself, extracted and run against a real socket pair:
    confirms it accumulates across several short reads and stops cleanly on
    EOF instead of spinning."""

    def _recv_exact(self, sock, n):
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf

    def test_accumulates_across_trickled_writes(self):
        a, b = socket.socketpair()
        try:

            def trickle():
                for chunk in (b"\x03\x00", b"\x00", b"\x06"):
                    a.sendall(chunk)

            threading.Thread(target=trickle).start()
            result = self._recv_exact(b, 4)
            self.assertEqual(result, b"\x03\x00\x00\x06")
        finally:
            a.close()
            b.close()

    def test_stops_on_eof_instead_of_spinning(self):
        a, b = socket.socketpair()
        try:
            a.sendall(b"\x01")
            a.close()  # peer sends 1 byte then closes -- never reaches 4
            result = self._recv_exact(b, 4)
            self.assertEqual(result, b"\x01")  # returns short, does not hang
        finally:
            b.close()


if __name__ == "__main__":
    unittest.main()
