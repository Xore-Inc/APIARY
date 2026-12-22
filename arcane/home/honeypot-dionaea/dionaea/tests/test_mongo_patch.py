#!/usr/bin/env python3
"""Test dionaea/mongo_patch.py (#4800).

Runs the receive loop from upstream mongo.py, before and after the patch,
against a stand-in MsgHeader. The stand-in counts parses and raises after a
bound far beyond what any real buffer needs, so an unpatched loop ends instead
of hanging the test run.

Usage: dionaea/tests/test_mongo_patch.py
"""

import importlib.util
import struct
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent.parent / "mongo_patch.py"
SPEC = importlib.util.spec_from_file_location("mongo_patch", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

RUNAWAY_BOUND = 1000
UNHANDLED_OPCODE = 2013

# The receive loop as upstream ships it, without the two opcode branches.
UPSTREAM_LOOP = f"""
class Handler:
    closed = False

    def close(self):
        self.closed = True

    def handle_io_in(self, data):
        offset = 0
        while len(data) - offset >= 16:
            h = packets.MsgHeader(data[offset:offset+16])
{MODULE.OLD}
            offset = offset + h.messageLength

        return offset
"""


class Runaway(Exception):
    pass


class Packets:
    def __init__(self):
        self.parses = 0

    def MsgHeader(self, data):
        self.parses += 1
        if self.parses > RUNAWAY_BOUND:
            raise Runaway
        header = type("Header", (), {})()
        header.messageLength, _, _, header.opCode = struct.unpack("<IIII", data)
        return header


class Logger:
    def warning(self, *args):
        pass


def handler(patched):
    source = UPSTREAM_LOOP
    if patched:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "mongo.py"
            target.write_text(source)
            MODULE.apply_patch(target)
            source = target.read_text()
            assert "already patched" in MODULE.apply_patch(target)
    scope = {"packets": Packets(), "logger": Logger()}
    exec(compile(source, "mongo.py", "exec"), scope)  # noqa: S102
    return scope["Handler"]()


def message(claimed, body=b""):
    return struct.pack("<IIII", claimed, 1, 0, UNHANDLED_OPCODE) + body


class MongoPatchTest(unittest.TestCase):
    def test_upstream_never_leaves_the_loop(self):
        with self.assertRaises(Runaway):
            handler(patched=False).handle_io_in(message(0))

    def test_an_impossible_length_closes_the_connection(self):
        for claimed in (0, 1, 15, 48000001, 0xFFFFFFFF):
            with self.subTest(claimed=claimed):
                h = handler(patched=True)
                data = message(claimed)
                self.assertEqual(h.handle_io_in(data), len(data))
                self.assertTrue(h.closed)

    def test_valid_and_partial_messages_are_handled_as_before(self):
        whole, partial = message(20, b"abcd"), message(24, b"ab")
        for patched in (False, True):
            h = handler(patched)
            self.assertEqual(h.handle_io_in(whole + message(16) + partial), 36)
            self.assertFalse(h.closed)

    def test_an_unknown_source_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "mongo.py"
            target.write_text("something else")
            with self.assertRaises(SystemExit):
                MODULE.apply_patch(target)


if __name__ == "__main__":
    unittest.main()
