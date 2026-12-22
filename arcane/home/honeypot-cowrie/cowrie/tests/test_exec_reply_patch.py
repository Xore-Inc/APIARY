#!/usr/bin/env python3
"""Test cowrie/exec_reply_patch.py: the reply to `exec` goes out before the
handler runs, `shell` keeps upstream's early reply, everything else is unchanged.

Usage: python arcane/home/honeypot-cowrie/cowrie/tests/test_exec_reply_patch.py
"""

import importlib.util
import tempfile
import unittest
from pathlib import Path

PATCH = Path(__file__).resolve().parents[1] / "exec_reply_patch.py"
_spec = importlib.util.spec_from_file_location("exec_reply_patch", PATCH)
patch = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(patch)

# The surrounding lines of upstream's CowrieSSHConnection.ssh_CHANNEL_REQUEST.
HARNESS = """
def request(self, requestType, wantReply):
{body}
    self.handler(requestType)
    if wantReply:
        self.sent.append("reply-after")
"""


class Channel:
    def __init__(self):
        self.sent = []
        self.transport = self
        self.localToRemoteChannel = {0: 0}

    def sendPacket(self, *_):
        self.sent.append("reply-before")

    def handler(self, _):
        self.sent.append("handler")


class PatchTest(unittest.TestCase):
    def run_request(self, source: str, kind: bytes, want_reply: int) -> list[str]:
        body = source.replace("connection.MSG_CHANNEL_SUCCESS", "99").replace(
            'struct.pack(">L", self.localToRemoteChannel[localChannel])', "b''"
        )
        body = "\n".join(line[4:] for line in body.splitlines())
        scope: dict = {}
        exec(HARNESS.format(body=body), scope)
        channel = Channel()
        scope["request"](channel, kind, want_reply)
        return channel.sent

    def patched(self) -> str:
        send = """            self.transport.sendPacket(
                connection.MSG_CHANNEL_SUCCESS,
                struct.pack(">L", self.localToRemoteChannel[localChannel]),
            )
"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "connection.py"
            target.write_text(patch.OLD + send)
            patch.apply_patch(target)
            self.assertIn("already patched", patch.apply_patch(target))
            return target.read_text()

    def test_order(self):
        source = self.patched()
        self.assertEqual(self.run_request(source, b"exec", 1), ["reply-before", "handler"])
        self.assertEqual(self.run_request(source, b"exec", 0), ["handler"])
        self.assertEqual(self.run_request(source, b"shell", 1), ["reply-before", "handler"])
        self.assertEqual(self.run_request(source, b"subsystem", 1), ["handler", "reply-after"])

    def test_a_changed_upstream_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "connection.py"
            target.write_text("something else\n")
            with self.assertRaises(SystemExit):
                patch.apply_patch(target)


if __name__ == "__main__":
    unittest.main()
