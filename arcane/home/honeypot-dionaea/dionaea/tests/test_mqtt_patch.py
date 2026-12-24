#!/usr/bin/env python3
"""Test dionaea/mqtt_patch.py (#4485).

Applies the patch to a stand-in handler and checks every acknowledgment with a
strict parser: the remaining length equals the bytes that follow, and the
packet identifier and return codes belong to the request.

Usage: dionaea/tests/test_mqtt_patch.py
"""

import importlib.util
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent.parent / "mqtt_patch.py"
SPEC = importlib.util.spec_from_file_location("mqtt_patch", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

# mqtt.py is indented with tabs.
STAND_IN = (
    "class Handler:\n"
    "\tdef __init__(self):\n"
    "\t\tself.sent, self.closed = [], False\n"
    "\tdef send(self, data):\n"
    "\t\tself.sent.append(data)\n"
    "\tdef close(self):\n"
    "\t\tself.closed = True\n"
    + MODULE.OLD_ENTRY
    + '\t\treturn "upstream path"\n'
    + MODULE.OLD_METHOD
    + "\t\tpass\n"
)


class Incident:
    seen: list = []

    def __init__(self, name):
        self.name = name

    def report(self):
        Incident.seen.append(self)


class Logger:
    def warning(self, *args):
        pass


def handler():
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "mqtt.py"
        target.write_text(STAND_IN)
        MODULE.apply_patch(target)
        assert "already patched" in MODULE.apply_patch(target)
        source = target.read_text()
    Incident.seen = []
    scope = {"incident": Incident, "logger": Logger()}
    exec(compile(source, "mqtt.py", "exec"), scope)  # noqa: S102
    return scope["Handler"]()


def remaining(n):
    out = bytearray()
    while True:
        n, digit = divmod(n, 128)
        out.append(digit | (0x80 if n else 0))
        if not n:
            return bytes(out)


def packet(head, body):
    return bytes([head]) + remaining(len(body)) + body


def string(value):
    return len(value).to_bytes(2, "big") + value


def strict(reply):
    size, pos = 0, 1
    for shift in (0, 7, 14, 21):
        size |= (reply[pos] & 0x7F) << shift
        pos += 1
        if not reply[pos - 1] & 0x80:
            break
    assert len(reply) - pos == size, reply.hex()
    return reply[0], reply[pos:]


def subscribe(mid, *filters):
    body = mid.to_bytes(2, "big")
    for topic, qos in filters:
        body += string(topic) + bytes([qos])
    return packet(0x82, body)


class MqttPatchTest(unittest.TestCase):
    def replies(self, data):
        h = handler()
        self.assertEqual(h.handle_io_in(data), len(data))
        self.assertFalse(h.closed)
        return [strict(r) for r in h.sent]

    def test_suback_has_one_code_per_filter(self):
        data = subscribe(7, (b"#", 2), (b"$SYS/#", 0), (b"a/+", 1))
        self.assertEqual(self.replies(data), [(0x90, b"\x00\x07\x02\x00\x01")])
        self.assertEqual(Incident.seen[0].subscribetopic, b"#")
        self.assertEqual(Incident.seen[0].subscribemessageid, 7)

    def test_long_requests_keep_their_identifier(self):
        filters = [(b"t/%03d" % n, 0) for n in range(130)]
        [(head, body)] = self.replies(subscribe(513, *filters))
        self.assertEqual((head, body), (0x90, b"\x02\x01" + bytes(130)))
        data = packet(0x32, string(b"long/topic") + b"\x00\x09" + b"x" * 300)
        self.assertEqual(self.replies(data), [(0x40, b"\x00\x09")])
        self.assertEqual(Incident.seen[0].publishmessage, b"x" * 300)

    def test_unsubscribe_gets_unsuback(self):
        data = packet(0xA2, b"\x00\x05" + string(b"#") + string(b"a/b"))
        self.assertEqual(self.replies(data), [(0xB0, b"\x00\x05")])

    def test_publish_by_quality_of_service(self):
        self.assertEqual(self.replies(packet(0x30, string(b"a") + b"m")), [])
        self.assertEqual(self.replies(packet(0x31, string(b"a") + b"m")), [])
        for head, reply in ((0x32, 0x40), (0x34, 0x50), (0x3B, 0x40)):
            data = packet(head, string(b"a") + b"\x00\x03m")
            self.assertEqual(self.replies(data), [(reply, b"\x00\x03")])

    def test_pipelined_requests_are_all_answered(self):
        data = subscribe(1, (b"a", 0)) + packet(0x32, string(b"a") + b"\x00\x02m")
        self.assertEqual([r[0] for r in self.replies(data)], [0x90, 0x40])

    def test_a_partial_request_waits(self):
        h = handler()
        self.assertEqual(h.handle_io_in(subscribe(1, (b"abc", 0))[:-2]), 0)
        self.assertEqual((h.sent, h.closed), ([], False))

    def test_malformed_requests_close_the_connection(self):
        bad = [
            subscribe(1),
            subscribe(1, (b"a", 3)),
            packet(0x82, b"\x00\x01\x00\x09a"),
            packet(0x36, string(b"a") + b"\x00\x01"),
            b"\x30\xff\xff\xff\xff\x01",
        ]
        for data in bad:
            with self.subTest(data=data.hex()):
                h = handler()
                h.handle_io_in(data)
                self.assertEqual((h.sent, h.closed), ([], True))

    def test_other_packets_take_the_upstream_path(self):
        self.assertEqual(handler().handle_io_in(b"\xc0\x00"), "upstream path")

    def test_an_unknown_source_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "mqtt.py"
            target.write_text("something else")
            with self.assertRaises(SystemExit):
                MODULE.apply_patch(target)


if __name__ == "__main__":
    unittest.main()
