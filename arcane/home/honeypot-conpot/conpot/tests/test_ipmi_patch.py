#!/usr/bin/env python3
"""ipmi_patch.py on the parts of conpot's IpmiServer it changes, run for real."""

import re
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent.parent / "ipmi_patch.py"
SOURCE = MODULE_PATH.read_text()

FIXTURE = """
class Session:
    def __init__(self, address):
        self.sockaddr, self.stage = address, 1


class IpmiServer:
    def __init__(self):
        self.sessions, self.sent = {}, []

    def handle(self, data, address):
        # make sure self.session exists
        if not address[0] in self.sessions.keys() or not hasattr(self, "session"):
            self.session = Session(address)
            self.sessions[address[0]] = self.session
        self.sent.append(self.session.sockaddr)

    def close_server_session(self):
        del self.sessions[self.session.sockaddr[0]]
        del self.session
"""


def patched(source, times=1):
    with tempfile.TemporaryDirectory() as d:
        target = Path(d) / "ipmi_server.py"
        target.write_text(source)
        module = re.sub(
            r"^TARGET = Path\(.*?\)$",
            lambda _: f"TARGET = Path({str(target)!r})",
            SOURCE,
            count=1,
            flags=re.S | re.M,
        )
        for _ in range(times):
            exec(compile(module, str(MODULE_PATH), "exec"), {})
        return target.read_text()


class IpmiPatchTest(unittest.TestCase):
    def server(self):
        names = {}
        exec(patched(FIXTURE), names)
        return names["IpmiServer"]()

    def test_every_answer_goes_to_the_port_the_client_sent_from(self):
        server = self.server()
        clients = [
            ("192.0.2.1", 1000),
            ("192.0.2.1", 2000),
            ("192.0.2.2", 1000),
            ("192.0.2.1", 1000),
        ]
        for client in clients:
            server.handle(b"", client)
        self.assertEqual(server.sent, clients)

    def test_a_closed_session_leaves_the_others(self):
        server = self.server()
        server.handle(b"", ("192.0.2.1", 1000))
        server.handle(b"", ("192.0.2.1", 2000))
        server.close_server_session()
        self.assertEqual(list(server.sessions), [("192.0.2.1", 1000)])

    def test_the_number_of_sessions_is_limited(self):
        server = self.server()
        for port in range(1, 3000):
            server.handle(b"", ("192.0.2.1", port))
        self.assertEqual(len(server.sessions), 1024)

    def test_a_second_run_changes_nothing_and_other_code_is_refused(self):
        self.assertEqual(patched(FIXTURE, 2), patched(FIXTURE))
        with self.assertRaises(SystemExit):
            patched("class IpmiServer: pass\n")


if __name__ == "__main__":
    unittest.main()
