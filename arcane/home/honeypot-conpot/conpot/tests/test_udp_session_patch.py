#!/usr/bin/env python3
"""udp_session_patch.py on the parts of conpot it changes, run for real."""

import re
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent.parent / "udp_session_patch.py"
SOURCE = MODULE_PATH.read_text()

# conpot v1.0.0, core/session_manager.py; AttackSession reduced to its fields.
MANAGER = """
class AttackSession:
    def __init__(self, protocol, source_ip, source_port, *rest):
        self.protocol, self.source_ip, self.source_port = protocol, source_ip, source_port


# one instance only
class SessionManager:
    def __init__(self):
        self._sessions = []
        self.log_queue = self._loop = None

    def _find_sessions(self, protocol, source_ip):
        for session in self._sessions:
            if session.protocol == protocol:
                if session.source_ip == source_ip:
                    return session
        return None

    def get_session(
        self,
        protocol,
        source_ip,
        source_port,
        destination_ip=None,
        destination_port=None,
    ):
        attack_session = self._find_sessions(protocol, source_ip)
        if not attack_session:
            attack_session = AttackSession(
                protocol,
                source_ip,
                source_port,
                destination_ip,
                destination_port,
                self.log_queue,
                self._loop,
            )
            self._sessions.append(attack_session)
        return attack_session
"""
IPMI = """
class IpmiServer:
    def __init__(self, conpot_core):
        self.conpot_core, self.attack_sessions, self.port = conpot_core, {}, 623

    def _get_attack_session(self, address):
        conpot_core = self.conpot_core
        key = address[0]
        attack_session = self.attack_sessions.get(key)
        if attack_session is None:
            attack_session = conpot_core.get_session(
                "ipmi",
                address[0],
                address[1],
                "0.0.0.0",
                self.port,
            )
            self.attack_sessions[key] = attack_session
        return attack_session
"""


def patched(manager=MANAGER, ipmi=IPMI, times=1):
    with tempfile.TemporaryDirectory() as d:
        files = {"core/session_manager.py": manager, "protocols/ipmi/ipmi_server.py": ipmi}
        for name, text in files.items():
            (Path(d) / name).parent.mkdir(parents=True)
            (Path(d) / name).write_text(text)
        module, found = re.subn(
            r"^ROOT = Path\(.*?\)$", lambda _: f"ROOT = Path({d!r})", SOURCE, flags=re.M
        )
        assert found == 1
        for _ in range(times):
            exec(compile(module, str(MODULE_PATH), "exec"), {})
        return [(Path(d) / name).read_text() for name in files]


class UdpSessionPatchTest(unittest.TestCase):
    def setUp(self):
        manager, ipmi = patched()
        names = {}
        exec(manager, names)
        exec(ipmi, names)
        self.manager = names["SessionManager"]()
        self.ipmi = names["IpmiServer"](self.manager)

    def test_two_udp_clients_behind_one_address_are_told_apart(self):
        for protocol in ("snmp", "bacnet", "ipmi", "tftp"):
            first = self.manager.get_session(protocol, "192.0.2.1", 1000)
            second = self.manager.get_session(protocol, "192.0.2.1", 2000)
            self.assertEqual((first.source_port, second.source_port), (1000, 2000))
            self.assertIs(self.manager.get_session(protocol, "192.0.2.1", 1000), first)

    def test_a_tcp_client_keeps_its_session_across_connections(self):
        first = self.manager.get_session("modbus", "192.0.2.1", 1000)
        self.assertIs(self.manager.get_session("modbus", "192.0.2.1", 2000), first)

    def test_ipmi_does_not_hold_on_to_its_first_client(self):
        first = self.ipmi._get_attack_session(("192.0.2.1", 1000))
        self.assertEqual(self.ipmi._get_attack_session(("192.0.2.1", 2000)).source_port, 2000)
        self.manager._sessions.remove(first)  # what conpot does after five quiet seconds
        self.assertIsNot(self.ipmi._get_attack_session(("192.0.2.1", 1000)), first)

    def test_the_number_of_udp_sessions_is_limited(self):
        tcp = self.manager.get_session("modbus", "192.0.2.9", 1)
        for port in range(1, 3000):
            self.manager.get_session("snmp", "192.0.2.1", port)
        self.assertEqual(len(self.manager._sessions), 1025)
        self.assertIn(tcp, self.manager._sessions)
        self.assertEqual(self.manager._sessions[-1].source_port, 2999)

    def test_a_second_run_changes_nothing_and_other_code_is_refused(self):
        self.assertEqual(patched(times=2), patched())
        with self.assertRaises(SystemExit):
            patched(ipmi="class IpmiServer: pass\n")


if __name__ == "__main__":
    unittest.main()
