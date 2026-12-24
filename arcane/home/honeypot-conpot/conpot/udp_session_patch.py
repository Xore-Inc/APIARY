#!/usr/bin/env python3
"""Keep one log session per UDP client, not per address (#5101).

Conpot looks a session up by protocol and address, so a second client behind
the same address is logged with the port of the first. Behind the relay every
client has the same address, and the port is what the backend finds the real
client by. SNMP and BACnet reuse a session until it has been quiet for five
seconds; IPMI kept its first one for as long as the process ran.

This compares the port too for the UDP protocols, takes IPMI's session from the
same place each time, and forgets the oldest UDP session above 1024. TCP
services keep their sessions as they were.
"""

from pathlib import Path

ROOT = Path("/usr/local/lib/python3.15/site-packages/conpot")

MARKER = "UDP_PROTOCOLS = "
CHANGES = {
    "core/session_manager.py": (
        (
            "# one instance only\nclass SessionManager:\n",
            '# Set by udp_session_patch.py (#5101).\nUDP_PROTOCOLS = ("snmp", "bacnet", "ipmi", "tftp")\n'
            "MAX_UDP_SESSIONS = 1024\n\n\n# one instance only\nclass SessionManager:\n",
        ),
        (
            "    def _find_sessions(self, protocol, source_ip):\n",
            "    def _find_sessions(self, protocol, source_ip, source_port=None):\n",
        ),
        (
            "                if session.source_ip == source_ip:\n",
            "                if session.source_ip == source_ip and (\n"
            "                    protocol not in UDP_PROTOCOLS or session.source_port == source_port\n"
            "                ):\n",
        ),
        (
            "        attack_session = self._find_sessions(protocol, source_ip)\n        if not attack_session:\n",
            "        attack_session = self._find_sessions(protocol, source_ip, source_port)\n"
            "        if not attack_session:\n"
            "            if protocol in UDP_PROTOCOLS:\n"
            "                udp = [s for s in self._sessions if s.protocol in UDP_PROTOCOLS]\n"
            "                if len(udp) >= MAX_UDP_SESSIONS:\n"
            "                    self._sessions.remove(udp[0])\n",
        ),
    ),
    "protocols/ipmi/ipmi_server.py": (
        (
            "        attack_session = self.attack_sessions.get(key)\n",
            "        attack_session = None  # always the session manager's, see udp_session_patch.py\n",
        ),
        ("            self.attack_sessions[key] = attack_session\n", ""),
    ),
}

if MARKER in (ROOT / "core/session_manager.py").read_text():
    print("udp_session_patch: sessions are kept per port already, skipping")
else:
    for name, changes in CHANGES.items():
        text = (ROOT / name).read_text()
        for old, new in changes:
            if text.count(old) != 1:
                raise SystemExit(f"udp_session_patch: {name}: expected exactly once: {old.strip()}")
            text = text.replace(old, new)
        (ROOT / name).write_text(text)
    print("udp_session_patch: one session per address and port for UDP")
