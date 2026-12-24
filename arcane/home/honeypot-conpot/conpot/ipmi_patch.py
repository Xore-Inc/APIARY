#!/usr/bin/env python3
"""Answer an IPMI client on the address and port it sent from.

Conpot's fix for this (mushorg/conpot#658, commit 4bda9322) is newer than the
pinned CONPOT_REF. It keeps one session per address and port instead of one per
address, and at most 1024 of them. Drop this file when the pin moves past it.
"""

from pathlib import Path

TARGET = Path("/usr/local/lib/python3.15/site-packages/conpot/protocols/ipmi/ipmi_server.py")

DONE = "key = (address[0], address[1])"
CHANGES = (
    (
        '        if not address[0] in self.sessions.keys() or not hasattr(self, "session"):\n',
        "        key = (address[0], address[1])\n"
        "        if key in self.sessions:\n"
        "            self.session = self.sessions[key]\n"
        '        if key not in self.sessions or not hasattr(self, "session"):\n',
    ),
    (
        "            self.sessions[address[0]] = self.session\n",
        "            while len(self.sessions) >= 1024:\n"
        "                self.sessions.pop(next(iter(self.sessions)))\n"
        "            self.sessions[key] = self.session\n",
    ),
    (
        "        del self.sessions[self.session.sockaddr[0]]\n",
        "        self.sessions.pop(tuple(self.session.sockaddr[:2]), None)\n",
    ),
)

text = TARGET.read_text()
if DONE in text:
    print(f"ipmi_patch: {TARGET} keeps a session per port already, skipping")
else:
    for old, new in CHANGES:
        if text.count(old) != 1:
            raise SystemExit(f"ipmi_patch: expected this line exactly once: {old.strip()}")
        text = text.replace(old, new)
    TARGET.write_text(text)
    print(f"ipmi_patch: one session per address and port in {TARGET}")
