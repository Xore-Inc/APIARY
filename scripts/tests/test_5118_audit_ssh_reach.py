#!/usr/bin/env python3
"""The isolation audit asks the firewall who reaches sshd (#5118).

It used to judge the listen address, and searched the whole listener list for a
WireGuard address, so any service on one was reported as sshd. Recorded output of
ss, firewall-cmd, iptables and ip stands in for the host here."""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]

SS_HEAD = "State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n"
SS_OTHER = "LISTEN 0      4096       10.8.0.2:19092      0.0.0.0:*\n"
SS_ALL = SS_HEAD + SS_OTHER + "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*\n"

ZONES = """apiary-swarm (active)
  target: default
  interfaces: wg0
  services:
  ports:
  rich rules:
	rule family="ipv4" source address="192.0.2.3/32" service name="ssh" accept
	rule family="ipv4" source address="192.0.2.0/24" port port="3552" protocol="tcp" accept

docker (active)
  target: ACCEPT
  interfaces: br-04e84742f2ad docker0 docker_gwbridge
  services:

drop (active)
  target: DROP
  interfaces: virbr-cape virbr-sandbox
  services:

public (default, active)
  target: default
  interfaces: ens9f0
  services: dhcpv6-client ssh
  ports: 8971/tcp

trusted
  target: ACCEPT
  interfaces:
"""

INPUT = """-P INPUT ACCEPT
-A INPUT -j APIARY-SWARM-INPUT
-A INPUT -i virbr-ghosts -j GHOSTS-IN
"""
DROP = "-A APIARY-SWARM-INPUT -i docker_gwbridge -m conntrack --ctstate NEW -j DROP\n"
CHAIN = (
    """-N APIARY-SWARM-INPUT
-A APIARY-SWARM-INPUT -i lo -j RETURN
-A APIARY-SWARM-INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A APIARY-SWARM-INPUT -m conntrack --ctstate NEW --ctproto 6 --ctorigdstport 27018 -j DROP
-A APIARY-SWARM-INPUT -d 192.0.2.53/32 -i docker_gwbridge -p udp -m udp --dport 53 -j RETURN
-A APIARY-SWARM-INPUT -d 192.0.2.2/32 -i docker_gwbridge -p tcp -m tcp --dport 2222 -j RETURN
-A APIARY-SWARM-INPUT -i docker_gwbridge -m conntrack --ctstate NEW -m limit --limit 6/min -j LOG
"""
    + DROP
    + "-A APIARY-SWARM-INPUT -m comment --comment abc -j RETURN\n"
)
LINKS = "7: virbr-cape: <UP> mtu 1500\n8: virbr-sandbox: <UP> mtu 1500\n9: ens9f0: <UP> mtu 1500\n"

FAKES = {
    "sudo": '#!/bin/sh\n[ "$1" = -n ] && shift\nexec "$@"\n',
    "ss": '#!/bin/sh\n[ "$1" = -tln ] || exit 1\ncat "$FAKES/ss.txt"\n',
    "firewall-cmd": '#!/bin/sh\ncat "$FAKES/zones.txt"\n',
    "iptables": '#!/bin/sh\ncat "$FAKES/$2.txt"\n',
    "ip": '#!/bin/sh\n[ "$1" = -o ] || exit 1\ncat "$FAKES/links.txt"\n',
    "docker": """#!/bin/sh
case "$*" in
"network ls "*) printf 'docker_gwbridge\\nplain\\n' ;;
"ps --filter network=plain "*) cat "$FAKES/plain.txt" ;;
*) exit 1 ;;
esac
""",
}


def host_posture(**files: str | None) -> str:
    """The audit's host section; a file given as None is one that cannot be read."""
    recorded = {
        "ss": SS_ALL,
        "zones": ZONES,
        "INPUT": INPUT,
        "APIARY-SWARM-INPUT": CHAIN,
        "links": LINKS,
        "plain": "hp-arcane|honeypot-arcane\n",
    } | files
    with tempfile.TemporaryDirectory() as tmp:
        fakes = pathlib.Path(tmp)
        for name, body in FAKES.items():
            (fakes / name).write_text(body)
        for name in ("virsh", "nft", "gh", "systemctl", "curl", "aa-status"):
            (fakes / name).write_text("#!/bin/sh\nexit 1\n")
        for fake in fakes.iterdir():
            fake.chmod(0o755)
        for name, text in recorded.items():
            if text is not None:
                (fakes / f"{name}.txt").write_text(text)
        out = subprocess.run(
            ["bash", str(ROOT / "scripts/isolation-audit.sh")],
            env={**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}", "FAKES": tmp},
            capture_output=True,
            text=True,
            timeout=120,
        ).stdout
    return "\n".join(
        line
        for line in out[out.index("Host posture") :].splitlines()
        if "libvirt" not in line and "AppArmor" not in line and "isolation-audit:" not in line
    )


class ListenerTest(unittest.TestCase):
    def test_no_listener(self):
        out = host_posture(ss=SS_HEAD + SS_OTHER)
        self.assertIn("OK      nothing is listening on :22", out)

    def test_loopback_only(self):
        out = host_posture(ss=SS_HEAD + SS_OTHER + "LISTEN 0 128 127.0.0.1:22 0.0.0.0:*\n")
        self.assertIn("OK      sshd listens on loopback only", out)

    def test_one_address_and_all_addresses_get_the_firewall_s_answer(self):
        one = host_posture(ss=SS_HEAD + "LISTEN 0 128 192.0.2.250:22 0.0.0.0:*\n")
        self.assertEqual(one, host_posture())
        self.assertIn("zone 'public' lets in any source on ens9f0", one)

    def test_unreadable_listeners_are_no_pass(self):
        self.assertIn("UNMEAS  could not read the sshd listen address", host_posture(ss=None))


class ReachTest(unittest.TestCase):
    def test_a_guarded_host_passes_and_names_the_networks(self):
        out = host_posture()
        self.assertNotIn("FAIL", out)
        self.assertNotIn("UNMEAS", out)
        self.assertIn("zone 'apiary-swarm' lets in only 192.0.2.3/32, on wg0", out)
        self.assertIn("zone 'docker' accepts everything from its 3 interface(s)", out)
        self.assertNotIn("zone 'drop'", out)
        self.assertNotIn("zone 'trusted'", out)
        self.assertIn("OK      sandbox bridge virbr-cape cannot reach sshd", out)
        self.assertIn("OK      swarm tasks (every sensor) cannot reach sshd", out)
        self.assertIn("hp-arcane can reach it from its Docker bridge", out)

    def test_a_sandbox_bridge_outside_its_zone_fails(self):
        for zones in (
            ZONES.replace("virbr-cape virbr-sandbox", "virbr-sandbox"),
            ZONES.replace("virbr-cape virbr-sandbox", "virbr-sandbox").replace(
                "interfaces: ens9f0", "interfaces: ens9f0 virbr-cape"
            ),
        ):
            with self.subTest(zones=zones):
                out = host_posture(zones=zones)
                self.assertIn("FAIL    the firewall lets the sandbox bridge virbr-cape", out)
                self.assertIn("OK      sandbox bridge virbr-sandbox", out)

    def test_a_guard_that_does_not_drop_ssh_fails(self):
        ssh = "-A APIARY-SWARM-INPUT -i docker_gwbridge -p tcp -m tcp --dport 22 -j RETURN\n"
        broken = {
            "no DROP": {"APIARY-SWARM-INPUT": CHAIN.replace(DROP, "")},
            "ssh let through first": {"APIARY-SWARM-INPUT": CHAIN.replace(DROP, ssh + DROP)},
            "chain not entered": {"INPUT": "-P INPUT ACCEPT\n"},
            "accepted before the chain": {
                "INPUT": INPUT.replace("-A INPUT -j", "-A INPUT -p tcp -j ACCEPT\n-A INPUT -j", 1)
            },
        }
        for name, files in broken.items():
            with self.subTest(name):
                out = host_posture(**files)
                self.assertIn("FAIL    swarm tasks (every sensor) can reach sshd", out)

    def test_a_sensor_on_a_plain_docker_bridge_fails(self):
        out = host_posture(plain="hp-cowrie|honeypot-cowrie\nbuild|\n")
        self.assertIn("FAIL    hp-cowrie is on a plain Docker bridge", out)
        self.assertIn("build can reach it from its Docker bridge", out)

    def test_an_unreadable_firewall_is_no_pass(self):
        self.assertIn("UNMEAS  sshd listens beyond loopback", host_posture(zones=None))
        out = host_posture(**{"APIARY-SWARM-INPUT": None})
        self.assertIn("UNMEAS  could not read whether swarm tasks", out)

    def test_the_runner_may_run_what_the_audit_asks(self):
        installer = (ROOT / "scripts/github-ci-runner/install-deploy-runner.sh").read_text()
        for command in (
            "/usr/bin/firewall-cmd --list-all-zones",
            "/usr/sbin/iptables -S INPUT",
            "/usr/sbin/iptables -S APIARY-SWARM-INPUT",
        ):
            self.assertIn(f"$RUNNER_USER ALL=(root) NOPASSWD: {command}\n", installer)


if __name__ == "__main__":
    unittest.main()
