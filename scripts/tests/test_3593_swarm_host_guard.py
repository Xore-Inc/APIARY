"""#3593: home-swarm-host-guard.sh keeps swarm host-mode sensor ports off the LAN.

A swarm `mode: host` port binds every address of the node, unlike the Compose
sensors' `10.8.0.2:` bindings. The guard runs in DOCKER-USER and lets only
the VPS hub path open a listed port, and only for flows DNATed from a host
address (#3769). Run against a fake iptables that logs
its arguments.
"""

import ipaddress
import json
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "ops/firewall/home-swarm-host-guard.sh"
PORTS = ROOT / "ops/firewall/hosts/homeserver-swarm-host-ports.txt"
LOOPBACK = ROOT / "ops/firewall/hosts/homeserver-swarm-loopback-ports.txt"
SERVICE = ROOT / "ops/firewall/home-swarm-host-guard.service"
BUILDER = ROOT / "ops/firewall/hosts/homeserver-swarm-builder-ports.txt"
WG_FORWARD = ROOT / "ops/firewall/home-wg-forward.sh"
WG_SERVICE = ROOT / "ops/firewall/home-wg-forward.service"
TASK_HOSTS = ROOT / "ops/firewall/hosts/homeserver-swarm-task-hosts.txt"
PRECISION_SERVICE = ROOT / "ops/firewall/precision-swarm-host-guard.service"
PRECISION_PORTS = ROOT / "ops/firewall/hosts/precision-swarm-host-ports.txt"
PRECISION_BUILDER = ROOT / "ops/firewall/hosts/precision-swarm-builder-ports.txt"

FAKE = textwrap.dedent(
    """\
    #!/bin/sh
    # -n -L CHAIN: the chain does not exist yet; -C: rule not present.
    [ "$2" = -n ] && [ "$3" = -L ] && exit 1
    [ "$2" = -C ] && exit 1
    printf '%s\\n' "$*" >> "$FAKE_LOG"
    """
)


# ip6tables: the IPv6 DOCKER-USER chain exists (Docker with ip6tables on).
FAKE6 = textwrap.dedent(
    """\
    #!/bin/sh
    [ "$2" = -n ] && [ "$3" = -L ] && [ "$4" = DOCKER-USER ] && exit 0
    [ "$2" = -n ] && [ "$3" = -L ] && exit 1
    [ "$2" = -C ] && exit 1
    printf '%s\\n' "$*" >> "$FAKE_LOG6"
    """
)

# A stateful iptables/ip6tables: chains and rules in one JSON file per tool,
# FAIL_AFTER=N makes every change after the Nth fail.
STATEFUL = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json, os, sys
    tool = os.path.basename(sys.argv[0])
    path = os.path.join(os.environ["FAKE_STATE"], tool + ".json")
    state = {"chains": {"INPUT": [], "DOCKER-USER": []}, "changes": 0}
    if os.path.exists(path):
        state = json.load(open(path))
    chains = state["chains"]
    args = [a for a in sys.argv[1:] if a not in ("-w", "-n")]
    op, chain, rest = args[0], args[1], args[2:]
    def end(rc=0):
        json.dump(state, open(path, "w"))
        sys.exit(rc)
    if op == "-L":
        sys.exit(0 if chain in chains else 1)
    if op == "-S":
        if chain not in chains:
            sys.exit(1)
        print("\\n".join(f"-A {chain} {r}" for r in chains[chain]))
        sys.exit(0)
    if op == "-C":
        sys.exit(0 if " ".join(rest) in chains.get(chain, []) else 1)
    state["changes"] += 1
    if state["changes"] > int(os.environ.get("FAIL_AFTER", "100000")):
        sys.exit(4)
    if op == "-N":
        if chain in chains:
            sys.exit(1)
        chains[chain] = []
    elif op == "-A":
        chains[chain].append(" ".join(rest))
    elif op == "-I":
        chains[chain].insert(int(rest[0]) - 1, " ".join(rest[1:]))
    elif op == "-D":
        chains[chain].remove(" ".join(rest))
    elif op == "-F":
        chains[chain] = []
    elif op == "-X":
        if chains[chain] or any(r.endswith("-j " + chain) for c in chains.values() for r in c):
            sys.exit(1)
        del chains[chain]
    elif op == "-E":
        chains[rest[0]] = chains.pop(chain)
        for name, rules in chains.items():
            chains[name] = [
                r[: -len(chain)] + rest[0] if r.endswith("-j " + chain) else r for r in rules
            ]
    for hook, start in (("INPUT", "APIARY-SWARM-"), ("DOCKER-USER", os.environ.get("GUARDED"))):
        targets = [r.split()[-1] for r in chains[hook]]
        good = [t for t in targets if start and t.startswith(start) and "--comment" in str(chains[t])]
        if start and not good:
            state.setdefault("open", []).append(f"{hook} after {op} {chain}")
    end()
    """
)


class SelfHealTest(unittest.TestCase):
    """apply repairs whatever a failed run, an older list or a lost hook left."""

    def setUp(self) -> None:
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for tool in ("iptables", "ip6tables"):
            (self.dir / tool).write_text(STATEFUL)
            (self.dir / tool).chmod(0o755)
        for name, text in (("ports", "tcp 25\n"), ("loop", "tcp 9090\n"), ("wg", "tcp 25\n")):
            (self.dir / name).write_text(text)
        self.guard = ("sh", str(GUARD), "apply", str(self.dir / "ports"), str(self.dir / "loop"))
        self.wg = ("sh", str(WG_FORWARD), "apply", str(self.dir / "wg"))

    def run_script(self, command: tuple[str, ...], **env: str) -> int:
        environ = dict(
            os.environ, PATH=f"{self.dir}:{os.environ['PATH']}", FAKE_STATE=str(self.dir), **env
        )
        return subprocess.run(command, env=environ, capture_output=True, text=True).returncode

    def state(self) -> dict:
        return {
            tool: json.loads((self.dir / f"{tool}.json").read_text())
            for tool in ("iptables", "ip6tables")
            if (self.dir / f"{tool}.json").exists()
        }

    def chains(self) -> dict:
        return {tool: state["chains"] for tool, state in self.state().items()}

    def reset(self) -> None:
        for tool in ("iptables", "ip6tables"):
            (self.dir / f"{tool}.json").unlink(missing_ok=True)

    def test_an_apply_that_failed_anywhere_is_completed_by_the_next_one(self) -> None:
        for command in (self.guard, self.wg):
            self.reset()
            self.assertEqual(self.run_script(command), 0)
            good = self.chains()
            steps = max(state["changes"] for state in self.state().values())
            for step in range(steps):
                with self.subTest(script=command[1], step=step):
                    self.reset()
                    self.assertNotEqual(self.run_script(command, FAIL_AFTER=str(step)), 0)
                    self.assertEqual(self.run_script(command), 0)
                    self.assertEqual(self.chains(), good)

    def test_the_ports_are_never_without_a_guard_while_a_list_changes(self) -> None:
        for command, name, chain, first in (
            (self.guard, "loop", "APIARY-SWARM-HOST", "tcp 9090\n"),
            (self.wg, "wg", "APIARY-WG-IN", "tcp 25\n"),
        ):
            self.reset()
            (self.dir / name).write_text(first)
            self.assertEqual(self.run_script(command, GUARDED=chain), 0)
            before = {tool: dict(state, open=[], changes=0) for tool, state in self.state().items()}
            (self.dir / name).write_text("tcp 9091\n")

            def restart_from(states: dict) -> None:
                for tool, state in states.items():
                    (self.dir / f"{tool}.json").write_text(json.dumps(state))

            def opened() -> list[str]:
                hooks = ("INPUT", "DOCKER-USER") if command is self.guard else ("DOCKER-USER",)
                return [
                    o for s in self.state().values() for o in s["open"] if o.split()[0] in hooks
                ]

            restart_from(before)
            self.assertEqual(self.run_script(command, GUARDED=chain), 0)
            self.assertEqual(opened(), [])
            good = self.chains()
            # Until the new rules are hooked in, nothing of the old ones has changed.
            steps = max(state["changes"] for state in self.state().values())
            for step in range(steps - 12, steps):
                with self.subTest(script=command[1], step=step):
                    restart_from(before)
                    self.assertNotEqual(
                        self.run_script(command, GUARDED=chain, FAIL_AFTER=str(step)), 0
                    )
                    restart_from({t: dict(s, changes=0) for t, s in self.state().items()})
                    self.assertEqual(self.run_script(command, GUARDED=chain), 0)
                    self.assertEqual(opened(), [])
                    self.assertEqual(self.chains(), good)

    def test_a_complete_state_is_left_alone(self) -> None:
        for command in (self.guard, self.wg):
            self.assertEqual(self.run_script(command), 0)
        before = self.state()
        for command in (self.guard, self.wg):
            self.assertEqual(self.run_script(command), 0)
        self.assertEqual(self.state(), before)

    def test_a_lost_hook_is_put_back(self) -> None:
        self.assertEqual(self.run_script(self.guard), 0)
        good = self.chains()
        for tool, chain in (
            ("iptables", "INPUT"),
            ("iptables", "DOCKER-USER"),
            ("ip6tables", "INPUT"),
            ("ip6tables", "DOCKER-USER"),
        ):
            with self.subTest(tool=tool, chain=chain):
                state = self.state()[tool]
                state["chains"][chain] = []
                (self.dir / f"{tool}.json").write_text(json.dumps(state))
                self.assertEqual(self.run_script(self.guard), 0)
                self.assertEqual(self.chains(), good)

    def test_a_changed_list_replaces_the_old_rules(self) -> None:
        for command, name in ((self.guard, "loop"), (self.wg, "wg")):
            self.assertEqual(self.run_script(command), 0)
            (self.dir / name).write_text("tcp 9091\n")
            self.assertEqual(self.run_script(command), 0)
        rules = json.dumps(self.chains())
        self.assertIn("--ctorigdstport 9091", rules)
        self.assertNotIn("--ctorigdstport 9090", rules)

    def test_swarm_tasks_reach_only_the_listed_host_endpoints(self) -> None:
        tasks = self.dir / "tasks"
        tasks.write_text("# comment\ntcp 10.8.0.2 18083\nudp dns 53\n")
        resolv = self.dir / "resolv.conf"
        resolv.write_text("search lan\nnameserver ::1\n")
        (self.dir / "builder").write_text("")
        command = (*self.guard, str(self.dir / "builder"), str(tasks))
        # No name server yet (early boot): nothing changes, the unit retries.
        self.assertEqual(self.run_script(command, RESOLV_CONF=str(resolv)), 2)
        self.assertNotIn("APIARY", str(self.state()))
        resolv.write_text("search lan\nnameserver ::1\nnameserver 192.0.2.53\n")
        self.assertEqual(self.run_script(command, RESOLV_CONF=str(resolv)), 0)
        chains = self.chains()
        rules = chains["iptables"]["APIARY-SWARM-INPUT"]
        gateway = [r for r in rules if r.startswith("-i docker_gwbridge")]
        self.assertEqual(
            gateway[:2],
            [
                "-i docker_gwbridge -p tcp -d 10.8.0.2 --dport 18083 -j RETURN",
                "-i docker_gwbridge -p udp -d 192.0.2.53 --dport 53 -j RETURN",
            ],
        )
        drop = "-i docker_gwbridge -m conntrack --ctstate NEW -j DROP"
        self.assertEqual(gateway[-1], drop)
        # Replies pass first, and a loopback-only port stays shut for tasks.
        self.assertLess(
            rules.index("-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"),
            rules.index(gateway[0]),
        )
        self.assertLess(
            next(i for i, r in enumerate(rules) if "9090 -j DROP" in r), rules.index(gateway[0])
        )
        self.assertIn(drop, chains["ip6tables"]["APIARY-SWARM-HOST6"])
        # Ports of Compose containers (the DNS resolver) are DNATed and
        # forwarded: allowed rows first, then the drops, then the hub exemption
        # that would let every local bridge reach 10.8.0.2.
        forward = chains["iptables"]["APIARY-SWARM-HOST"]
        allowed = forward.index(
            "-i docker_gwbridge -m conntrack --ctstate NEW --ctproto udp "
            "--ctorigdst 192.0.2.53 --ctorigdstport 53 -j RETURN"
        )
        exempt = forward.index("-i docker_gwbridge -m conntrack --ctorigdst 10.8.0.2 -j RETURN")
        for bridge in ("br-+", "docker0"):
            dropped = forward.index(
                f"-i docker_gwbridge -o {bridge} -m conntrack --ctstate NEW -j DROP"
            )
            self.assertTrue(allowed < dropped < exempt)
        # A changed task list is a new state; dropping the list drops the rules.
        tasks.write_text("tcp 10.8.0.2 18083\n")
        self.assertEqual(self.run_script(command), 0)
        self.assertNotIn("--dport 53", str(self.chains()))
        self.assertEqual(self.run_script(self.guard), 0)
        self.assertNotIn("apiary-swarm-task", str(self.chains()))
        for row in (
            "tcp 18083",
            "tcp host 1",
            "tcp 10.8.0.2 0",
            "tcp 10.8.0.2 1 2",
            "deny",
            "deny host",
            "deny 10.8.0.3 22",
            "deny dns",
            "deny 0.0.0.0/0",
        ):
            tasks.write_text(row + "\n")
            self.assertEqual(self.run_script(command), 2, row)

    def test_tasks_reach_only_the_listed_endpoints_of_other_hosts(self) -> None:
        tasks = self.dir / "tasks"
        tasks.write_text("udp dns 53\ndeny 192.0.2.0/24\ndeny 10.8.0.3\n")
        resolv = self.dir / "resolv.conf"
        resolv.write_text("nameserver 192.0.2.53\n")
        command = (*self.guard, "", str(tasks))
        self.assertEqual(
            self.run_script(command, RESOLV_CONF=str(resolv), TASK_IFS="docker_gwbridge br-second"),
            0,
        )
        chains = self.chains()["iptables"]
        forward = chains["APIARY-SWARM-HOST"]
        for bridge in ("docker_gwbridge", "br-second"):
            allowed = forward.index(
                f"-i {bridge} -m conntrack --ctstate NEW --ctproto udp "
                "--ctorigdst 192.0.2.53 --ctorigdstport 53 -j RETURN"
            )
            for address in ("192.0.2.0/24", "10.8.0.3"):
                dropped = forward.index(
                    f"-i {bridge} -d {address} -m conntrack --ctstate NEW -j DROP"
                )
                self.assertLess(allowed, dropped)
        # A deny row is about other machines; it never opens anything here.
        self.assertNotIn("10.8.0.3", str(chains["APIARY-SWARM-INPUT"]))

    def test_the_repo_task_list_names_no_management_port(self) -> None:
        listed = [
            line.split()
            for line in TASK_HOSTS.read_text().splitlines()
            if line and not line.startswith("#")
        ]
        rows = [row for row in listed if row[0] != "deny"]
        self.assertTrue(rows)
        management = {"22", "2377", "3020", "3552", "5380", "5666", "7946", "18080", "19092"}
        self.assertEqual({port for _, _, port in rows} & management, set())
        self.assertIn(f"/etc/apiary/{TASK_HOSTS.name}", SERVICE.read_text())

    def test_no_network_of_ours_uses_a_denied_net(self) -> None:
        denied = [
            ipaddress.ip_network(line.split()[1])
            for line in TASK_HOSTS.read_text().splitlines()
            if line.startswith("deny ") and "/" in line
        ]
        self.assertEqual(len(denied), 2)
        tracked = subprocess.run(
            ["git", "ls-files", "*.yml", "*.yaml", "*.xml", "*.conf.example", "modules/*.json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()
        pattern = re.compile(
            r"subnet: *[\"']?([0-9.]+/[0-9]+)|<ip address=[\"']([0-9.]+)[\"']|^Address *= *([0-9.]+/[0-9]+)"
            r"|\"cidr\": \"([0-9.]+/[0-9]+)\"",
            re.MULTILINE,
        )
        seen = 0
        for name in tracked:
            for match in pattern.finditer((ROOT / name).read_text(errors="replace")):
                net = ipaddress.ip_network(next(g for g in match.groups() if g), strict=False)
                seen += 1
                for closed in denied:
                    self.assertFalse(net.overlaps(closed), f"{name}: {net} overlaps {closed}")
        self.assertGreater(seen, 30)

    def test_the_units_retry_and_then_raise_the_alarm(self) -> None:
        for unit in (SERVICE, PRECISION_SERVICE, WG_SERVICE):
            with self.subTest(unit=unit.name):
                text = unit.read_text()
                self.assertIn("Restart=on-failure\n", text)
                self.assertIn("StartLimitBurst=5\n", text)
                self.assertIn("OnFailure=apiary-unit-alarm@%n.service\n", text)


class GuardTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        fake = self.dir / "iptables"
        fake.write_text(FAKE)
        fake.chmod(0o755)
        fake6 = self.dir / "ip6tables"
        fake6.write_text(FAKE6)
        fake6.chmod(0o755)
        self.log = self.dir / "iptables.log"
        self.log6 = self.dir / "ip6tables.log"
        self.env = dict(
            os.environ,
            PATH=f"{self.dir}:{os.environ['PATH']}",
            FAKE_LOG=str(self.log),
            FAKE_LOG6=str(self.log6),
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_guard(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["sh", str(GUARD), *args], env=self.env, capture_output=True, text=True
        )

    def calls(self) -> str:
        """The rules are built under a second name, which then takes the place of the first."""
        return self.log.read_text().replace("-NEW", "") if self.log.exists() else ""

    def calls6(self) -> str:
        return self.log6.read_text().replace("-NEW", "") if self.log6.exists() else ""

    def test_apply_drops_listed_ports_except_the_hub_path(self) -> None:
        ports = self.dir / "ports.txt"
        ports.write_text("# comment\ntcp 25\nudp 69\n")
        r = self.run_guard("apply", str(ports))
        self.assertEqual(r.returncode, 0, r.stderr)
        log = self.calls()
        self.assertIn("-N APIARY-SWARM-HOST", log)
        self.assertIn(
            "-A APIARY-SWARM-HOST -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN", log
        )
        self.assertIn(
            "-A APIARY-SWARM-HOST -i wg0 -s 10.8.0.1/32 -m conntrack --ctorigdst 10.8.0.2 -j RETURN",
            log,
        )
        for proto, port in (("tcp", 25), ("udp", 69)):
            self.assertIn(
                f"--ctstate NEW --ctproto {proto} --ctorigdstport {port} -m conntrack --ctstate DNAT -j DROP",
                log,
            )
            self.assertIn(
                f"--ctstate NEW --ctproto {proto} --ctorigdstport {port} -m conntrack --ctstate DNAT -m limit",
                log,
            )
        self.assertIn("-I DOCKER-USER 1 -j APIARY-SWARM-HOST", log)
        # The hub RETURN must come before any DROP.
        lines = log.splitlines()
        hub = next(i for i, ln in enumerate(lines) if "-i wg0 -s 10.8.0.1/32" in ln)
        first_drop = next(i for i, ln in enumerate(lines) if ln.endswith("-j DROP"))
        self.assertLess(hub, first_drop)

    def test_only_dnat_flows_are_dropped(self) -> None:
        """#3769: every LOG/DROP is scoped to DNATed flows, i.e. flows whose
        original destination was a host address. Container-to-container,
        container egress and routed VM traffic are never DNATed."""
        ports = self.dir / "ports.txt"
        ports.write_text("tcp 8080\ntcp 3389\n")
        self.assertEqual(self.run_guard("apply", str(ports)).returncode, 0)
        rules = [
            ln for ln in self.calls().splitlines() if ln.endswith(("-j DROP", "--log-level 4"))
        ]
        self.assertEqual(len(rules), 4)
        for rule in rules:
            self.assertIn("-m conntrack --ctstate DNAT", rule)
        # No rule drops on the port alone.
        self.assertNotRegex(self.calls(), r"--ctorigdstport \d+ -j DROP")

    def test_local_containers_may_reach_the_hub_address(self) -> None:
        ports = self.dir / "ports.txt"
        ports.write_text("tcp 18083\n")
        self.assertEqual(self.run_guard("apply", str(ports)).returncode, 0)
        lines = self.calls().splitlines()
        first_drop = next(i for i, ln in enumerate(lines) if ln.endswith("-j DROP"))
        for ifname in ("docker0", "docker_gwbridge", "br-+"):
            rule = (
                f"-w -A APIARY-SWARM-HOST -i {ifname} -m conntrack --ctorigdst 10.8.0.2 -j RETURN"
            )
            self.assertIn(rule, lines)
            self.assertLess(lines.index(rule), first_drop)
        # The LAN uplinks get no exemption.
        self.assertNotIn("-i eno1", self.calls())
        self.assertNotIn("-i ens9f0", self.calls())

    def test_local_ifs_override(self) -> None:
        ports = self.dir / "ports.txt"
        ports.write_text("tcp 25\n")
        self.env["LOCAL_IFS"] = "br-test"
        self.assertEqual(self.run_guard("apply", str(ports)).returncode, 0)
        self.assertIn("-i br-test -m conntrack --ctorigdst 10.8.0.2 -j RETURN", self.calls())
        self.assertNotIn("-i docker0", self.calls())

    def test_checksum_covers_the_rule_shape(self) -> None:
        """A rule-shape change with an unchanged port list must not look
        applied: the comment checksum differs from the port file's alone."""
        ports = self.dir / "ports.txt"
        ports.write_text("tcp 25\n")
        self.assertEqual(self.run_guard("apply", str(ports)).returncode, 0)
        file_only = subprocess.run(
            ["sha256sum", str(ports)], capture_output=True, text=True
        ).stdout[:12]
        comment = next(ln for ln in self.calls().splitlines() if "-m comment --comment" in ln)
        self.assertNotIn(file_only, comment)

    def test_invalid_rows_change_nothing(self) -> None:
        for bad in ("sctp 25\n", "tcp 70000\n", "tcp 25 extra\n", "tcp x\n"):
            ports = self.dir / "bad.txt"
            ports.write_text(bad)
            r = self.run_guard("apply", str(ports))
            self.assertNotEqual(r.returncode, 0, bad)
        self.assertEqual(self.calls(), "")

    def test_repo_list_is_valid(self) -> None:
        r = self.run_guard("apply", str(PORTS))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_loopback_ports_drop_before_every_exemption(self) -> None:
        """#3587: a loopback-only port (127.0.0.1 in Compose) is dropped for
        every DNATed flow, the VPS hub and local bridges included, so its
        DROP comes before the hub and bridge RETURNs."""
        ports = self.dir / "ports.txt"
        ports.write_text("tcp 25\n")
        loopback = self.dir / "loopback.txt"
        loopback.write_text("# ghidra\ntcp 9090\n")
        r = self.run_guard("apply", str(ports), str(loopback))
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = self.calls().splitlines()
        drop = next(
            i
            for i, ln in enumerate(lines)
            if "--ctorigdstport 9090 -m conntrack --ctstate DNAT -j DROP" in ln
        )
        log = next(i for i, ln in enumerate(lines) if "apiary-swarm-loopback: " in ln)
        hub = next(i for i, ln in enumerate(lines) if "-i wg0 -s 10.8.0.1/32" in ln)
        bridges = [i for i, ln in enumerate(lines) if "--ctorigdst 10.8.0.2 -j RETURN" in ln]
        self.assertLess(log, drop)
        self.assertLess(drop, hub)
        self.assertTrue(all(drop < i for i in bridges))
        # The hub list still works after the loopback rules.
        sensor = next(
            i
            for i, ln in enumerate(lines)
            if "--ctorigdstport 25 -m conntrack --ctstate DNAT -j DROP" in ln
        )
        self.assertLess(hub, sensor)

    def test_loopback_list_changes_the_checksum(self) -> None:
        ports = self.dir / "ports.txt"
        ports.write_text("tcp 25\n")
        self.assertEqual(self.run_guard("apply", str(ports)).returncode, 0)
        without = next(ln for ln in self.calls().splitlines() if "-m comment --comment" in ln)
        self.log.unlink()
        loopback = self.dir / "loopback.txt"
        loopback.write_text("tcp 9090\n")
        self.assertEqual(self.run_guard("apply", str(ports), str(loopback)).returncode, 0)
        with_lb = next(ln for ln in self.calls().splitlines() if "-m comment --comment" in ln)
        self.assertNotEqual(without, with_lb)

    def test_unreadable_or_invalid_loopback_list_changes_nothing(self) -> None:
        ports = self.dir / "ports.txt"
        ports.write_text("tcp 25\n")
        r = self.run_guard("apply", str(ports), str(self.dir / "missing.txt"))
        self.assertEqual(r.returncode, 2)
        bad = self.dir / "bad.txt"
        bad.write_text("tcp 9090 extra\n")
        self.assertNotEqual(self.run_guard("apply", str(ports), str(bad)).returncode, 0)
        self.assertEqual(self.calls(), "")

    def test_repo_lists_are_valid_together(self) -> None:
        r = self.run_guard("apply", str(PORTS), str(LOOPBACK))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_service_applies_the_loopback_list(self) -> None:
        self.assertIn(
            "apply /etc/apiary/homeserver-swarm-host-ports.txt "
            "/etc/apiary/homeserver-swarm-loopback-ports.txt",
            SERVICE.read_text(),
        )

    def test_loopback_ports_dropped_over_ipv6(self) -> None:
        """#4977: docker-proxy also listens on [::]; IPv6 reaches it as host
        INPUT, never through the IPv4 DOCKER-USER rules. The IPv6 chain drops
        every NEW flow to a loopback-only port that does not arrive on lo."""
        ports = self.dir / "ports.txt"
        ports.write_text("tcp 25\n")
        loopback = self.dir / "loopback.txt"
        loopback.write_text("# ghidra\ntcp 9090\nudp 5353\n")
        r = self.run_guard("apply", str(ports), str(loopback))
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = self.calls6().splitlines()
        self.assertIn("-w -N APIARY-SWARM-HOST6", lines)
        lo = lines.index("-w -A APIARY-SWARM-HOST6 -i lo -j RETURN")
        for proto, port in (("tcp", 9090), ("udp", 5353)):
            rule = (
                f"-w -A APIARY-SWARM-HOST6 -m conntrack --ctstate NEW --ctproto {proto} "
                f"--ctorigdstport {port} -j DROP"
            )
            self.assertIn(rule, lines)
            self.assertLess(lo, lines.index(rule))
        self.assertIn("apiary-swarm-loopback6: ", self.calls6())
        self.assertIn("-w -I INPUT 1 -j APIARY-SWARM-HOST6", lines)
        self.assertIn(
            "-w -I DOCKER-USER 1 -m conntrack --ctstate DNAT -j APIARY-SWARM-HOST6", lines
        )
        # The hub-reachable sensor list stays IPv4-only.
        self.assertNotIn("--ctorigdstport 25", self.calls6())
        # Both chains carry the same applied-state checksum.
        c4 = next(ln for ln in self.calls().splitlines() if "-m comment --comment" in ln)
        c6 = next(ln for ln in lines if "-m comment --comment" in ln)
        self.assertEqual(c4.split("--comment ")[1], c6.split("--comment ")[1])

    def test_no_loopback_list_leaves_ipv6_alone(self) -> None:
        ports = self.dir / "ports.txt"
        ports.write_text("tcp 25\n")
        self.assertEqual(self.run_guard("apply", str(ports)).returncode, 0)
        self.assertEqual(self.calls6(), "")

    def write_list(self, name: str, text: str) -> str:
        path = self.dir / name
        path.write_text(text)
        return str(path)

    def test_loopback_ports_dropped_on_input_for_swarm_tasks(self) -> None:
        """#4990: a flow from docker_gwbridge is not DNATed; it reaches
        docker-proxy as host INPUT. Only lo may open a loopback-only port."""
        ports = self.write_list("ports.txt", "tcp 25\n")
        loopback = self.write_list("loopback.txt", "tcp 9090\n")
        r = self.run_guard("apply", ports, loopback)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = self.calls().splitlines()
        rules = [ln for ln in lines if ln.startswith("-w -A APIARY-SWARM-INPUT")]
        self.assertEqual(rules[0], "-w -A APIARY-SWARM-INPUT -i lo -j RETURN")
        self.assertIn(
            "-w -A APIARY-SWARM-INPUT -m conntrack --ctstate NEW --ctproto tcp "
            "--ctorigdstport 9090 -j DROP",
            rules,
        )
        self.assertIn("-w -I INPUT 1 -j APIARY-SWARM-INPUT", lines)
        # Local containers may still use the hub-reachable list (#3769).
        self.assertFalse([ln for ln in rules if "--ctorigdstport 25" in ln])

    def test_builder_ports_open_to_docker0_only(self) -> None:
        """#3587: the CI mirror answers a container on docker0 at 172.16.0.1
        and nobody else: the DROP precedes the hub and bridge exemptions."""
        ports = self.write_list("ports.txt", "")
        builder = self.write_list("builder.txt", "tcp 15555\n")
        r = self.run_guard("apply", ports, "", builder)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = self.calls().splitlines()
        allow = lines.index(
            "-w -A APIARY-SWARM-HOST -i docker0 -m conntrack --ctstate NEW --ctproto tcp "
            "--ctorigdst 172.16.0.1 --ctorigdstport 15555 -j RETURN"
        )
        drop = next(
            i
            for i, ln in enumerate(lines)
            if "APIARY-SWARM-HOST " in ln
            and "--ctorigdstport 15555 -m conntrack --ctstate DNAT -j DROP" in ln
        )
        hub = next(i for i, ln in enumerate(lines) if "-i wg0 -s 10.8.0.1/32" in ln)
        self.assertLess(allow, drop)
        self.assertLess(drop, hub)
        self.assertTrue(
            any(
                "APIARY-SWARM-INPUT" in ln and "--ctorigdstport 15555 -j DROP" in ln for ln in lines
            )
        )
        self.assertIn("--ctorigdstport 15555 -j DROP", self.calls6())

    def test_builder_list_is_checked_and_changes_the_checksum(self) -> None:
        ports = self.write_list("ports.txt", "tcp 25\n")
        for bad in (str(self.dir / "missing"), self.write_list("bad.txt", "tcp x\n")):
            self.assertNotEqual(self.run_guard("apply", ports, "", bad).returncode, 0)
        self.assertEqual(self.calls(), "")

        def checksum() -> str:
            return next(ln for ln in self.calls().splitlines() if "-m comment --comment" in ln)

        self.assertEqual(self.run_guard("apply", ports).returncode, 0)
        without = checksum()
        self.log.unlink()
        builder = self.write_list("builder.txt", "tcp 15555\n")
        self.assertEqual(self.run_guard("apply", ports, "", builder).returncode, 0)
        self.assertNotEqual(without, checksum())

    def test_both_hosts_apply_their_builder_list(self) -> None:
        self.assertIn("/etc/apiary/homeserver-swarm-builder-ports.txt", SERVICE.read_text())
        self.assertIn(
            'apply /etc/apiary/precision-swarm-host-ports.txt "" '
            "/etc/apiary/precision-swarm-builder-ports.txt",
            PRECISION_SERVICE.read_text(),
        )
        r = self.run_guard("apply", str(PORTS), str(LOOPBACK), str(BUILDER))
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.run_guard("apply", str(PRECISION_PORTS), "", str(PRECISION_BUILDER))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_usage(self) -> None:
        self.assertEqual(self.run_guard().returncode, 2)
        self.assertEqual(self.run_guard("apply").returncode, 2)


if __name__ == "__main__":
    unittest.main()
