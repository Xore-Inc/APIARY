"""#5411: sensor-egress-guard.sh cuts a sensor's way out when its switch is true.

Run against fake docker, nsenter, ip and iptables that keep their state in one
JSON file: per task (pid) its chains, and a count of changes.
"""

import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "ops/firewall/sensor-egress-guard.sh"
CONF = ROOT / "ops/firewall/hosts/homeserver-sensor-egress.conf"
UNIT = ROOT / "ops/firewall/apiary-sensor-egress.service"
INSTALLER = ROOT / "ops/firewall/install-host-guards.sh"
SWITCHES = ("COWRIE_AIR_GAPPED", "DIONAEA_AIR_GAPPED", "TANNER_AIR_GAPPED")

FAKE = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json, os, sys
    tool, args = os.path.basename(sys.argv[0]), sys.argv[1:]
    path = os.environ["FAKE_STATE"]
    state = json.load(open(path))

    def end(rc=0, out=""):
        json.dump(state, open(path, "w"))
        if out:
            print(out)
        sys.exit(rc)

    if tool == "docker":
        if args[0] == "ps":
            service = args[-1].split("=", 2)[2]
            end(out="\\n".join(i for i, t in state["tasks"].items() if t["service"] == service))
        if args[0] == "inspect":
            task = state["tasks"].get(args[-1])
            if not task:
                end(1)
            end(out=str(task["pid"]))
        if args[0] == "events":
            # Each call: the next queued batch of new tasks. None left: dockerd is gone.
            if not state["events"]:
                end(1)
            batch = state["events"].pop(0)
            state["tasks"].update(batch)
            end(out="\\n".join(batch))
    if tool == "nsenter":
        os.environ["FAKE_PID"] = args[1]
        os.execvp(args[3], args[3:])
    pid = os.environ["FAKE_PID"]
    if tool == "ip":
        if "-6" in args:
            end()
        end(out="default via 172.16.41.1 dev eth1" if state["routed"].get(pid, True) else "")

    table = state["ns"].setdefault(pid, {}).setdefault(tool, {"OUTPUT": []})
    args = [a for a in args if a not in ("-w", "-n")]
    op, chain, rest = args[0], args[1], " ".join(args[2:])
    if op == "-L":
        end(0 if chain in table else 1)
    if op == "-C":
        end(0 if rest in table.get(chain, []) else 1)
    state["changes"] += 1
    if pid in state.get("broken", []):
        end(4)
    if op == "-N":
        if chain in table:
            end(1)
        table[chain] = []
    elif op == "-A":
        table[chain].append(rest)
    elif op == "-I":
        table[chain].insert(int(args[2]) - 1, " ".join(args[3:]))
    elif op == "-D":
        table[chain].remove(rest)
    elif op == "-F":
        table[chain] = []
    elif op == "-X":
        del table[chain]
    end()
    """
)


def task(service: str, pid: int) -> dict:
    return {"service": service, "pid": pid}


class SensorEgressGuardTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for tool in ("docker", "nsenter", "ip", "iptables", "ip6tables"):
            (self.dir / tool).write_text(FAKE)
            (self.dir / tool).chmod(0o755)
        self.state_file = self.dir / "state.json"
        self.conf = self.dir / "egress.conf"
        self.save(
            {
                "tasks": {
                    "cow": task("sensor-cowrie_cowrie", 10),
                    "dio": task("sensor-dionaea_dionaea", 20),
                    "rel": task("sensor-dionaea_tftp-relay", 21),
                    "tan": task("tanner_tanner", 30),
                    "oth": task("sensor-http_http", 40),
                },
                "ns": {},
                "routed": {},
                "events": [],
                "changes": 0,
            }
        )

    def save(self, state: dict) -> None:
        self.state_file.write_text(json.dumps(state))

    def state(self) -> dict:
        return json.loads(self.state_file.read_text())

    def switch(self, **values: str) -> None:
        self.conf.write_text("# test\n" + "".join(f"{k}={v}\n" for k, v in values.items()))

    def run_guard(self, *args: str) -> subprocess.CompletedProcess:
        env = dict(
            os.environ,
            PATH=f"{self.dir}:{os.environ['PATH']}",
            FAKE_STATE=str(self.state_file),
            PROC_DIR=str(self.dir / "proc"),
        )
        return subprocess.run(
            ["sh", str(GUARD), *args], env=env, capture_output=True, text=True, timeout=60
        )

    def closed_pids(self) -> list[str]:
        return sorted(
            pid
            for pid, tools in self.state()["ns"].items()
            if all("-j APIARY-EGRESS" in t.get("OUTPUT", []) for t in tools.values())
        )

    def test_false_changes_nothing(self) -> None:
        self.switch(**{name: "false" for name in SWITCHES})
        for action in (("apply",), ("watch",), ("status",)):
            done = self.run_guard(*action, str(self.conf))
            self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.state()["changes"], 0)
        self.assertEqual(self.state()["ns"].get("10", {}).get("iptables", {}).get("OUTPUT"), [])

    def test_the_repository_defaults_are_false(self) -> None:
        done = self.run_guard("apply", str(CONF))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.state()["changes"], 0)

    def test_true_closes_that_sensors_tasks_only(self) -> None:
        self.switch(DIONAEA_AIR_GAPPED="true")
        done = self.run_guard("apply", str(self.conf))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.closed_pids(), ["20", "21"])
        for tool, reject in (("iptables", "icmp-net-unreachable"), ("ip6tables", "icmp6-no-route")):
            chain = self.state()["ns"]["20"][tool]["APIARY-EGRESS"]
            self.assertEqual(
                chain,
                [
                    "-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
                    f"-o eth1 -j REJECT --reject-with {reject}",
                ],
            )
        changes = self.state()["changes"]
        self.assertEqual(self.run_guard("apply", str(self.conf)).returncode, 0)
        self.assertEqual(self.state()["changes"], changes, "a second apply writes nothing")
        status = self.run_guard("status", str(self.conf))
        self.assertEqual(status.returncode, 0, status.stdout)
        self.assertIn("sensor-dionaea_dionaea dio: closed", status.stdout)
        self.assertIn("COWRIE_AIR_GAPPED=false", status.stdout)
        self.assertIn("sensor-cowrie_cowrie cow: open", status.stdout)

    def test_a_new_task_is_reported_open_and_then_closed(self) -> None:
        self.switch(COWRIE_AIR_GAPPED="true")
        self.run_guard("apply", str(self.conf))
        state = self.state()
        state["tasks"]["cow"] = task("sensor-cowrie_cowrie", 11)
        self.save(state)
        status = self.run_guard("status", str(self.conf))
        self.assertEqual(status.returncode, 1)
        self.assertIn("sensor-cowrie_cowrie cow: open", status.stdout)
        self.assertEqual(self.run_guard("apply", str(self.conf)).returncode, 0)
        self.assertIn("11", self.closed_pids())

    def test_false_again_and_rollback_remove_the_rule(self) -> None:
        for undo in ("apply", "rollback"):
            self.switch(COWRIE_AIR_GAPPED="true")
            self.run_guard("apply", str(self.conf))
            self.switch(COWRIE_AIR_GAPPED="false")
            args = (undo, str(self.conf)) if undo == "apply" else (undo,)
            done = self.run_guard(*args)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(self.state()["ns"]["10"]["iptables"], {"OUTPUT": []})
            self.assertEqual(self.state()["ns"]["10"]["ip6tables"], {"OUTPUT": []})

    def test_status_fails_for_a_switched_service_without_a_task(self) -> None:
        self.switch(TANNER_AIR_GAPPED="true")
        self.run_guard("apply", str(self.conf))
        status = self.run_guard("status", str(self.conf))
        self.assertIn("sensor-snare_snare: no task on this host", status.stdout)
        self.assertEqual(status.returncode, 1)

    def test_a_task_without_a_default_route_counts_as_closed(self) -> None:
        state = self.state()
        state["routed"] = {"10": False}
        self.save(state)
        self.switch(COWRIE_AIR_GAPPED="true")
        self.assertEqual(self.run_guard("apply", str(self.conf)).returncode, 0)
        status = self.run_guard("status", str(self.conf))
        self.assertIn("closed (no route out)", status.stdout)
        self.assertEqual(status.returncode, 0)

    def test_status_says_when_the_host_looks_names_up(self) -> None:
        self.switch(COWRIE_AIR_GAPPED="true")
        self.run_guard("apply", str(self.conf))
        resolv = self.dir / "proc/10/root/etc/resolv.conf"
        resolv.parent.mkdir(parents=True)
        resolv.write_text("nameserver 127.0.0.11\n# ExtServers: [host(127.0.0.53)]\n")
        status = self.run_guard("status", str(self.conf))
        self.assertEqual(status.returncode, 1)
        self.assertIn("the host still looks up names", status.stdout)

    def test_a_task_that_cannot_be_closed_fails_the_run(self) -> None:
        state = self.state()
        state["broken"] = ["10"]
        self.save(state)
        self.switch(COWRIE_AIR_GAPPED="true")
        done = self.run_guard("apply", str(self.conf))
        self.assertEqual(done.returncode, 1)
        self.assertIn("could not close", done.stderr)

    def test_what_it_does_not_understand_is_refused(self) -> None:
        for row in ("COWRIE_AIR_GAPPED=True", "COWRIE_AIRGAPPED=true", "COWRIE_AIR_GAPPED"):
            self.conf.write_text(row + "\n")
            done = self.run_guard("apply", str(self.conf))
            self.assertEqual(done.returncode, 2, row)
        self.assertEqual(self.state()["changes"], 0)
        self.assertEqual(self.run_guard("apply", str(self.dir / "missing")).returncode, 2)

    def test_watch_closes_a_task_that_starts_later(self) -> None:
        state = self.state()
        state["events"] = [{"new": task("tanner_tanner_web", 50)}]
        self.save(state)
        self.switch(TANNER_AIR_GAPPED="true")
        done = self.run_guard("watch", str(self.conf))
        # The fake ends the watch by failing once no event batch is left.
        self.assertIn("tanner_tanner_web new: way out closed", done.stdout)
        self.assertEqual(self.closed_pids(), ["30", "50"])


class WiringTest(unittest.TestCase):
    def test_every_switch_names_a_stack_the_sensor_module_has(self) -> None:
        module = json.loads((ROOT / "modules/apiary-sensors.json").read_text())
        stacks = {stack["name"] for stack in module["stacks"]}
        text = GUARD.read_text()
        for switch in SWITCHES:
            line = text.split(f"    {switch}) echo '", 1)[1].split("'", 1)[0]
            self.assertTrue(line.split(), switch)
            for service in line.split():
                self.assertIn(service.partition("_")[0], stacks, service)

    def test_the_switch_file_and_the_script_name_the_same_switches(self) -> None:
        rows = [r for r in CONF.read_text().splitlines() if r and not r.startswith("#")]
        self.assertEqual(rows, [f"{name}=false" for name in SWITCHES])
        self.assertIn(f"switches='{' '.join(SWITCHES)}'", GUARD.read_text())

    def test_the_installer_keeps_a_set_switch_and_starts_the_unit(self) -> None:
        installer = INSTALLER.read_text()
        self.assertIn("[[ -e $etc/homeserver-sensor-egress.conf ]] ||", installer)
        self.assertIn("apiary-sensor-egress)", installer)
        unit = UNIT.read_text()
        self.assertIn(
            "apiary-sensor-egress-guard watch /etc/apiary/homeserver-sensor-egress.conf", unit
        )
        self.assertNotIn("ExecStop", unit, "stopping the watcher must not open anything")


if __name__ == "__main__":
    unittest.main()
