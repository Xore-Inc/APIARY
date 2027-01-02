"""Limits for answers without an end: the sending side's ceiling
(ops/firewall/home-uplink-share.sh), the settings in the stacks and the proxy
route, and the upload watch (scripts/sensor-upload-watch.py)."""

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
SHARE = ROOT / "ops/firewall/home-uplink-share.sh"
LIST = ROOT / "ops/firewall/hosts/homeserver-uplink-share.txt"
spec = importlib.util.spec_from_file_location(
    "sensor_upload_watch", ROOT / "scripts/sensor-upload-watch.py"
)
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)


def rows(path=LIST):
    words = [line.split("#")[0].split() for line in path.read_text().splitlines()]
    return [w for w in words if w]


class UplinkShare(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = self.dir / "tc.log"
        # Plays one interface: remembers the root queue, refuses what FAIL names.
        (self.dir / "tc").write_text(
            '#!/bin/sh\necho "$*" >>"$LOG"\n'
            'case "$*" in\n'
            '  "qdisc show"*) cat "$DIR/root" 2>/dev/null ;;\n'
            '  "qdisc add dev wg0 root"*) echo "qdisc htb 1: root refcnt 2" >"$DIR/root" ;;\n'
            '  "qdisc del dev wg0 root"*) rm "$DIR/root" ;;\n'
            "esac\n"
            '[ -z "${FAIL:-}" ] || case "$*" in "$FAIL"*) exit 2 ;; esac\n'
        )
        (self.dir / "tc").chmod(0o755)

    def run_share(self, *args, **env):
        self.log.unlink(missing_ok=True)
        env = {
            "PATH": f"{self.dir}:{os.environ['PATH']}",
            "LOG": str(self.log),
            "DIR": str(self.dir),
            **env,
        }
        done = subprocess.run([str(SHARE), *args], env=env, capture_output=True, text=True)
        calls = self.log.read_text().splitlines() if self.log.exists() else []
        return done, [c for c in calls if not c.startswith("qdisc show")]

    def listed(self, text):
        path = self.dir / "list"
        path.write_text(text)
        return str(path)

    def test_every_row_changes_what_is_built(self):
        done, calls = self.run_share(
            "apply", self.listed("rate 900 # all\ntcp 7001\ntcp 7002\ntcp 7001\n")
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        built = "\n".join(calls)
        self.assertIn("rate 900kbit ceil 900kbit", built)
        self.assertEqual(re.findall(r"src_port (\d+) classid 1:10", built), ["7001", "7002"])
        self.assertIn("htb default 0", built)
        # Applied again it replaces its own queue.
        _, calls = self.run_share("apply", self.listed("rate 800\ntcp 7001\n"))
        self.assertEqual(calls[0], "qdisc del dev wg0 root")

    def test_a_list_that_cannot_be_read_right_changes_nothing(self):
        for text in (
            "tcp 7001\n",
            "rate 900\n",
            "rate 900\nrate 800\ntcp 1\n",
            "rate 9\ntcp 1\n",
            "rate 900\ntcp 70000\n",
            "rate 900\nudp 53\n",
            "rate 900\ntcp 1 2\n",
            "rate 9x\ntcp 1\n",
        ):
            with self.subTest(text=text):
                done, calls = self.run_share("apply", self.listed(text))
                self.assertNotEqual(done.returncode, 0)
                self.assertEqual(calls, [])

    def test_a_step_that_fails_leaves_no_half_queue(self):
        done, calls = self.run_share("apply", self.listed("rate 900\ntcp 1\n"), FAIL="filter add")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(calls[-1], "qdisc del dev wg0 root")

    def test_somebody_elses_queue_stays(self):
        (self.dir / "root").write_text("qdisc fq_codel 0: root refcnt 2\n")
        for args in (("apply", self.listed("rate 900\ntcp 1\n")), ("rollback",)):
            done, calls = self.run_share(*args)
            self.assertEqual(calls, [])
        self.assertEqual(done.returncode, 0)

    def test_the_kernel_takes_it_and_only_listed_ports_share_the_rate(self):
        """The real thing between two network namespaces, without root."""
        lab = ["unshare", "-rUn", "sh", "-ec"]
        probe = subprocess.run(
            [*lab, "ip link add wg0 type dummy && tc qdisc add dev wg0 root handle 1: htb"],
            capture_output=True,
            text=True,
        )
        if probe.returncode != 0:
            self.skipTest(f"no network namespace with tc here: {probe.stderr.strip()[:120]}")
        # Loopback carries both ends; its packets pass the queue once.
        listed = self.listed("rate 2000\ntcp 7001\n")
        script = f"""
          ip link set lo up mtu 1420
          HUB_IF=lo {SHARE} apply {listed}
          exec {sys.executable} {ROOT}/scripts/tests/slow_answer_lab.py
        """
        done = subprocess.run([*lab, script], capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        mbit = json.loads(done.stdout)
        for name in ("many", "reconnecting"):
            self.assertLess(mbit[name], 2.3, mbit)
        self.assertGreater(mbit["many"], 1.0, mbit)
        self.assertGreater(mbit["other_port_meanwhile"], 50, mbit)


class Settings(unittest.TestCase):
    def setUp(self):
        stacks = ROOT / "swarm/stacks"
        bridge = yaml.safe_load((stacks / "vps-portbridge/stack.yml").read_text())
        self.raw = dict(e.split("=", 1) for e in bridge["services"]["portbridge"]["environment"])
        edge = yaml.safe_load((stacks / "vps-edge/stack.yml").read_text())
        self.proxied = edge["services"]["hellpot"]
        self.dynamic = yaml.safe_load((ROOT / "vps/traefik/dynamic.yml").read_text())["http"]

    def targets(self, env):
        slow = env["TCP_SLOW_PORTS"].split()
        rules = [r.split(":") for r in env["RULES"].split() if r.startswith("tcp:")]
        return {r[3] for r in rules if r[1] in slow}

    def test_every_slow_door_is_under_the_ceiling(self):
        ports = {w[1] for w in rows() if w[0] == "tcp"}
        doors = self.targets(self.raw) | self.targets(self.proxied["environment"])
        self.assertEqual(ports, doors)

    def test_all_places_together_fit_under_the_ceiling(self):
        payload = sum(
            int(e["TCP_SLOW_CONNECTIONS"]) * int(e["TCP_SLOW_BYTES_PER_SECOND"]) * 8 / 1000
            for e in (self.raw, self.proxied["environment"])
        )
        rate = next(int(w[1]) for w in rows() if w[0] == "rate")
        self.assertLess(payload, rate)

    def test_the_relay_knows_every_setting_of_the_stacks(self):
        source = (ROOT / "vps/portbridge/slow.go").read_text()
        for env in (self.raw, self.proxied["environment"]):
            names = {n for n in env if n.startswith("TCP_SLOW_")}
            self.assertEqual(names, set(re.findall(r'"(TCP_SLOW_\w+)"', source)))

    def test_the_proxied_way_counts_visitors_in_the_proxy(self):
        self.assertEqual(self.proxied["environment"]["TCP_SLOW_VISITOR_CONNECTIONS"], "0")
        routes = [r for r in self.dynamic["routers"].values() if r["service"] == "honeypot-hellpot"]
        self.assertTrue(routes)
        for route in routes:
            # The second one's answer goes through the first.
            self.assertEqual(
                route["middlewares"][-2:], ["slow-answer-plain", "slow-answer-visitor"]
            )
        limit = self.dynamic["middlewares"]["slow-answer-visitor"]["inFlightReq"]
        self.assertGreater(limit["amount"], 0)
        self.assertEqual(limit["sourceCriterion"]["ipStrategy"]["depth"], 1)


class UploadWatch(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory())) / "s.json"
        self.clock, self.calls, self.issue = 1_000_000.0, [], ""
        self.containers = {}

    def put(self, key, stack, mbytes, created=0):
        self.containers[key] = {"stack": stack, "created": created, "sent": int(mbytes * 1e6)}

    def gh(self, *args):
        self.calls.append(args)
        return self.issue if args[:2] == ("issue", "list") else ""

    def sweep(self, *args, after=300):
        self.clock += after
        self.calls = []
        argv = ["watch", "--state", str(self.state), *args]
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(watch, "sent_now", lambda *_: self.containers),
            mock.patch.object(watch.time, "time", lambda: self.clock),
            mock.patch.object(watch, "gh", self.gh),
            mock.patch.object(watch, "REPO", "o/r"),
            mock.patch.object(watch.subprocess, "run"),
            mock.patch("builtins.print"),
        ):
            self.assertEqual(watch.main(), 0)
        return [c[1] for c in self.calls if c[1] != "list"]

    def test_alarm_after_two_runs_over_and_closed_when_under(self):
        self.put("a", "sensor-a", 1000)
        self.assertEqual(self.sweep(), [])
        self.put("a", "sensor-a", 1300)  # 8 Mbit/s
        self.assertEqual(self.sweep(), [])
        self.put("a", "sensor-a", 1600)
        self.assertEqual(self.sweep(), ["create"])
        text = " ".join(self.calls[-1])
        self.assertNotRegex(text, r"sensor-a|\d Mbit|8\.0")
        self.issue = "7"
        self.put("a", "sensor-a", 1900)
        self.assertEqual(self.sweep(), ["comment"])
        self.assertEqual(self.sweep(), ["close"])

    def test_both_settings_move_the_alarm(self):
        for args, want in (
            (("--max-mbit", "9"), []),
            (("--max-mbit", "1"), ["create"]),
            (("--runs", "1"), ["create"]),
        ):
            with self.subTest(args=args):
                self.state.unlink(missing_ok=True)
                self.put("a", "sensor-a", 0)
                self.sweep(*args)
                self.put("a", "sensor-a", 250)  # 6.7 Mbit/s
                self.sweep(*args)
                self.put("a", "sensor-a", 500)
                got = self.sweep(*args)
                self.assertEqual(got, want)

    def test_sensors_count_together_and_a_restart_is_no_flood(self):
        before = {
            "time": 1000,
            "containers": {"a": {"sent": 9_000_000_000}, "b": {"sent": 0}},
        }
        now = {
            "a": {"stack": "sensor-a", "created": 1, "sent": 1_000_000},  # began again
            "b": {"stack": "sensor-b", "created": 1, "sent": 1_000_000},
            "new": {"stack": "sensor-b", "created": 1100, "sent": 1_000_000},
            "seen late": {"stack": "sensor-c", "created": 1, "sent": 9_000_000_000},
        }
        got = watch.rates(before, now, 1100)
        self.assertEqual(
            {k: round(v, 3) for k, v in got.items()}, {"sensor-a": 0.08, "sensor-b": 0.16}
        )
        self.assertIsNone(watch.rates(before, now, 1000 + watch.LONGEST_GAP + 1))

    def test_a_run_by_hand_does_not_lose_the_count(self):
        self.put("a", "sensor-a", 0)
        self.sweep()
        self.put("a", "sensor-a", 300)
        self.sweep()
        self.sweep(after=5)
        self.put("a", "sensor-a", 600)
        self.assertEqual(self.sweep(after=295), ["create"])

    def test_nothing_to_read_is_a_failure(self):
        with self.assertRaises(SystemExit):
            self.sweep()


if __name__ == "__main__":
    unittest.main()
