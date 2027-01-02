"""Limits for answers without an end: the sending side's ceiling
(ops/firewall/home-uplink-share.sh), the settings in the stacks and the proxy
route, and the upload watch (scripts/sensor-upload-watch.py)."""

import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import own_limits  # noqa: E402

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
            "UPLINK_SHARE_CONF": str(self.dir / "conf"),
            "UPLINK_SHARE_OWN": str(self.dir / "own"),
            **env,
        }
        done = subprocess.run([str(SHARE), *args], env=env, capture_output=True, text=True)
        calls = self.log.read_text().splitlines() if self.log.exists() else []
        return done, [c for c in calls if not c.startswith("qdisc show")]

    def rate(self, value):
        (self.dir / "conf").write_text(f"# private\nUPLINK_SHARE_KBIT = {value}\n")

    def listed(self, text):
        path = self.dir / "list"
        path.write_text(text)
        return str(path)

    def test_every_row_changes_what_is_built(self):
        self.rate(900)
        done, calls = self.run_share(
            "apply", self.listed("# all\ntcp 7001 # one\ntcp 7002\ntcp 7001\n")
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        built = "\n".join(calls)
        self.assertIn("rate 900kbit ceil 900kbit", built)
        self.assertEqual(re.findall(r"src_port (\d+) classid 1:10", built), ["7001", "7002"])
        self.assertIn("htb default 0", built)
        # Applied again it replaces its own queue.
        self.rate(800)
        _, calls = self.run_share("apply", self.listed("tcp 7001\n"))
        self.assertEqual(calls[0], "qdisc del dev wg0 root")
        self.assertIn("rate 800kbit ceil 800kbit", "\n".join(calls))

    def test_without_a_usable_rate_it_keeps_one_of_its_own(self):
        seen = set()
        for value in (None, "0", "499", "10001", "9x", "99999999"):
            with self.subTest(value=value):
                if value:
                    self.rate(value)
                done, calls = self.run_share("apply", self.listed("tcp 7001\n"))
                self.assertEqual(done.returncode, 0, done.stderr)
                rate = re.search(r"rate (\d+)kbit", "\n".join(calls))[1]
                self.assertTrue(500 <= int(rate) <= 2875, rate)
                self.assertIn("UPLINK_SHARE_KBIT", done.stderr)
                self.assertNotIn(rate, done.stdout + done.stderr)
                seen.add(rate)
        self.assertEqual(len(seen), 1)
        self.assertEqual((self.dir / "own").stat().st_mode & 0o777, 0o600)
        # Another installation has another one.
        for i in range(4):
            own = str(self.dir / f"own{i}")
            _, calls = self.run_share("apply", self.listed("tcp 1\n"), UPLINK_SHARE_OWN=own)
            seen.add(re.search(r"rate (\d+)kbit", "\n".join(calls))[1])
        self.assertGreater(len(seen), 1)

    def test_a_list_that_cannot_be_read_right_changes_nothing(self):
        for text in (
            "# none\n",
            "rate 900\ntcp 1\n",
            "tcp 70000\n",
            "tcp 1\nudp 53\n",
            "tcp 1 2\n",
            "tcp x\n",
        ):
            with self.subTest(text=text):
                done, calls = self.run_share("apply", self.listed(text))
                self.assertNotEqual(done.returncode, 0)
                self.assertEqual(calls, [])

    def test_a_step_that_fails_leaves_no_half_queue(self):
        done, calls = self.run_share("apply", self.listed("tcp 1\n"), FAIL="filter add")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(calls[-1], "qdisc del dev wg0 root")

    def test_somebody_elses_queue_stays(self):
        (self.dir / "root").write_text("qdisc fq_codel 0: root refcnt 2\n")
        for args in (("apply", self.listed("tcp 1\n")), ("rollback",)):
            done, calls = self.run_share(*args)
            self.assertEqual(calls, [])
        self.assertEqual(done.returncode, 0)

    def test_the_kernel_takes_it_and_only_listed_ports_share_the_rate(self):
        """The real thing between two network namespaces, without root."""
        for lab in (["unshare", "-rUn"], ["sudo", "-n", "unshare", "-n"]):
            lab += ["sh", "-ec"]
            probe = subprocess.run(
                [*lab, "ip link add wg0 type dummy && tc qdisc add dev wg0 root handle 1: htb"],
                capture_output=True,
                text=True,
            )
            if probe.returncode == 0:
                break
        else:
            why = f"no network namespace with tc here: {probe.stderr.strip()[:120]}"
            warnings.warn(why, stacklevel=1)  # the only word on it in a CI log
            self.skipTest(why)
        # Loopback carries both ends; its packets pass the queue once.
        self.rate(2000)
        listed = self.listed("tcp 7001\n")
        script = f"""
          ip link set lo up mtu 1420
          UPLINK_SHARE_CONF={self.dir}/conf HUB_IF=lo {SHARE} apply {listed}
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

    def test_no_amount_is_in_a_public_file(self):
        source = (ROOT / "vps/portbridge/slow.go").read_text()
        names = set(re.findall(r'limit\{"(\w+)"', source))
        self.assertEqual(len(names), 4)
        names |= {*watch.RANGES, "UPLINK_SHARE_KBIT", "SLOW_ANSWER_VISITOR_CONNECTIONS"}
        for env in (self.raw, self.proxied["environment"]):
            self.assertEqual(names & set(env), set())
            self.assertEqual(env["TCP_SLOW_LIMITS_FILE"], "/run/secrets/slow_limits")
            self.assertEqual(env["TCP_SLOW_OWN_FILE"], "/slow/own")
        given = re.compile(rf"\b({'|'.join(names)})\b\s*[=:]\s*[\"']?\d")
        for folder in ("swarm", "vps", "ops", "docs", ".github"):
            for path in (ROOT / folder).rglob("*"):
                if path.suffix in {".yml", ".md", ".txt", ".sh", ".example", ".json", ".conf"}:
                    self.assertIsNone(given.search(path.read_text(errors="replace")), path)

    def test_the_proxied_way_counts_visitors_in_the_proxy(self):
        self.assertNotIn("TCP_SLOW_BEHIND_PROXY", self.raw)
        self.assertEqual(self.proxied["environment"]["TCP_SLOW_BEHIND_PROXY"], "true")
        routes = [r for r in self.dynamic["routers"].values() if r["service"] == "honeypot-hellpot"]
        self.assertTrue(routes)
        for route in routes:
            # The second one's answer goes through the first.
            self.assertEqual(
                route["middlewares"][-2:], ["slow-answer-plain", "slow-answer-visitor"]
            )
        limit = self.dynamic["middlewares"]["slow-answer-visitor"]["inFlightReq"]
        self.assertEqual(limit["amount"], "SLOW_ANSWER_VISITOR_CONNECTIONS")
        self.assertEqual(limit["sourceCriterion"]["ipStrategy"]["depth"], 1)

    def test_the_private_number_reaches_the_route_file(self):
        script, source = (
            ROOT / "scripts/render-traefik-dynamic.py",
            ROOT / "vps/traefik/dynamic.yml",
        )
        with tempfile.TemporaryDirectory() as tmp:
            out, own = Path(tmp) / "out.yml", Path(tmp) / "own"

            def amount(value):
                done = subprocess.run(
                    [sys.executable, script, "example.org", source, out],
                    env={
                        **os.environ,
                        "SLOW_ANSWER_VISITOR_CONNECTIONS": value,
                        "SLOW_ANSWER_OWN_FILE": str(own),
                    },
                    capture_output=True,
                    text=True,
                    check=True,
                )
                made = yaml.safe_load(out.read_text())["http"]["middlewares"]
                got = made["slow-answer-visitor"]["inFlightReq"]["amount"]
                return got, done.stderr

            self.assertEqual(amount("33"), (33, ""))
            self.assertFalse(own.exists())
            first, said = amount("")
            self.assertTrue(2 <= first <= 17)
            self.assertIn("SLOW_ANSWER_VISITOR_CONNECTIONS", said)
            self.assertEqual(amount("65")[0], first)


class OwnLimits(unittest.TestCase):
    def test_a_missing_value_is_named_made_up_once_and_kept(self):
        own = Path(self.enterContext(tempfile.TemporaryDirectory())) / "own"
        wanted = {"A": (100, 100_000), "B": (5, 9)}
        given = {"A": "4k", "B": "7"}
        with mock.patch("sys.stderr", new_callable=io.StringIO) as said:
            first = own_limits.limits(wanted, given, own)
            self.assertEqual(own_limits.limits(wanted, given, own), first)
            other = [own_limits.limits(wanted, given, own.with_name(str(i)))["A"] for i in range(4)]
        self.assertEqual(first["B"], 7)
        self.assertTrue(100 <= first["A"] <= 25_075)
        self.assertGreater(len({first["A"], *other}), 1)
        self.assertEqual(own.stat().st_mode & 0o777, 0o600)
        self.assertIn("A is missing", said.getvalue())
        self.assertNotIn("B is missing", said.getvalue())
        self.assertNotIn(str(first["A"]), said.getvalue())


class UploadWatch(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory())) / "s.json"
        self.clock, self.calls, self.issue = 1_000_000.0, [], ""
        self.containers = {}
        self.set(max_mbit=20, runs=2)

    def set(self, max_mbit, runs):
        text = f"SENSOR_UPLOAD_MAX_MBIT={max_mbit}\nSENSOR_UPLOAD_RUNS={runs}\n"
        self.state.with_name("limits").write_text(text)

    def put(self, key, stack, mbytes, created=0):
        self.containers[key] = {"stack": stack, "created": created, "sent": int(mbytes * 1e6)}

    def gh(self, *args):
        self.calls.append(args)
        return self.issue if args[:2] == ("issue", "list") else ""

    def sweep(self, after=300):
        self.clock += after
        self.calls = []
        limits = str(self.state.with_name("limits"))
        argv = ["watch", "--state", str(self.state), "--limits", limits]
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

    def test_alarm_after_the_set_runs_and_closed_when_under(self):
        for sent, want in ((0, []), (900, []), (1800, ["create"])):  # 24 Mbit/s
            self.put("a", "sensor-a", sent)
            self.assertEqual(self.sweep(), want)
        text = " ".join(self.calls[-1])
        self.assertNotRegex(text, r"sensor-a|\d Mbit|24|20 |two runs|2 ")
        self.issue = "7"
        self.put("a", "sensor-a", 2700)
        self.assertEqual(self.sweep(), ["comment"])
        self.assertEqual(self.sweep(), ["close"])

    def test_both_settings_move_the_alarm(self):
        for max_mbit, runs, want in ((20, 2, ["create"]), (30, 2, []), (20, 3, [])):
            with self.subTest(max_mbit=max_mbit, runs=runs):
                self.state.unlink(missing_ok=True)
                self.set(max_mbit, runs)
                for sent in (0, 900, 1800):  # 24 Mbit/s
                    self.put("a", "sensor-a", sent)
                    got = self.sweep()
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
        self.put("a", "sensor-a", 900)
        self.sweep()
        self.sweep(after=5)
        self.put("a", "sensor-a", 1800)
        self.assertEqual(self.sweep(after=295), ["create"])

    def test_nothing_to_read_is_a_failure(self):
        with self.assertRaises(SystemExit):
            self.sweep()


if __name__ == "__main__":
    unittest.main()
