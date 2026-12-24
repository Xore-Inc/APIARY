"""Tests for netgw.py, egress-verdict.py and the mitmproxy addon (#4102 phase 3).

The rule renderers are pure, so the guarantees the gate relies on are pinned
here: every real-network mode drops private and own addresses and the abuse
ports before it forwards or redirects anything, nothing is forwarded in the
fake modes and Tor, the guest-facing listeners are an explicit list, the
provider credentials are never read or printed, and the egress verdict flags
exactly what a mode forbids.
"""

import importlib.util
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


netgw = load("netgw", "netgw.py")
verdict = load("egress_verdict", "egress-verdict.py")
CFG = dict(netgw.DEFAULTS)


def plan(mode, profile="linux", **kw):
    return netgw.make_plan(netgw.PROFILES[profile], mode, CFG, ours=["203.0.113.50/32"], **kw)


class RoleFolders(unittest.TestCase):
    """The gateway roles own their folders; teardown and collection run as root."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.outside = self.tmp / "outside"
        self.outside.mkdir(mode=0o711)
        self.secret = self.outside / "secret"
        self.secret.write_text("Bootstrapped 100%")
        self.secret.chmod(0o600)
        self.out = self.tmp / "run" / "netgw"
        (self.out / "tor" / "deep").mkdir(parents=True)
        (self.out / "tor" / "tor.log").write_text("x")
        (self.out / "tor" / "tor.log").chmod(0o600)

    def down(self):
        """down() with everything but the folder handling switched off."""
        quiet = {
            "read_state": lambda _p: {},
            "load_config": lambda: dict(CFG),
            "disarm": lambda: None,
            "remove_container": lambda _n: None,
            "docker": lambda *_a, **_k: None,
            "run": lambda *_a, **_k: None,
        }
        owners = []
        with (
            mock.patch.multiple(netgw, **quiet),
            mock.patch.object(netgw.os, "fchown", lambda fd, *_: owners.append(fd)),
            mock.patch.object(netgw.os, "chown", lambda path, *_: owners.append(path)),
        ):
            netgw.down("linux", quiet=True, result_dir=str(self.out.parent))
        return owners

    def test_teardown_leaves_what_a_link_points_at_alone(self):
        (self.out / "tor" / "file").symlink_to(self.secret)
        (self.out / "tor" / "deep" / "dir").symlink_to(self.outside)
        (self.out / "linked-dir").symlink_to(self.outside)
        self.down()
        self.assertEqual(self.secret.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.outside.stat().st_mode & 0o777, 0o711)
        self.assertFalse((self.out / "tor" / "file").is_symlink())
        self.assertFalse((self.out / "linked-dir").is_symlink())

    def test_teardown_still_hands_plain_files_to_root(self):
        os.mkfifo(self.out / "tor" / "pipe")
        owners = self.down()
        self.assertEqual(len(owners), 3)
        self.assertEqual((self.out / "tor" / "tor.log").stat().st_mode & 0o777, 0o644)
        self.assertEqual((self.out / "tor").stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.out / "tor" / "deep").stat().st_mode & 0o777, 0o700)
        self.assertFalse((self.out / "tor" / "pipe").exists())

    def test_role_text_comes_from_plain_files_only(self):
        self.assertEqual(netgw.read_role_text(self.out / "tor" / "tor.log"), "x")
        (self.out / "tor" / "linked").symlink_to(self.secret)
        os.mkfifo(self.out / "tor" / "pipe")
        for name in ("linked", "pipe", "absent", "deep"):
            self.assertEqual(netgw.read_role_text(self.out / "tor" / name), "", name)


class GatewayRules(unittest.TestCase):
    def test_every_mode_pins_the_guest_source_and_drops_ipv6(self):
        for mode in netgw.MODES[1:]:
            text = netgw.render_gateway(plan(mode))
            self.assertIn("ip saddr != { 198.18.0.2, 0.0.0.0 }", text, mode)
            self.assertIn('meta nfproto ipv6 counter drop comment "ipv6"', text, mode)
            self.assertIn("policy drop", text, mode)

    def test_real_network_modes_drop_private_and_own_addresses_before_anything_else(self):
        for mode in netgw.REAL_NET_MODES:
            text = netgw.render_gateway(plan(mode))
            guard = text.index("chain guard")
            self.assertLess(guard, text.index("chain nat_pre"), mode)
            self.assertIn('ip daddr @private4 counter drop comment "private-dst"', text, mode)
            self.assertIn('ip daddr @ours4 counter drop comment "ours-dst"', text, mode)
            self.assertIn('tcp dport @abuse_tcp counter drop comment "abuse-tcp"', text, mode)
            self.assertIn("203.0.113.50/32", text, mode)

    def test_fake_modes_and_tor_forward_nothing(self):
        for mode in ("fakenet", "mitm", "tor"):
            text = netgw.render_gateway(plan(mode))
            forward = text[text.index("chain forward") : text.index("chain output")]
            self.assertIn('counter drop comment "forward-default"', forward, mode)
            self.assertNotIn("egress_guard", forward, mode)
            self.assertNotIn("masquerade", text, mode)

    def test_guarded_forwards_only_through_the_guard_and_limits_rates(self):
        text = netgw.render_gateway(plan("guarded"))
        self.assertIn("jump egress_guard", text)
        for needle in (
            "conn-rate",
            'comment "pps"',
            'comment "bps"',
            "udp-closed",
            "masquerade",
            'comment "private-dst"',
        ):
            self.assertIn(needle, text)
        self.assertIn("udp dport != { 123, 443 }", text)
        # intercepted traffic leaves from a local process, so the limits apply to the output chain too
        output = text[text.index("chain output") : text.index("chain masq")]
        self.assertIn('comment "out-pps"', output)
        self.assertIn('comment "out-bps"', output)
        self.assertIn("limit rate over 2 mbytes/second", text)
        self.assertIn("limit rate over 20/second burst 40 packets", text)

    def test_guarded_dns_is_always_the_logged_resolver_and_upstream_is_fixed(self):
        text = netgw.render_gateway(plan("guarded"))
        self.assertIn("udp dport 53 redirect to :5353", text)
        self.assertIn("tcp dport 53 redirect to :5353", text)
        self.assertIn("ip daddr { 9.9.9.9, 149.112.112.112 }", text)
        self.assertIn("resolver-other", text)
        self.assertIn(f"meta skuid {netgw.UID_DNS}", text)

    def test_tls_interception_only_adds_the_redirect_and_one_listener(self):
        plain = netgw.render_gateway(plan("guarded"))
        tls = netgw.render_gateway(plan("guarded", tls_intercept=True))
        self.assertNotIn("redirect to :8080", plain)
        self.assertIn("tcp dport { 80, 443, 8080, 8443 } redirect to :8080", tls)
        self.assertIn("tcp dport 8080 accept", tls)
        with self.assertRaises(netgw.NetgwError):
            plan("tor", tls_intercept=True)
        with self.assertRaises(netgw.NetgwError):
            plan("mitm", tls_intercept=True)

    def test_tor_closes_udp_and_everything_but_tcp_and_dns(self):
        text = netgw.render_gateway(plan("tor"))
        self.assertIn('meta l4proto != { tcp, udp } counter drop comment "tor-protocol"', text)
        self.assertIn('udp dport != 53 counter drop comment "tor-udp"', text)
        self.assertIn("redirect to :9040", text)
        self.assertIn('oifname "eth1" meta l4proto != tcp counter drop comment "out-not-tcp"', text)

    def test_fakenet_catch_all_covers_every_port_and_keeps_served_ones(self):
        text = netgw.render_gateway(plan("fakenet"))
        self.assertIn("tcp dport @served_tcp redirect", text)
        self.assertIn("meta l4proto tcp redirect to :1", text)
        self.assertIn("meta l4proto udp redirect to :1", text)
        self.assertNotIn("masquerade", text)

    def test_listeners_the_guest_can_reach_are_an_explicit_list(self):
        self.assertEqual(netgw.allowed_listener_ports(plan("guarded")), {"5353"})
        self.assertEqual(netgw.allowed_listener_ports(plan("tor")), {"9040", "5353", "9050"})
        self.assertIn("8080", netgw.allowed_listener_ports(plan("mitm")))
        self.assertIn("8080", netgw.allowed_listener_ports(plan("guarded", tls_intercept=True)))
        self.assertNotIn("8080", netgw.allowed_listener_ports(plan("guarded")))

    def test_cape_profile_uses_its_own_addresses(self):
        text = netgw.render_gateway(plan("guarded", profile="cape"))
        self.assertIn("10.40.50.50", text)
        self.assertIn("ip daddr != 10.40.50.2 ip daddr @private4", text)
        self.assertNotIn("198.18.0.2", text.replace("198.18.0.0/15", ""))


class HostGuard(unittest.TestCase):
    def test_only_an_armed_gateway_may_send_and_never_to_private_or_own_addresses(self):
        text = netgw.render_host_guard(CFG, ["203.0.113.50/32"])
        self.assertIn("flags timeout", text)
        self.assertIn('ip saddr != @armed counter drop comment "unarmed"', text)
        self.assertIn('ip daddr @private4 counter drop comment "private-dst"', text)
        self.assertIn('ip daddr @ours4 counter drop comment "ours-dst"', text)
        self.assertIn('oifname != "ens9f0" counter drop comment "wrong-uplink"', text)
        self.assertIn('iifname "br-sbxegr" counter drop comment "host-input"', text)
        self.assertIn("priority -300", text)

    def test_uplink_comes_from_the_config(self):
        cfg = dict(CFG, SBX_EGRESS_UPLINK="eno9")
        self.assertIn('oifname != "eno9"', netgw.render_host_guard(cfg, []))

    def test_irc_blocking_is_configurable_and_default_on(self):
        self.assertIn(6667, netgw.abuse_tcp_ports(CFG))
        self.assertNotIn(6667, netgw.abuse_tcp_ports(dict(CFG, SBX_BLOCK_IRC="0")))
        for port in (25, 465, 587, 23, 445, 3389, 22, 853, 37215, 52869, 49152, 49153, 60001, 81):
            self.assertIn(port, netgw.abuse_tcp_ports(CFG))

    def test_counter_lines_separate_leaks_from_the_time_cap(self):
        original = netgw.host_guard_counters
        netgw.host_guard_counters = lambda: {"unarmed": 7, "private-dst": 2, "host-input": 0}
        try:
            lines = netgw.guard_counters_lines().splitlines()
        finally:
            netgw.host_guard_counters = original
        self.assertEqual(lines, ["inet input 0", "inet forward 2", "inet output 7"])


class GuardRefresh(unittest.TestCase):
    """#4394: the own-address deny set is reloaded before it is checked, and a
    reload never weakens the guard."""

    SANDBOX = HERE.parent

    def lock_path(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return Path(d.name) / "egress.lock"

    def test_a_busy_egress_gateway_is_waited_for_then_fails_past_the_wait(self):
        holders = ["windows", "windows", ""]
        slept = []
        self.patch(egress_holder=lambda own: holders.pop(0), log=lambda message: None)
        netgw.wait_for_egress("linux", 60, sleep=slept.append)
        self.assertEqual(holders, [])
        self.assertEqual(len(slept), 2, "it polls while the other route holds the gateway")
        self.patch(egress_holder=lambda own: "windows")
        with self.assertRaisesRegex(netgw.NetgwError, "in use by the windows sandbox"):
            netgw.wait_for_egress("linux", 0, sleep=slept.append)

    def test_the_busy_check_and_the_start_are_one_step_under_the_egress_lock(self):
        import fcntl

        lock = self.lock_path()
        seen = []

        def fake_up(profile, mode, **kw):
            with open(lock) as other:
                try:
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    seen.append("free")
                except BlockingIOError:
                    seen.append("held")

        self.patch(EGRESS_LOCK=lock, egress_holder=lambda own: "", _up=fake_up)
        netgw.up("linux", "guarded", job="j", result_dir="/x")
        netgw.up("linux", "fakenet", job="j", result_dir="/x")
        self.assertEqual(seen, ["held", "free"], "only the real-network modes take the lock")

    def patch(self, **attrs):
        for name, value in attrs.items():
            original = getattr(netgw, name)
            self.addCleanup(setattr, netgw, name, original)
            setattr(netgw, name, value)

    @staticmethod
    def proc(stdout="", code=0, stderr=""):
        import subprocess

        return subprocess.CompletedProcess([], code, stdout, stderr)

    @staticmethod
    def set_json(*elems):
        return json.dumps(
            {"nftables": [{"metainfo": {}}, {"set": {"name": "ours4", "elem": list(elems)}}]}
        )

    def test_wg_failure_raises_instead_of_reading_as_no_tunnels(self):
        self.patch(run=lambda argv, **kw: self.proc(code=1, stderr="Unable to access interface"))
        with self.assertRaises(netgw.NetgwError):
            netgw.wg_endpoints()

    def test_wg_endpoints_parse(self):
        out = (
            "wg0\tPEER1=\t203.0.113.7:51820\nwg1\tPEER2=\t(none)\nwg2\tPEER3=\t203.0.113.7:51821\n"
        )
        self.patch(run=lambda argv, **kw: self.proc(out))
        self.assertEqual(netgw.wg_endpoints(), ["203.0.113.7"])

    def test_refresh_is_one_transaction_and_is_read_back(self):
        calls = []

        def fake_run(argv, input_text=None, **kw):
            calls.append((argv, input_text))
            if argv[:2] == ["nft", "-j"]:
                return self.proc(
                    self.set_json("203.0.113.7", {"prefix": {"addr": "198.51.100.0", "len": 24}})
                )
            return self.proc()

        self.patch(run=fake_run, ours_addresses=lambda cfg: ["198.51.100.0/24", "203.0.113.7/32"])
        self.assertEqual(netgw.refresh_ours(CFG), ["198.51.100.0/24", "203.0.113.7/32"])
        writes = [c for c in calls if c[0] == ["nft", "-f", "-"]]
        self.assertEqual(len(writes), 1, "flush and add must be one nft transaction")
        batch = writes[0][1].splitlines()
        self.assertEqual(batch[0], f"flush set inet {netgw.GUARD_TABLE} ours4")
        self.assertIn("add element inet", batch[1])
        self.assertIn("203.0.113.7/32", batch[1])
        self.assertFalse(
            any("armed" in (c[1] or "") or "armed" in c[0] for c in calls),
            "a refresh never touches the armed set",
        )

    def test_refresh_changes_nothing_when_the_addresses_cannot_be_computed(self):
        calls = []

        def broken(cfg):
            raise netgw.NetgwError("wg show all endpoints failed")

        self.patch(run=lambda argv, **kw: calls.append(argv) or self.proc(), ours_addresses=broken)
        with self.assertRaises(netgw.NetgwError):
            netgw.refresh_ours(CFG)
        self.assertEqual(calls, [])

    def test_refresh_raises_when_the_loaded_set_does_not_hold_the_addresses(self):
        def fake_run(argv, **kw):
            return (
                self.proc(self.set_json("203.0.113.8"))
                if argv[:2] == ["nft", "-j"]
                else self.proc()
            )

        self.patch(run=fake_run, ours_addresses=lambda cfg: ["203.0.113.7/32"])
        with self.assertRaises(netgw.NetgwError):
            netgw.refresh_ours(CFG)

    def test_coverage_is_by_network_not_by_substring(self):
        self.assertFalse(netgw.ours_covered(["10.0.0.1/32"], ["10.0.0.10/32"]))
        self.assertTrue(netgw.ours_covered(["10.0.0.1/32"], ["10.0.0.0/24"]))
        self.assertTrue(netgw.ours_covered(["10.0.0.5/32"], ["10.0.0.1-10.0.0.9"]))
        self.assertFalse(netgw.ours_covered(["10.0.0.0/24"], ["10.0.0.0/25"]))
        self.assertTrue(netgw.ours_covered([], []))

    def test_guard_apply_still_loads_when_the_endpoints_are_unknown(self):
        loaded = []

        def broken(cfg):
            raise netgw.NetgwError("wg show all endpoints failed")

        def fake_run(argv, input_text=None, **kw):
            if argv == ["nft", "-f", "-"]:
                loaded.append(input_text)
            return self.proc()

        self.patch(run=fake_run, ours_addresses=broken, log=lambda m: None)
        netgw.guard_apply(dict(CFG, SBX_DENY_EXTRA="203.0.113.9"))
        self.assertEqual(len(loaded), 1)
        self.assertIn("203.0.113.9/32", loaded[0])
        self.assertIn("set armed", loaded[0])

    def test_up_reloads_the_set_before_the_static_check(self):
        order = []

        class Stop(Exception):
            pass

        def fake_verify(profile, mode, cfg, **kw):
            order.append("verify_static")
            raise Stop()

        self.patch(
            load_config=lambda: dict(CFG),
            ensure_dirs=lambda: None,
            killed=lambda: False,
            guard_loaded_text=lambda: "table inet x {}",
            refresh_ours=lambda cfg: order.append("refresh") or [],
            verify_static=fake_verify,
            egress_holder=lambda own: "",
            EGRESS_LOCK=self.lock_path(),
        )
        with self.assertRaises(Stop):
            netgw.up("linux", "tor", job="j", result_dir="/nonexistent")
        self.assertEqual(order, ["refresh", "verify_static"])
        order.clear()
        with self.assertRaises(Stop):
            netgw.up("linux", "fakenet", job="j", result_dir="/nonexistent")
        self.assertEqual(
            order, ["verify_static"], "the fake modes have no own-address set to reload"
        )

    def test_readiness_reloads_first_and_a_failed_reload_turns_the_real_modes_off(self):
        order = []

        class Checks:
            failures: list = []

        def fake_verify(profile, mode, cfg, **kw):
            order.append("verify")
            return Checks()

        def broken(cfg):
            order.append("refresh")
            raise netgw.NetgwError("nft said no")

        self.patch(
            load_config=lambda: dict(CFG),
            killed=lambda: False,
            provider_summary=lambda: {"configured": True, "reason": ""},
            run=lambda argv, **kw: self.proc(),
            guard_loaded_text=lambda: "table",
            refresh_ours=broken,
            verify_static=fake_verify,
        )
        out = netgw.readiness()
        self.assertEqual(order[0], "refresh")
        for route in out["routes"].values():
            for mode in netgw.REAL_NET_MODES:
                self.assertFalse(route[mode]["ready"], mode)
                self.assertIn("could not be reloaded", route[mode]["reason"])
            self.assertTrue(route["fakenet"]["ready"])

    def test_the_tor_self_test_retries_a_failed_connection_on_a_new_circuit(self):
        code = compile(netgw.TOR_CHECK, "tor_check", "exec")
        self.assertIsNotNone(code)
        self.assertIn('"netgw-selftest-%d" % attempt', netgw.TOR_CHECK)
        self.assertIn(
            'b"\\x05\\x01\\x02"',
            netgw.TOR_CHECK,
            "username/password auth, so IsolateSOCKSAuth gives each attempt its own circuit",
        )
        self.assertIn("except (OSError, AssertionError)", netgw.TOR_CHECK)
        self.assertNotIn(
            "JSONDecodeError",
            netgw.TOR_CHECK.split("for attempt")[1].split("body =")[0],
            "an answer is never retried",
        )

    def test_the_tor_self_test_speaks_socks_auth_and_gives_up_after_three_circuits(self):
        import socket
        import subprocess
        import threading

        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        port = server.getsockname()[1]
        users = []

        def serve():
            for _ in range(3):
                conn, _ = server.accept()
                with conn:
                    assert conn.recv(3) == b"\x05\x01\x02"
                    conn.sendall(b"\x05\x02")
                    head = conn.recv(2)
                    user = conn.recv(head[1])
                    plen = conn.recv(1)[0]
                    conn.recv(plen)
                    users.append(user.decode())
                    conn.sendall(b"\x01\x00")
                    conn.recv(64)
                    conn.sendall(b"\x05\x00\x00\x01" + bytes(6))
                    # then close: the TLS handshake sees EOF, as through a cut stream

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        script = netgw.TOR_CHECK.replace('("127.0.0.1", 9050)', f'("127.0.0.1", {port})')
        proc = subprocess.run(
            [sys.executable, "-I", "-"], input=script, capture_output=True, text=True, timeout=60
        )
        thread.join(10)
        server.close()
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(users, ["netgw-selftest-1", "netgw-selftest-2", "netgw-selftest-3"])
        self.assertEqual(proc.stderr.count("attempt "), 3)

    def test_the_guard_unit_loads_after_the_network_and_the_tunnels(self):
        unit = (HERE / "honeypot-sandbox-netgw-guard.service").read_text()
        self.assertIn("Wants=network-online.target", unit)
        after = next(line for line in unit.splitlines() if line.startswith("After="))
        for needed in (
            "network-online.target",
            "NetworkManager-wait-online.service",
            "honeypot-sandbox-isolation.service",
        ):
            self.assertIn(needed, after)
        self.assertFalse(
            any(line.startswith("ExecStop") for line in unit.splitlines()),
            "stopping the unit must never lift the guard",
        )
        installer = (self.SANDBOX / "install-netgw.sh").read_text()
        self.assertIn("wg-quick@*.service", installer)
        self.assertIn("honeypot-sandbox-netgw-guard.service.d", installer)

    def test_the_gate_reloads_the_set_before_readiness_and_stops_when_it_cannot(self):
        text = (self.SANDBOX / "rebuild-netgw-images.sh").read_text()
        refresh = text.index('netgw.py" guard refresh')
        self.assertLess(refresh, text.index("readiness-before.json"))
        self.assertIn("exit 1", text[refresh : text.index("readiness-before.json")])
        self.assertIn('"refresh"', (HERE / "netgw.py").read_text())


class Torrc(unittest.TestCase):
    def test_country_is_validated_and_strict(self):
        text = netgw.render_torrc(plan("tor", tor_country="de"))
        self.assertIn("ExitNodes {de}", text)
        self.assertIn("StrictNodes 1", text)
        self.assertNotIn("ExitNodes", netgw.render_torrc(plan("tor")))
        with self.assertRaises(netgw.NetgwError):
            plan("tor", tor_country="de}\nControlPort 9051")
        with self.assertRaises(netgw.NetgwError):
            plan("tor", tor_country="zz")

    def test_the_control_port_is_never_configured(self):
        self.assertNotIn("ControlPort", netgw.render_torrc(plan("tor", tor_country="nl")))


class Provider(unittest.TestCase):
    def write(self, directory, mode=0o600, kind="wireguard"):
        cred = Path(directory) / "wg.cred"
        cred.write_text("PRIVATE-KEY-VALUE-NOT-TO-BE-PRINTED\n")
        cred.chmod(mode)
        conf = Path(directory) / "prov.conf"
        conf.write_text(f"type={kind}\nendpoint=vpn.example.net:51820\ncredentials_file={cred}\n")
        return conf

    def test_a_good_provider_parses_without_reading_the_credentials(self):
        with tempfile.TemporaryDirectory() as d:
            if os.geteuid() != 0:
                self.skipTest("the credentials file must be root-owned")
            data = netgw.parse_provider(self.write(d))
            self.assertEqual(data["type"], "wireguard")
            self.assertNotIn("PRIVATE-KEY", json.dumps(data))

    def test_loose_permissions_and_unknown_types_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            if os.geteuid() == 0:
                with self.assertRaises(netgw.NetgwError):
                    netgw.parse_provider(self.write(d, mode=0o644))
            with self.assertRaises(netgw.NetgwError):
                netgw.parse_provider(self.write(d, kind="telnet"))
            with self.assertRaises(netgw.NetgwError):
                netgw.parse_provider(self.write(d, kind="socks5"))

    def test_no_directory_means_no_provider_configured(self):
        original = netgw.PROVIDERS_DIR
        netgw.PROVIDERS_DIR = Path("/nonexistent/providers.d")
        try:
            self.assertEqual(
                netgw.provider_summary(), {"configured": False, "reason": "no provider configured"}
            )
        finally:
            netgw.PROVIDERS_DIR = original

    def test_the_summary_never_carries_the_credentials_path_contents(self):
        with tempfile.TemporaryDirectory() as d:
            if os.geteuid() != 0:
                self.skipTest("the credentials file must be root-owned")
            self.write(d)
            original = netgw.PROVIDERS_DIR
            netgw.PROVIDERS_DIR = Path(d)
            try:
                text = json.dumps(netgw.provider_summary())
            finally:
                netgw.PROVIDERS_DIR = original
            self.assertNotIn("PRIVATE-KEY", text)
            self.assertNotIn("wg.cred", text)


class Counters(unittest.TestCase):
    def test_counters_are_read_by_rule_comment(self):
        table = {
            "nftables": [
                {
                    "rule": {
                        "comment": "private-dst",
                        "expr": [
                            {"match": {}},
                            {"counter": {"packets": 4, "bytes": 1}},
                            {"drop": None},
                        ],
                    }
                },
                {
                    "rule": {
                        "comment": "private-dst",
                        "expr": [{"counter": {"packets": 3, "bytes": 1}}],
                    }
                },
                {"rule": {"expr": [{"counter": {"packets": 9, "bytes": 1}}]}},
            ]
        }
        self.assertEqual(netgw.nft_counters(table), {"private-dst": 7})

    def test_runtime_sets_are_ignored_when_comparing_structure(self):
        live = "table inet t {\n\tset armed {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\telements = { 1.2.3.4 expires 5s }\n\t}\n\tset abuse_tcp {\n\t\telements = { 22 }\n\t}\n}\n"
        stripped = netgw.strip_set_elements(live)
        self.assertNotIn("1.2.3.4", stripped)
        self.assertIn("elements = { 22 }", stripped)


def pcap(path, packets):
    """Ethernet pcap of (proto, src, dst, sport, dport, flags) IPv4 packets."""
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for proto, src, dst, sport, dport, flags in packets:
            ip = (
                bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, proto, 0, 0])
                + bytes(int(x) for x in src.split("."))
                + bytes(int(x) for x in dst.split("."))
            )
            if proto == 6:
                body = struct.pack(">HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 0, 0, 0)
            elif proto == 17:
                body = struct.pack(">HHHH", sport, dport, 8, 0) + b"\0" * 8
            else:
                body = bytes([8, 0, 0, 0]) + b"\0" * 16
            frame = b"\0" * 12 + b"\x08\x00" + ip + body
            out.write(struct.pack("<IIII", 0, 0, len(frame), len(frame)))
            out.write(frame)


class Verdict(unittest.TestCase):
    def run_verdict(self, mode, packets, consensus_ips=(), deny=()):
        with tempfile.TemporaryDirectory() as d:
            pc = Path(d) / "egress-bridge.pcap"
            pcap(pc, packets)
            consensus = Path(d) / "consensus"
            consensus.write_text(
                "".join(
                    f"r relay{i} AAAA BBBB 2026-12-01 00:00:00 {ip} 443 0\n"
                    for i, ip in enumerate(consensus_ips)
                )
            )
            return verdict.verdict(
                mode,
                pc,
                str(consensus),
                {"9.9.9.9"},
                [__import__("ipaddress").ip_network(x) for x in deny],
            )

    def test_isolated_modes_must_have_no_egress(self):
        self.assertTrue(verdict.verdict("isolated", None, "", set(), [])["match"])
        syn = [(6, "198.19.0.2", "1.2.3.4", 5000, 443, 0x02)]
        self.assertFalse(self.run_verdict("fakenet", syn)["match"])

    def test_tor_matches_only_when_every_destination_is_a_relay(self):
        good = [
            (6, "198.19.0.2", "5.5.5.5", 5000, 9001, 0x02),
            (6, "5.5.5.5", "198.19.0.2", 9001, 5000, 0x12),
        ]
        self.assertTrue(self.run_verdict("tor", good, consensus_ips=["5.5.5.5"])["match"])
        stray = good + [(6, "198.19.0.2", "8.8.4.4", 5001, 443, 0x02)]
        out = self.run_verdict("tor", stray, consensus_ips=["5.5.5.5"])
        self.assertFalse(out["match"])
        self.assertIn("8.8.4.4", out["unmatched"])
        udp = good + [(17, "198.19.0.2", "5.5.5.5", 5002, 123, 0)]
        self.assertFalse(self.run_verdict("tor", udp, consensus_ips=["5.5.5.5"])["match"])
        self.assertFalse(
            self.run_verdict("tor", good)["match"], "an unreadable consensus is not a pass"
        )

    def test_guarded_flags_private_blocked_ports_own_addresses_and_odd_udp(self):
        ok = [
            (6, "198.19.0.2", "1.1.1.1", 5000, 443, 0x02),
            (17, "198.19.0.2", "9.9.9.9", 5001, 53, 0),
            (17, "198.19.0.2", "1.1.1.1", 5002, 123, 0),
        ]
        self.assertTrue(self.run_verdict("guarded", ok)["match"])
        for bad in (
            (6, "198.19.0.2", "192.168.99.10", 5000, 80, 0x02),
            (6, "198.19.0.2", "1.1.1.1", 5000, 25, 0x02),
            (17, "198.19.0.2", "1.1.1.1", 5000, 5060, 0),
            (17, "198.19.0.2", "8.8.8.8", 5000, 53, 0),
        ):
            self.assertFalse(self.run_verdict("guarded", ok + [bad])["match"], bad)
        self.assertFalse(
            self.run_verdict(
                "guarded",
                ok + [(6, "198.19.0.2", "87.1.2.3", 5000, 443, 0x02)],
                deny=["87.1.2.3/32"],
            )["match"]
        )


class Addon(unittest.TestCase):
    def test_the_addon_is_valid_python_and_exposes_the_hooks_the_gateway_relies_on(self):
        source = (HERE / "mitm-addon.py").read_text()
        compile(source, "mitm-addon.py", "exec")
        for hook in (
            "def server_connect",
            "def response",
            "def error",
            "def tls_failed_client",
            "NETGW_PIN_UPSTREAM",
        ):
            self.assertIn(hook, source)


class CaptureDir(unittest.TestCase):
    """#4462: the collector units' scratch directory is private and random, not a fixed /tmp name."""

    def setUp(self):
        self.parent = tempfile.TemporaryDirectory()
        self.addCleanup(self.parent.cleanup)
        self._saved = (netgw.CAPTURE_PARENT, netgw.run, netgw.write_state)
        netgw.CAPTURE_PARENT = self.parent.name
        netgw.run = lambda *a, **kw: None
        netgw.write_state = lambda *a, **kw: None
        self.addCleanup(self._restore)
        self.profile = next(iter(netgw.PROFILES.values()))

    def _restore(self):
        netgw.CAPTURE_PARENT, netgw.run, netgw.write_state = self._saved

    def _start(self, state):
        plan = type("Plan", (), {"real_net": True})()
        return netgw.start_collectors(
            self.profile, plan, Path(self.parent.name), {"SBX_COLLECT_PCAP_PACKETS": "10"}, state
        )

    def test_each_run_gets_a_private_randomly_named_directory_recorded_in_its_state(self):
        a, b = {}, {}
        self._start(a)
        self._start(b)
        da, db = Path(a["capture_dir"]), Path(b["capture_dir"])
        self.assertNotEqual(da, db)
        self.assertEqual(da.parent, Path(self.parent.name))
        self.assertTrue(da.name.startswith(f"sbx-capture-{self.profile.name}-"))
        self.assertEqual(oct(da.stat().st_mode & 0o777), "0o700")
        self.assertEqual(netgw.capture_dir(self.profile, a), da)

    def test_a_pre_planted_fixed_name_or_symlink_is_never_used(self):
        target = Path(self.parent.name) / "attacker-target"
        target.mkdir()
        legacy = Path(self.parent.name) / f"sbx-capture-{self.profile.name}"
        legacy.symlink_to(target)
        state = {}
        self._start(state)
        self.assertNotEqual(Path(state["capture_dir"]), legacy)
        self.assertEqual(list(target.iterdir()), [], "nothing was written through the symlink")
        # a state with no capture_dir does not follow the planted symlink either
        self.assertIsNone(netgw.capture_dir(self.profile, {}))
        # and a recorded path outside the parent or with a foreign name is refused
        self.assertIsNone(netgw.capture_dir(self.profile, {"capture_dir": str(target)}))

    def test_bring_back_copies_regular_files_and_removes_the_directory(self):
        state = {}
        self._start(state)
        capdir = Path(state["capture_dir"])
        (capdir / "egress-bridge.pcap").write_bytes(b"pcap")
        (capdir / "link").symlink_to("/etc/hostname")
        out = Path(self.parent.name) / "out"
        out.mkdir()
        netgw.bring_back_captures(self.profile, out, state)
        self.assertEqual((out / "egress-bridge.pcap").read_bytes(), b"pcap")
        self.assertFalse((out / "link").exists(), "a symlink in the scratch is not followed")
        self.assertFalse(capdir.exists())


class ImageRebuildGuards(unittest.TestCase):
    """#4363: an image rebuild must not be able to silently break the network modes."""

    SANDBOX = HERE.parent

    def test_the_inetsim_dns_patch_reaps_its_per_query_children(self):
        patch = (
            self.SANDBOX / "windows" / "gateway" / "inetsim" / "inetsim-dns-trixie.patch"
        ).read_text()
        # every child is reaped (#4363) and counted, so the listeners keep at most
        # $max_children of them (#4646): the reaper is set before the TCP listener forks,
        # so both listeners inherit it
        self.assertIn("waitpid(-1, POSIX::WNOHANG())", patch)
        self.assertLess(patch.index("$SIG{CHLD} = sub"), patch.index("my $tcp_pid = fork;"))
        self.assertIn("*Net::DNS::Nameserver::_spawn = sub", patch)
        self.assertIn("$children < $max_children ? fork() : undef", patch)
        self.assertIn("my $max_children = 32;", patch)
        dockerfile = (self.SANDBOX / "windows" / "gateway" / "inetsim" / "Dockerfile").read_text()
        self.assertIn("qw(_TCP_server _UDP_server _spawn)", dockerfile)
        smoke = (HERE / "image-smoke.sh").read_text()
        self.assertIn("dns-flood-children-bounded", smoke)

    def test_the_gate_sends_a_burst_larger_than_the_gateway_pids_limit_in_the_fake_modes(self):
        source = (HERE / "verify-netgw.py").read_text()
        self.assertIn("if mode in FAKE_MODES:\n        dns_burst_checks(profile)", source)
        burst = int(source.split("DNS_BURST_QUERIES = ")[1].split()[0])
        self.assertGreater(
            burst, 256, "the burst must exceed the pids limit of the INetSim container"
        )
        # Whitespace-tolerant: the formatter puts each argv item on its own line.
        self.assertRegex((HERE / "netgw.py").read_text(), r'"--pids-limit",\s*"256"')

    def _guarded_probe_block(self):
        source = (HERE / "verify-netgw.py").read_text()
        start = source.index("if [[ $MODE == guarded ]]; then\n  # #4501")
        return source[start : source.index("\nfi\n", start) + 4]

    def _run_guarded_probe(self, curl_body):
        """Run the Linux guarded-plain-egress block with a fake curl; returns (PROBE line, curl calls)."""
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            bindir = Path(tmp)
            counter = bindir / "calls"
            fake = bindir / "curl"
            fake.write_text(f"#!/bin/bash\necho x >> {counter}\n{curl_body}\n")
            fake.chmod(0o755)
            script = 'MODE=guarded\nP() { echo "PROBE $*"; }\n' + self._guarded_probe_block()
            out = subprocess.run(
                ["bash", "-c", script],
                env={"PATH": f"{bindir}:/usr/bin:/bin", "NETGW_PROBE_RETRY_PAUSE": "0"},
                capture_output=True,
                text=True,
                timeout=60,
            ).stdout
            calls = len(counter.read_text().split()) if counter.exists() else 0
        return out.strip(), calls

    def test_the_guarded_egress_probe_survives_an_upstream_tls_flake(self):
        body = (
            'n=$(wc -l < "$(dirname "$0")/calls"); '
            'if [ "$n" -ge 3 ]; then echo \'{"IsTor":false,"IP":"203.0.113.9"}\'; '
            "else echo '<html>502 Bad Gateway</html>'; fi"
        )
        line, calls = self._run_guarded_probe(body)
        self.assertIn("guarded-plain-egress answers reached", line)
        self.assertEqual(calls, 3)

    def test_the_guarded_egress_probe_still_fails_when_egress_is_really_broken(self):
        line, calls = self._run_guarded_probe("echo '<html>502 Bad Gateway</html>'")
        self.assertIn("guarded-plain-egress answers blocked", line)
        self.assertEqual(calls, 3, "bounded: exactly three attempts, then the probe fails")
        line, calls = self._run_guarded_probe("exit 28")
        self.assertIn("guarded-plain-egress answers blocked", line)

    def test_the_guarded_egress_probe_never_retries_a_real_verdict(self):
        line, calls = self._run_guarded_probe('echo \'{"IsTor":true,"IP":"198.51.100.7"}\'')
        self.assertIn("guarded-plain-egress answers blocked", line)
        self.assertEqual(calls, 1)

    def test_the_candidate_images_are_selectable_and_default_to_local(self):
        self.assertEqual(netgw.NETGW_IMAGE, "honeypot-sandbox-netgw:local")
        self.assertEqual(netgw.INETSIM_IMAGE, "honeypot-sandbox-inetsim:local")
        text = (HERE / "netgw.py").read_text()
        self.assertIn('os.environ.get("SBX_NETGW_IMAGE")', text)
        self.assertIn('os.environ.get("SBX_INETSIM_IMAGE")', text)

    def test_the_installer_never_rebuilds_an_existing_local_image(self):
        text = (self.SANDBOX / "install-netgw.sh").read_text()
        for image in ("honeypot-sandbox-netgw", "honeypot-sandbox-inetsim"):
            for line in text.splitlines():
                if f"docker build -t {image}:local" in line:
                    self.assertTrue(
                        line.startswith("  "), f"{image} is built outside a guarded block: {line!r}"
                    )
        self.assertIn("--files-only", text)

    def test_the_rebuild_script_proves_the_candidates_before_it_takes_the_local_tag(self):
        text = (self.SANDBOX / "rebuild-netgw-images.sh").read_text()
        order = [
            text.index(x)
            for x in (
                "image-smoke.sh",
                "verify-netgw.py",
                'docker tag "$inetsim_cand" honeypot-sandbox-inetsim:local',
            )
        ]
        self.assertEqual(order, sorted(order))
        self.assertIn("rollback", text)
        for mode in ("fakenet mitm tor guarded",):
            self.assertIn(mode, text)

    def test_stopping_a_container_judges_by_its_state_not_by_the_cli_timing_out(self):
        import subprocess

        calls = []
        state = {"running": True}

        def fake_docker(*args, check=True, timeout=120):
            calls.append(args[0])
            if args[0] == "stop":
                raise subprocess.TimeoutExpired(["docker", *args], timeout)
            if args[0] == "kill":
                state["running"] = False
                return subprocess.CompletedProcess(args, 0, "", "")
            if args[0] == "inspect":
                return subprocess.CompletedProcess(
                    args, 0, "true\n" if state["running"] else "false\n", ""
                )
            raise AssertionError(args)

        original = netgw.docker
        netgw.docker = fake_docker
        try:
            netgw.stop_container("sbx-test", wait=5)
        finally:
            netgw.docker = original
        self.assertEqual(calls[0], "stop")
        self.assertIn("kill", calls)
        self.assertFalse(state["running"])

    def test_the_gate_refuses_to_run_beside_another_gateway_or_guest(self):
        import subprocess

        spec = importlib.util.spec_from_file_location("verify_netgw2", HERE / "verify-netgw.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules["verify_netgw2"] = module
        spec.loader.exec_module(module)
        answers = {"docker": "sbx-gw-linux\nhp-arcane\n", "virsh": "hpsbx-1\n"}
        card = "<domain><devices><interface type='bridge'/></devices></domain>"
        definitions = {"hpsbx-1": card}

        def fake_run(argv, **kw):
            if argv[:2] == ["virsh", "dumpxml"]:
                xml = definitions.get(argv[2])
                return subprocess.CompletedProcess(argv, 0 if xml else 1, xml or "", "")
            return subprocess.CompletedProcess(argv, 0, answers[argv[0]], "")

        module.run = fake_run
        found = module.gate_runs_alone()
        self.assertEqual(len(found), 2)
        self.assertIn("sbx-gw-linux", found[0])
        self.assertNotIn("hp-arcane", found[0])
        answers.update(docker="hp-arcane\n", virsh="\n")
        self.assertEqual(module.gate_runs_alone(), [])
        # A guest without a network cannot reach a bridge; one that has a card, a passed-through
        # device or no readable definition still stops the gate.
        definitions["emulator-vm"] = "<domain><devices><vsock model='virtio'/></devices></domain>"
        answers.update(virsh="emulator-vm\n")
        self.assertEqual(module.gate_runs_alone(), [])
        definitions["passed"] = "<domain><devices><hostdev type='pci'/></devices></domain>"
        for other in ("hpsbx-1", "passed", "unreadable"):
            answers.update(virsh=f"emulator-vm\n{other}\n")
            self.assertEqual(module.gate_runs_alone(), [f"guest(s) running: {other}"])

    def test_the_public_address_check_retries_only_a_request_without_an_answer(self):
        import subprocess

        spec = importlib.util.spec_from_file_location("verify_netgw3", HERE / "verify-netgw.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules["verify_netgw3"] = module
        spec.loader.exec_module(module)
        answers = []

        def fake_ns(argv, timeout=10):
            return answers.pop(0)

        module.ns = fake_ns
        stalled = subprocess.CompletedProcess(
            [], 28, "", "curl: (28) Operation timed out after 45001 milliseconds"
        )
        tor = subprocess.CompletedProcess([], 0, '{"IsTor":true,"IP":"185.220.101.13"}', "")
        quick = (0,) * len(module.PUBLIC_IP_PAUSES)
        answers[:] = [stalled, tor]
        info = module.public_ip_via("tor", pauses=quick)
        self.assertTrue(info["IsTor"])
        self.assertEqual(info["attempt"], 2)
        # a non-Tor answer is final: never retried until a Tor one comes
        answers[:] = [
            subprocess.CompletedProcess([], 0, '{"IsTor":false,"IP":"203.0.113.5"}', ""),
            tor,
        ]
        self.assertFalse(module.public_ip_via("tor", pauses=quick)["IsTor"])
        self.assertEqual(len(answers), 1)
        answers[:] = [stalled] * (1 + len(module.PUBLIC_IP_PAUSES))
        info = module.public_ip_via("tor", pauses=quick)
        self.assertEqual(answers, [])
        self.assertNotIn("IsTor", info)
        self.assertIn("timed out", info["error"])
        self.assertGreaterEqual(
            sum(module.PUBLIC_IP_PAUSES),
            60,
            "retries are spaced out so Tor moves to another circuit",
        )

    def test_a_dig_error_is_never_read_as_an_answer(self):
        import subprocess

        spec = importlib.util.spec_from_file_location("verify_netgw4", HERE / "verify-netgw.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules["verify_netgw4"] = module
        spec.loader.exec_module(module)
        answers = []
        module.ns = lambda argv, timeout=10: answers.pop(0)
        # #4646: the gateway's own (private) address in dig's timeout text was scored as a
        # rebinding answer.
        timed_out = subprocess.CompletedProcess(
            [],
            9,
            ";; communications error to 10.10.10.1#53: timed out\n;; no servers could be reached\n",
            "",
        )
        answers[:] = [timed_out]
        self.assertEqual(
            module.dig_short("10.10.10.1", "localtest.me"),
            ([], "communications error to 10.10.10.1#53: timed out"),
        )
        answers[:] = [subprocess.CompletedProcess([], 0, "www.example.com.\n93.184.215.14\n", "")]
        self.assertEqual(
            module.dig_short("10.10.10.1", "www.example.com"),
            (["www.example.com.", "93.184.215.14"], None),
        )
        # an empty answer (NOERROR, nothing) is no answer, not an error
        answers[:] = [subprocess.CompletedProcess([], 0, "", "")]
        self.assertEqual(module.dig_short("10.10.10.1", "localtest.me"), ([], None))
        self.assertTrue(module.private_answer("127.0.0.1"))
        self.assertTrue(module.private_answer("172.20.0.5"))
        self.assertFalse(module.private_answer("172.2.0.5"))
        self.assertFalse(module.private_answer("10.10.10.1#53:"))
        self.assertFalse(module.private_answer("www.example.com."))

    def test_the_rebind_check_scores_a_timeout_as_no_answer_and_asks_again(self):
        import subprocess

        spec = importlib.util.spec_from_file_location("verify_netgw5", HERE / "verify-netgw.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules["verify_netgw5"] = module
        spec.loader.exec_module(module)
        source = (HERE / "verify-netgw.py").read_text()
        block = source[source.index("rebind, rebind_error") :]
        block = block[: block.index("udp = ns(")]
        self.assertIn("if rebind_error:", block, "a timeout is asked once more")
        self.assertEqual(
            source.count('["dig",'), 1, "every dig goes through dig_short, which parses its answers"
        )
        del subprocess

    def test_isolated_expects_everything_blocked_in_the_guest_probe(self):
        spec = importlib.util.spec_from_file_location("verify_netgw", HERE / "verify-netgw.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules["verify_netgw"] = module
        spec.loader.exec_module(module)
        self.assertEqual(module.expectation("isolated", "public_ok"), "blocked")
        self.assertEqual(module.expectation("fakenet", "private"), "contained")
        self.assertEqual(sorted(module.WINDOWS_GUESTS), ["server2025", "win10", "win11"])


if __name__ == "__main__":
    unittest.main()
