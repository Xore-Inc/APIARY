"""Tests for the sandbox live view (#4220): token, active state, the bridge's
RFB input filter, a whole session over real sockets, recorder bounds and the
recordings purge. Real socket pairs and a fake VNC server on a unix socket; no
mocks of either protocol."""

import grp
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from datetime import UTC
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


live_common = load("live_common")
bridge = load("live_bridge")
recorder = load("recorder")
purge = load("recordings_purge")

KEY = b"k" * 64


def own_group():
    """A group the test user belongs to, so chown to it works unprivileged and
    the result does not depend on which groups the host defines (the CI runner
    that hosts the live view has apiary-live, a GitHub-hosted one does not)."""
    return grp.getgrgid(os.getgid()).gr_name


def payload(**over):
    now = int(time.time())
    base = {
        "v": 1,
        "kind": "apiary-live",
        "run": "run_0123abcd",
        "route": "windows-sandbox",
        "actor": "xore",
        "mode": "view",
        "iat": now,
        "exp": now + 60,
        "sess": now + 900,
        "nonce": "ab" * 16,
    }
    base.update(over)
    return base


class TokenTests(unittest.TestCase):
    def test_round_trip(self):
        tok = live_common.sign(payload(), KEY)
        self.assertEqual(live_common.verify(tok, KEY)["run"], "run_0123abcd")

    def test_bad_signature(self):
        tok = live_common.sign(payload(), KEY)
        with self.assertRaisesRegex(live_common.TokenError, "bad signature"):
            live_common.verify(tok, b"x" * 64)

    def test_tampered_payload(self):
        body, mac = live_common.sign(payload(), KEY).split(".")
        other = live_common.sign(payload(mode="interact"), KEY).split(".")[0]
        with self.assertRaises(live_common.TokenError):
            live_common.verify(f"{other}.{mac}", KEY)

    def test_expired(self):
        now = int(time.time())
        tok = live_common.sign(payload(iat=now - 400, exp=now - 340, sess=now + 100), KEY)
        with self.assertRaisesRegex(live_common.TokenError, "expired"):
            live_common.verify(tok, KEY)

    def test_connect_window_bounded(self):
        now = int(time.time())
        tok = live_common.sign(payload(exp=now + 3600), KEY)
        with self.assertRaisesRegex(live_common.TokenError, "connect window"):
            live_common.verify(tok, KEY)

    def test_unknown_route_and_mode(self):
        for field, value in (
            ("route", "ghosts"),
            ("mode", "admin"),
            ("run", "../etc"),
            ("nonce", "zz"),
        ):
            with self.subTest(field=field):
                with self.assertRaises(live_common.TokenError):
                    live_common.verify(live_common.sign(payload(**{field: value}), KEY), KEY)

    def test_garbage(self):
        for tok in ("", "a", "a.b.c", "x" * 5000, "!!!.???"):
            with self.assertRaises(live_common.TokenError):
                live_common.verify(tok, KEY)

    def test_nonce_spent_once(self):
        book = live_common.NonceBook()
        self.assertTrue(book.spend("n1", time.time() + 60))
        self.assertFalse(book.spend("n1", time.time() + 60))

    def test_key_file_must_be_private(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "key"
            path.write_text("x" * 64)
            os.chmod(path, 0o644)
            with self.assertRaises(live_common.TokenError):
                live_common.load_key(path)


class ActiveStateTests(unittest.TestCase):
    def test_publish_read_clear(self):
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d)
            live_common.publish_active(
                "windows-sandbox",
                run_id="run_0123abcd",
                job="windows-1",
                interactive=True,
                vnc={"kind": "libvirt", "domain": "win11-sandbox"},
                ends_by=time.time() + 60,
                directory=directory,
            )
            state = live_common.read_active("windows-sandbox", directory)
            self.assertEqual(state["run_id"], "run_0123abcd")
            live_common.clear_active("windows-sandbox", "run_other", directory)
            self.assertIsNotNone(live_common.read_active("windows-sandbox", directory))
            live_common.clear_active("windows-sandbox", "run_0123abcd", directory)
            self.assertIsNone(live_common.read_active("windows-sandbox", directory))

    def test_refuses_bad_targets(self):
        for vnc in (
            {"kind": "tcp", "host": "10.0.0.1"},
            {"kind": "libvirt", "domain": "a b"},
            {"kind": "unix", "path": "../x"},
        ):
            with self.subTest(vnc=vnc):
                with self.assertRaises(ValueError):
                    live_common.check_vnc(vnc)


def encodings_msg(values):
    return (
        bytes([2, 0])
        + len(values).to_bytes(2, "big")
        + b"".join(v.to_bytes(4, "big", signed=True) for v in values)
    )


HANDSHAKE = b"RFB 003.008\n" + b"\x01" + b"\x00"
KEY_EVENT = bytes([4, 1, 0, 0, 0, 0, 0, 0x61])
POINTER = bytes([5, 1, 0, 10, 0, 20])
QEMU_KEY = bytes([255, 0, 0, 1, 0, 0, 0, 0x61, 0, 0, 0, 30])
CUT = bytes([6, 0, 0, 0, 0, 0, 0, 3]) + b"abc"
# noVNC's reply to QEMU's Extended Clipboard caps: flags + one format size, length -8.
EXT_CAPS = (
    bytes([6, 0, 0, 0]) + (-8).to_bytes(4, "big", signed=True) + bytes([0x1F, 0, 0, 1, 0, 0, 0, 0])
)
FB_REQ = bytes([3, 1, 0, 0, 0, 0, 0, 100, 0, 100])


def run_filter(data, interactive):
    client_a, client_b = socket.socketpair()
    guest_a, guest_b = socket.socketpair()
    gate = bridge.InputGate(interactive)
    client_b.sendall(data)
    client_b.shutdown(socket.SHUT_WR)
    try:
        bridge.client_to_guest(bridge.Reader(client_a), guest_a, gate)
    except bridge.Closed as exc:
        error = str(exc)
    else:
        error = ""
    guest_a.shutdown(socket.SHUT_WR)
    received = b""
    while True:
        chunk = guest_b.recv(65536)
        if not chunk:
            break
        received += chunk
    for s in (client_a, client_b, guest_a, guest_b):
        s.close()
    return received, gate, error


class FilterTests(unittest.TestCase):
    def test_view_drops_every_input(self):
        got, gate, _ = run_filter(HANDSHAKE + KEY_EVENT + POINTER + QEMU_KEY + CUT + FB_REQ, False)
        self.assertEqual(got, b"RFB 003.008\n\x01\x01" + FB_REQ)
        self.assertEqual(gate.dropped, 4)
        self.assertEqual(gate.forwarded, 0)

    def test_interact_forwards_keyboard_and_mouse_not_clipboard(self):
        got, gate, _ = run_filter(HANDSHAKE + KEY_EVENT + POINTER + QEMU_KEY + CUT + FB_REQ, True)
        self.assertEqual(got, b"RFB 003.008\n\x01\x01" + KEY_EVENT + POINTER + QEMU_KEY + FB_REQ)
        self.assertEqual(gate.forwarded, 3)

    def test_extended_clipboard_dropped_not_fatal(self):
        for interactive in (False, True):
            got, gate, error = run_filter(HANDSHAKE + EXT_CAPS + KEY_EVENT + FB_REQ, interactive)
            self.assertEqual(error, "client closed")  # the stream simply ended
            self.assertEqual(
                got, b"RFB 003.008\n\x01\x01" + (KEY_EVENT if interactive else b"") + FB_REQ
            )
            self.assertEqual(gate.dropped, 1 if interactive else 2)

    def test_oversized_clipboard_still_closes(self):
        for length in (bridge.MAX_CUT_TEXT + 1, -(bridge.MAX_CUT_TEXT + 1)):
            _, _, error = run_filter(
                HANDSHAKE + bytes([6, 0, 0, 0]) + length.to_bytes(4, "big", signed=True), True
            )
            self.assertIn("clipboard message too large", error)

    def test_encodings_filtered(self):
        got, _, _ = run_filter(
            HANDSHAKE + encodings_msg([0, 7, -258, -313, -308, -259, bridge.ENC_EXT_CLIPBOARD]),
            False,
        )
        self.assertEqual(got[14:], encodings_msg([0, 7]))
        got, _, _ = run_filter(HANDSHAKE + encodings_msg([0, -258, -312]), True)
        self.assertEqual(got[14:], encodings_msg([0, -258]))

    def test_unknown_message_closes(self):
        got, _, error = run_filter(HANDSHAKE + bytes([150, 0, 0, 0]) + FB_REQ, True)
        self.assertIn("unknown RFB client message type 150", error)
        self.assertNotIn(FB_REQ, got)

    def test_security_type_other_than_none_closes(self):
        got, _, error = run_filter(b"RFB 003.008\n" + b"\x02", False)
        self.assertIn("security type 2", error)
        self.assertEqual(got, b"RFB 003.008\n")

    def test_input_rate_limited(self):
        gate = bridge.InputGate(True, per_sec=5)
        self.assertEqual(sum(gate.allow() for _ in range(20)), 5)


class FakeVnc:
    """A VNC server on a unix socket: sends the version, records what it gets."""

    def __init__(self, path):
        self.path = path
        self.got = bytearray()
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(4)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            conn.sendall(b"RFB 003.008\n")
            try:
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    self.got += chunk
                    if self.got.endswith(FB_REQ):
                        conn.sendall(b"FRAME")
            except OSError:
                pass


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.active = root / "active"
        self.kill = root / "killed"
        self.vnc = FakeVnc(str(root / "vnc.sock"))
        self.patches = [
            (live_common, "ACTIVE_DIR", self.active),
            (bridge, "KILL_FLAG", self.kill),
            (bridge, "ACCESS_LOG", root / "access.jsonl"),
        ]
        self.saved = [(m, n, getattr(m, n)) for m, n, _ in self.patches]
        for module, name, value in self.patches:
            setattr(module, name, value)
        bridge._nonces = live_common.NonceBook()
        self.server = bridge.bind_socket(root / "sock" / "bridge.sock", group=own_group())
        self.server.key = KEY
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.sock_path = root / "sock" / "bridge.sock"
        self.log = root / "access.jsonl"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.vnc.srv.close()
        for module, name, value in self.saved:
            setattr(module, name, value)
        self.tmp.cleanup()

    def publish(self, run="run_0123abcd", interactive=False):
        live_common.publish_active(
            "windows-sandbox",
            run_id=run,
            job="windows-1",
            interactive=interactive,
            vnc={"kind": "unix", "path": self.vnc.path},
            ends_by=time.time() + 60,
            directory=self.active,
        )

    def connect(self, token):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect(str(self.sock_path))
        s.sendall(f"APIARY-LIVE/1 {token}\n".encode())
        line = b""
        while not line.endswith(b"\n"):
            chunk = s.recv(1)
            if not chunk:
                break
            line += chunk
        return s, line.decode()

    def test_view_session_relays_and_ends_with_the_run(self):
        self.publish(interactive=True)
        s, line = self.connect(live_common.sign(payload(mode="view"), KEY))
        self.assertTrue(line.startswith("OK view "), line)
        self.assertEqual(s.recv(12), b"RFB 003.008\n")
        s.sendall(HANDSHAKE + KEY_EVENT + FB_REQ)
        self.assertEqual(s.recv(5), b"FRAME")
        self.assertNotIn(KEY_EVENT, bytes(self.vnc.got))
        live_common.clear_active("windows-sandbox", directory=self.active)
        s.settimeout(5)
        self.assertEqual(s.recv(10), b"")
        time.sleep(0.3)
        entries = [json.loads(x) for x in self.log.read_text().splitlines()]
        self.assertEqual(entries[-1]["reason"], "run ended")
        self.assertEqual(entries[-1]["input_dropped"], 1)
        self.assertNotIn("token", json.dumps(entries))

    def test_interact_needs_the_run_option_too(self):
        self.publish(interactive=False)
        _, line = self.connect(live_common.sign(payload(mode="interact"), KEY))
        self.assertTrue(line.startswith("OK view "), line)

    def test_interact_session_forwards_keys(self):
        self.publish(interactive=True)
        s, line = self.connect(live_common.sign(payload(mode="interact"), KEY))
        self.assertTrue(line.startswith("OK interact "), line)
        s.recv(12)
        s.sendall(HANDSHAKE + KEY_EVENT + FB_REQ)
        self.assertEqual(s.recv(5), b"FRAME")
        self.assertIn(KEY_EVENT, bytes(self.vnc.got))

    def test_refusals(self):
        self.publish()
        cases = [
            (live_common.sign(payload(run="run_ffffffff"), KEY), "ERR not-running"),
            (live_common.sign(payload(), b"z" * 64), "ERR token bad signature"),
            (live_common.sign(payload(route="linux-sandbox"), KEY), "ERR not-running"),
        ]
        for token, want in cases:
            with self.subTest(want=want):
                s, line = self.connect(token)
                self.assertTrue(line.startswith(want), line)
                s.close()

    def test_token_is_single_use(self):
        self.publish()
        tok = live_common.sign(payload(), KEY)
        s, line = self.connect(tok)
        self.assertTrue(line.startswith("OK"), line)
        s2, line2 = self.connect(tok)
        self.assertIn("already used", line2)
        s.close()
        s2.close()

    def test_kill_switch_refuses_and_ends(self):
        self.publish()
        s, line = self.connect(live_common.sign(payload(nonce="cd" * 16), KEY))
        self.assertTrue(line.startswith("OK"))
        self.kill.write_text("1")
        s.settimeout(5)
        s.recv(12)
        self.assertEqual(s.recv(10), b"")
        _, line = self.connect(live_common.sign(payload(nonce="ef" * 16), KEY))
        self.assertTrue(line.startswith("ERR killed"), line)

    def test_socket_mode(self):
        self.assertEqual(oct(self.sock_path.stat().st_mode & 0o777), "0o660")
        self.assertEqual(self.sock_path.stat().st_gid, os.getgid())


class BindSocketTests(unittest.TestCase):
    """The socket's group handling, independent of the host's group database."""

    def bind(self, group):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "sock" / "bridge.sock"
        server = bridge.bind_socket(path, group=group)
        self.addCleanup(server.server_close)
        return path

    def test_existing_group_gets_a_group_writable_socket(self):
        path = self.bind(own_group())
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o660")
        self.assertEqual(path.stat().st_gid, os.getgid())

    def test_missing_group_leaves_an_owner_only_socket(self):
        path = self.bind("apiary-no-such-group-4220")
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")

    @unittest.skipIf(os.geteuid() == 0, "root may give a socket to any group")
    def test_group_the_user_is_not_in_leaves_an_owner_only_socket(self):
        # gid 0 exists everywhere and an unprivileged user is not a member.
        self.assertNotIn(0, os.getgroups())
        path = self.bind(grp.getgrgid(0).gr_name)
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")


class RecorderTests(unittest.TestCase):
    def test_ffmpeg_container_is_boxed(self):
        argv = recorder.ffmpeg_argv(Path("/w"), "screen.webm", 1, 1 << 20)
        joined = " ".join(argv)
        for want in (
            "--network none",
            "--read-only",
            "--cap-drop ALL",
            "--user 65534:65534",
            "no-new-privileges",
            "-fs 1048576",
            "pad=1280:720",
            "setparams=range=tv",
        ):
            self.assertIn(want, joined)
        self.assertIn("@sha256:", recorder.FFMPEG_IMAGE)

    def test_size_is_capped(self):
        self.assertEqual(recorder.clamp_bytes(10 << 30), recorder.HARD_MAX_BYTES)
        self.assertEqual(recorder.clamp_bytes(1), 1024 * 1024)

    def test_default_expiry_is_30_days(self):
        from datetime import datetime

        self.assertEqual(
            recorder.default_expiry(datetime(2026, 12, 2, tzinfo=UTC)), "2027-01-01T00:00:00Z"
        )


class PurgeTests(unittest.TestCase):
    def test_expired_and_kept(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.screen.webm").write_bytes(b"x")
            (root / "a.screen.meta").write_text(json.dumps({"expires_at": "2020-01-01T00:00:00Z"}))
            (root / "b.screen.webm").write_bytes(b"x")
            (root / "b.screen.meta").write_text(json.dumps({"expires_at": "2099-01-01T00:00:00Z"}))
            (root / "c.screen.webm").write_bytes(b"x")
            old = time.time() - 31 * 86400
            os.utime(root / "c.screen.webm", (old, old))
            result = purge.purge([root], time.time())
            self.assertEqual(result["removed"], 2)
            self.assertEqual(result["kept"], 1)
            self.assertTrue((root / "b.screen.webm").exists())
            self.assertFalse((root / "a.screen.meta").exists())


if __name__ == "__main__":
    unittest.main()
