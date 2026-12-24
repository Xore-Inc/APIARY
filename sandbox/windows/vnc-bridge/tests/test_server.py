#!/usr/bin/env python3
"""Exercises the read-only enforcement in server.py's negotiate_and_filter
(#805) -- the one piece of this bridge that must be provably correct: every
KeyEvent/PointerEvent/ClientCutText byte the "client" sends must be
consumed (to stay in sync with the stream) but never reach the "VM" socket,
while the handshake and the three read-only message types must reach it
byte-exact.

Uses a pair of real socket.socketpair()s to stand in for the browser
WebSocket connection and the real VNC TCP connection, so this exercises
the actual WebSocket frame decode + RFB message parsing, not a mock of
either.

Usage: sandbox/windows/vnc-bridge/tests/test_server.py
"""

import io
import os
import socket
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server  # noqa: E402

fails = []


def check(cond, label):
    print(("  PASS  " if cond else "  FAIL  ") + label)
    if not cond:
        fails.append(label)


def masked_client_frame(payload: bytes) -> bytes:
    """Build one RFC 6455 client->server frame (masked, as every real
    browser produces) carrying payload as a single binary frame."""
    mask_key = bytes([0x11, 0x22, 0x33, 0x44])
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    length = len(payload)
    header = bytes([0x82])  # FIN + binary opcode
    if length < 126:
        header += bytes([0x80 | length])
    else:
        header += bytes([0x80 | 126]) + length.to_bytes(2, "big")
    return header + mask_key + masked


def test_ws_recv_frame_unmasks_correctly():
    client_sock, bridge_sock = socket.socketpair()
    try:
        payload = b"RFB 003.008\n"
        client_sock.sendall(masked_client_frame(payload))
        opcode, decoded = server.ws_recv_frame(bridge_sock)
        check(opcode == 0x2, "opcode decoded as binary")
        check(decoded == payload, f"payload unmasked correctly, got {decoded!r}")
    finally:
        client_sock.close()
        bridge_sock.close()


def test_ws_recv_frame_rejects_unmasked():
    client_sock, bridge_sock = socket.socketpair()
    try:
        # A server-shaped (unmasked) frame arriving on the client path is a
        # protocol violation and must raise, not be silently accepted.
        client_sock.sendall(server.ws_encode_frame(b"not masked"))
        raised = False
        try:
            server.ws_recv_frame(bridge_sock)
        except server.BridgeError:
            raised = True
        check(raised, "unmasked 'client' frame is rejected")
    finally:
        client_sock.close()
        bridge_sock.close()


def rfb_message(msg_type: int, body: bytes) -> bytes:
    return bytes([msg_type]) + body


def test_negotiate_and_filter_forwards_allowed_drops_input():
    ws_client, ws_bridge = socket.socketpair()
    vm_bridge, vm_observer = socket.socketpair()

    client_version = b"RFB 003.008\n"
    security_choice = bytes([1])  # type 1: None
    client_init = bytes([1])  # shared

    set_pixel_format = rfb_message(0, b"\x00" * 19)
    key_event = rfb_message(4, b"\x00" * 7)  # must be dropped
    pointer_event = rfb_message(5, b"\x00" * 5)  # must be dropped
    fb_update_request = rfb_message(3, b"\x00" * 9)
    cut_text = rfb_message(
        6, (0).to_bytes(3, "big") + (5).to_bytes(4, "big") + b"hello"
    )  # must be dropped

    stream = (
        client_version
        + security_choice
        + client_init
        + set_pixel_format
        + key_event
        + pointer_event
        + fb_update_request
        + cut_text
    )
    ws_client.sendall(masked_client_frame(stream))

    client = server.ClientByteStream(ws_bridge)

    def run():
        try:
            server.negotiate_and_filter(client, vm_bridge, client_version)
        except (server.BridgeError, ConnectionError, OSError):
            pass  # expected once the test closes ws_client below

    thread = threading.Thread(target=run, daemon=True)
    thread.start()

    vm_observer.settimeout(5)
    expected = client_version + security_choice + client_init + set_pixel_format + fb_update_request
    received = b""
    try:
        while len(received) < len(expected):
            chunk = vm_observer.recv(4096)
            if not chunk:
                break
            received += chunk
    except TimeoutError:
        pass

    check(
        received == expected,
        f"only handshake + allowed message types reach the VM socket\n    expected: {expected!r}\n    got:      {received!r}",
    )

    ws_client.close()
    thread.join(timeout=2)
    check(not thread.is_alive(), "filter thread exits when the client connection closes")
    ws_bridge.close()
    vm_bridge.close()
    vm_observer.close()


def test_unrecognised_message_type_closes():
    ws_client, ws_bridge = socket.socketpair()
    vm_bridge, vm_observer = socket.socketpair()

    client_version = b"RFB 003.008\n"
    stream = client_version + bytes([1]) + bytes([1]) + bytes([250])  # 250: no such message type
    ws_client.sendall(masked_client_frame(stream))

    client = server.ClientByteStream(ws_bridge)
    raised = []

    def run():
        try:
            server.negotiate_and_filter(client, vm_bridge, client_version)
        except server.BridgeError:
            raised.append(True)
        except (ConnectionError, OSError):
            pass

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout=5)
    check(
        raised == [True],
        "an unrecognised RFB message type raises BridgeError (fail closed), not a guess",
    )

    ws_client.close()
    ws_bridge.close()
    vm_bridge.close()
    vm_observer.close()


def test_non_none_security_type_is_rejected():
    ws_client, ws_bridge = socket.socketpair()
    vm_bridge, _vm_observer = socket.socketpair()

    client_version = b"RFB 003.008\n"
    stream = client_version + bytes([2])  # type 2: VNC auth -- not implemented
    ws_client.sendall(masked_client_frame(stream))

    client = server.ClientByteStream(ws_bridge)
    raised = []

    def run():
        try:
            server.negotiate_and_filter(client, vm_bridge, client_version)
        except server.SecurityHandshakeUnsupported:
            raised.append(True)
        except (ConnectionError, OSError):
            pass

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout=5)
    check(
        raised == [True],
        "a non-None security type fails closed instead of falling back to unfiltered passthrough",
    )

    ws_client.close()
    ws_bridge.close()
    vm_bridge.close()


def test_failed_handshake_closes_both_sockets_promptly():
    """#2280: a fail-closed handshake rejection runs inside the
    negotiate_and_filter thread, separate from the main thread's
    relay_vm_to_client. Pins that a bad-version viewer gets both its
    VM-facing and browser-facing sockets torn down quickly, instead of
    the relay thread hanging forever in vm.recv() with nothing ever
    telling the browser the connection died."""
    ws_client, ws_bridge = socket.socketpair()
    vm_bridge, vm_observer = socket.socketpair()

    bad_version = b"BAD VERSION!"  # 12 bytes, fails the RFB version regex
    ws_client.sendall(masked_client_frame(bad_version))

    client = server.ClientByteStream(ws_bridge)
    log_calls = []

    def log(fmt, *args):
        log_calls.append(fmt % args)

    start = time.monotonic()
    negotiate_thread = threading.Thread(
        target=server.run_negotiate_and_filter,
        args=(client, vm_bridge, ws_bridge, bad_version, log),
        daemon=True,
    )
    negotiate_thread.start()

    relay_done = threading.Event()

    def run_relay():
        try:
            server.relay_vm_to_client(vm_bridge, ws_bridge)
        except OSError:
            pass
        relay_done.set()

    relay_thread = threading.Thread(target=run_relay, daemon=True)
    relay_thread.start()

    negotiate_thread.join(timeout=1.0)
    relay_done.wait(timeout=1.0)
    elapsed_ms = (time.monotonic() - start) * 1000

    check(not negotiate_thread.is_alive(), "negotiate thread exits after a bad version")
    check(relay_done.is_set(), "relay thread unblocks once the VM-facing socket is shut down")
    check(
        elapsed_ms < 1000,
        f"connection is torn down promptly ({elapsed_ms:.0f}ms), not left dangling",
    )
    check(
        any("closing" in c for c in log_calls),
        f"failure is logged via log_message, not a bare traceback, got {log_calls!r}",
    )

    ws_client.settimeout(1)
    head = ws_client.recv(2)
    opcode = head[0] & 0x0F if head else None
    check(opcode == 0x8, f"browser side receives a WebSocket close frame, got opcode {opcode!r}")

    vm_observer.settimeout(1)
    eof = vm_observer.recv(4)
    check(eof == b"", "VM-facing socket is shut down, not left open")

    ws_client.close()
    ws_bridge.close()
    vm_bridge.close()
    vm_observer.close()


if __name__ == "__main__":
    test_ws_recv_frame_unmasks_correctly()
    test_ws_recv_frame_rejects_unmasked()
    test_negotiate_and_filter_forwards_allowed_drops_input()
    test_unrecognised_message_type_closes()
    test_non_none_security_type_is_rejected()
    test_failed_handshake_closes_both_sockets_promptly()
    if fails:
        print(f"\n{len(fails)} check(s) failed: {fails}")
        sys.exit(1)
    print("\nall checks passed")


class AccessControlTests(unittest.TestCase):
    """#3980: token, loopback bind, frame and connection bounds."""

    def test_token_is_required_and_compared_exactly(self):
        token = "t" * 40
        self.assertTrue(server.token_ok(f"/vnc?token={token}", token))
        self.assertFalse(server.token_ok("/vnc", token))
        self.assertFalse(server.token_ok(f"/vnc?token={token[:-1]}", token))
        self.assertFalse(server.token_ok("/vnc?token=", ""))

    def test_only_loopback_binds_without_the_opt_in(self):
        server.check_bind("127.0.0.1", False)
        with self.assertRaises(server.BridgeError):
            server.check_bind("0.0.0.0", False)
        server.check_bind("0.0.0.0", True)

    def test_an_oversized_client_frame_is_refused(self):
        import socket as _socket

        a, b = _socket.socketpair()
        try:
            length = server.MAX_CLIENT_FRAME + 1
            a.sendall(bytes([0x82, 0x80 | 127]) + length.to_bytes(8, "big"))
            with self.assertRaises(server.BridgeError):
                server.ws_recv_frame(b)
        finally:
            a.close()
            b.close()

    def test_long_cut_text_is_dropped_without_being_held(self):
        ours, theirs = socket.socketpair()
        self.addCleanup(ours.close)
        self.addCleanup(theirs.close)
        stream = server.ClientByteStream(ours)
        chunk, rounds = b"x" * 60000, 20
        held = []
        real = server.ws_recv_frame

        def recv(sock):
            held.append(len(stream._buf))
            return real(sock)

        def feed():
            for _ in range(rounds):
                theirs.sendall(masked_client_frame(chunk))
            theirs.sendall(masked_client_frame(b"next"))

        writer = threading.Thread(target=feed, daemon=True)
        writer.start()
        with mock.patch.object(server, "ws_recv_frame", recv):
            stream.skip(len(chunk) * rounds)
            self.assertEqual(stream.take(4), b"next")
        self.assertLessEqual(max(held), server.MAX_CLIENT_FRAME)

    def test_the_token_is_not_logged(self):
        handler = server.Handler.__new__(server.Handler)
        handler.requestline = "GET /vnc?token=" + "t" * 40 + " HTTP/1.1"
        with mock.patch.object(server.sys, "stderr", io.StringIO()) as err:
            handler.log_request(101)
        self.assertNotIn("ttt", err.getvalue())
        self.assertIn("GET /vnc?... HTTP/1.1", err.getvalue())

    def test_a_short_token_file_is_refused(self):
        import os
        import tempfile

        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write("short\n")
        try:
            os.chmod(handle.name, 0o600)  # short token (and not root-owned under test): refused
            with self.assertRaises(server.BridgeError):
                server.load_token(handle.name)
        finally:
            os.unlink(handle.name)
