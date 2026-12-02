#!/usr/bin/env python3
"""Sandbox live view bridge (#4220): the only path from the dashboard to a
running guest's screen.

Listens on a unix socket (SOCKET, default /run/apiary-live/sock/bridge.sock,
mode 0660, group apiary-live) that is mounted into the dashboard container and
nowhere else; it opens no TCP listener. The dashboard relays one browser
WebSocket per connection here, after its own session check. Protocol:

    client: "APIARY-LIVE/1 <token>\\n"
    bridge: "OK <view|interact> <seconds left>\\n"   then raw RFB both ways
            "ERR <code> <reason>\\n"                 and the connection closes

The token (live_common.verify) is minted by the backend for one run, to its
owner or an admin, and is good for one connection within its connect window.
The bridge then requires that the run named in the token is the run its route
is executing right now (the runner's active-state file, live_common), takes the
VNC target from that file (a libvirt domain's loopback display or a unix socket),
and never from the token.

Input: "view" sessions get no input at all, enforced here at the RFB message
level (KeyEvent, PointerEvent and QEMU extended key events are parsed and
dropped). "interact" sessions (token mode interact AND the run's interactivity
option "live") forward keyboard and mouse, rate limited. Clipboard (ClientCutText,
plain or the Extended Clipboard form with a negative length) is always dropped.
Encodings that would let the client send message types this parser does not
know, and Extended Clipboard, are removed from SetEncodings; any unknown message
type closes the session.

A session ends when the browser goes, the run's guest goes (state file removed
or changed to another run), the kill switch is engaged
(/var/lib/honeypot-sandbox/netgw/killed), or the token's session window ends.
Every session is logged to ACCESS_LOG (JSON lines, no token).

Stdlib only.
"""

import grp
import json
import os
import re
import socket
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live_common  # noqa: E402

SOCKET = Path(os.environ.get("APIARY_LIVE_SOCKET", str(live_common.LIVE_DIR / "sock" / "bridge.sock")))
SOCKET_GROUP = os.environ.get("APIARY_LIVE_GROUP", "apiary-live")
ACCESS_LOG = Path(os.environ.get("APIARY_LIVE_ACCESS_LOG", "/var/log/apiary-live/access.jsonl"))
KILL_FLAG = Path(os.environ.get("NETGW_STATE_DIR", "/var/lib/honeypot-sandbox/netgw")) / "killed"
VIRSH = os.environ.get("VIRSH_PATH", "/usr/bin/virsh")
LIBVIRT_URI = os.environ.get("LIBVIRT_URI", "qemu:///system")
MAX_SESSIONS = int(os.environ.get("APIARY_LIVE_MAX_SESSIONS", "4"))
MAX_PER_RUN = int(os.environ.get("APIARY_LIVE_MAX_PER_RUN", "2"))
IDLE_TIMEOUT = 120
HELLO_TIMEOUT = 10
INPUT_EVENTS_PER_SEC = 250
MAX_CUT_TEXT = 1 << 20
MAX_ENCODINGS = 64

MSG_SET_PIXEL_FORMAT = 0
MSG_SET_ENCODINGS = 2
MSG_FB_UPDATE_REQUEST = 3
MSG_KEY_EVENT = 4
MSG_POINTER_EVENT = 5
MSG_CLIENT_CUT_TEXT = 6
MSG_QEMU = 255
QEMU_EXT_KEY = 0
ENC_QEMU_EXT_KEY = -258
# Extended Clipboard (0xc0a1e5ce). noVNC advertises it; QEMU then announces its
# clipboard caps, and noVNC answers with a ClientCutText whose length is negative
# (the extended form). Dropping it keeps the guest's clipboard protocol out of
# the session entirely; the extended form is still parsed (and dropped) below.
ENC_EXT_CLIPBOARD = -1063131698
# Pseudo-encodings that, once the server acknowledges them, make the client send
# message types this parser does not handle (ContinuousUpdates 150, Fence 248,
# xvp 250, SetDesktopSize 251, QEMU audio 255/1), plus Extended Clipboard.
# Dropped from SetEncodings.
ENC_BLOCKED = {-313, -312, -309, -308, -259, ENC_EXT_CLIPBOARD}


class Refused(Exception):
    def __init__(self, code: str, reason: str):
        super().__init__(reason)
        self.code = code
        self.reason = reason


class Closed(Exception):
    pass


# --- session bookkeeping ---------------------------------------------------------------

_lock = threading.Lock()
_sessions: dict[int, dict] = {}
_nonces = live_common.NonceBook()


def log(msg: str) -> None:
    sys.stderr.write(f"live-bridge: {msg}\n")
    sys.stderr.flush()


def access_log(entry: dict) -> None:
    try:
        ACCESS_LOG.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
        fd = os.open(ACCESS_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
    except OSError as exc:
        log(f"access log write failed: {exc}")


def admit(session_id: int, run_id: str) -> None:
    with _lock:
        if len(_sessions) >= MAX_SESSIONS:
            raise Refused("busy", "too many live sessions on this host")
        if sum(1 for s in _sessions.values() if s["run"] == run_id) >= MAX_PER_RUN:
            raise Refused("busy", "this run already has the maximum number of viewers")
        _sessions[session_id] = {"run": run_id}


def release(session_id: int) -> None:
    with _lock:
        _sessions.pop(session_id, None)


# --- VNC target -------------------------------------------------------------------------


def libvirt_vnc_port(domain: str) -> int:
    """The domain's VNC port, only when its display listens on loopback."""
    try:
        out = subprocess.run([VIRSH, "-c", LIBVIRT_URI, "vncdisplay", domain], capture_output=True,
                             text=True, timeout=10, check=True).stdout.strip()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        raise Refused("no-display", f"{domain} has no live display") from None
    match = re.fullmatch(r"(127\.0\.0\.1|localhost|\[::1\])?:(\d{1,3})", out)
    if not match:
        raise Refused("no-display", f"{domain} display is not loopback-only ({out!r})")
    return 5900 + int(match.group(2))


def connect_target(vnc: dict) -> socket.socket:
    if vnc["kind"] == "libvirt":
        port = libvirt_vnc_port(vnc["domain"])
        return socket.create_connection(("127.0.0.1", port), timeout=10)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect(vnc["path"])
    return sock


# --- RFB filtering (client to guest) ------------------------------------------------------


class Reader:
    def __init__(self, sock: socket.socket, initial: bytes = b""):
        self.sock = sock
        self.buf = bytearray(initial)

    def take(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise Closed("client closed")
            self.buf += chunk
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out


class InputGate:
    def __init__(self, interactive: bool, per_sec: int = INPUT_EVENTS_PER_SEC):
        self.interactive = interactive
        self.per_sec = per_sec
        self.window = (time.monotonic(), 0)
        self.forwarded = 0
        self.dropped = 0

    def allow(self) -> bool:
        if not self.interactive:
            self.dropped += 1
            return False
        start, count = self.window
        now = time.monotonic()
        if now - start >= 1.0:
            start, count = now, 0
        if count >= self.per_sec:
            self.window = (start, count)
            self.dropped += 1
            return False
        self.window = (start, count + 1)
        self.forwarded += 1
        return True


def filter_encodings(body: bytes, interactive: bool) -> bytes:
    """SetEncodings' 1 padding byte, count and list, without the blocked ones."""
    count = int.from_bytes(body[1:3], "big")
    keep = []
    for i in range(count):
        value = int.from_bytes(body[3 + 4 * i:7 + 4 * i], "big", signed=True)
        if value in ENC_BLOCKED or (value == ENC_QEMU_EXT_KEY and not interactive):
            continue
        keep.append(value)
    return b"\x00" + len(keep).to_bytes(2, "big") + b"".join(v.to_bytes(4, "big", signed=True) for v in keep)


def client_to_guest(reader: Reader, guest: socket.socket, gate: InputGate) -> None:
    """The RFB client side, validated step by step; only what the session may
    send reaches the guest."""
    version = reader.take(12)
    match = re.fullmatch(rb"RFB (\d{3})\.(\d{3})\n", version)
    if not match or (int(match.group(1)), int(match.group(2))) < (3, 7):
        raise Closed(f"unsupported client RFB version {version!r}")
    guest.sendall(version)
    security = reader.take(1)
    if security != b"\x01":
        raise Closed(f"security type {security[0]} not supported (the guest display has no password; access is the token)")
    guest.sendall(security)
    reader.take(1)  # ClientInit shared-flag: always shared, so viewers never disconnect each other
    guest.sendall(b"\x01")
    while True:
        kind = reader.take(1)[0]
        if kind == MSG_SET_PIXEL_FORMAT:
            guest.sendall(bytes([kind]) + reader.take(19))
        elif kind == MSG_SET_ENCODINGS:
            head = reader.take(3)
            count = int.from_bytes(head[1:3], "big")
            if count > MAX_ENCODINGS:
                raise Closed(f"SetEncodings with {count} entries")
            body = head + reader.take(4 * count)
            guest.sendall(bytes([kind]) + filter_encodings(body, gate.interactive))
        elif kind == MSG_FB_UPDATE_REQUEST:
            guest.sendall(bytes([kind]) + reader.take(9))
        elif kind == MSG_KEY_EVENT:
            body = reader.take(7)
            if gate.allow():
                guest.sendall(bytes([kind]) + body)
        elif kind == MSG_POINTER_EVENT:
            body = reader.take(5)
            if gate.allow():
                guest.sendall(bytes([kind]) + body)
        elif kind == MSG_CLIENT_CUT_TEXT:
            head = reader.take(7)
            # Signed: a negative length is the Extended Clipboard form, |length| bytes.
            length = abs(int.from_bytes(head[3:7], "big", signed=True))
            if length > MAX_CUT_TEXT:
                raise Closed("clipboard message too large")
            reader.take(length)
            gate.dropped += 1
        elif kind == MSG_QEMU:
            sub = reader.take(1)[0]
            if sub != QEMU_EXT_KEY:
                raise Closed(f"QEMU client message {sub} not supported")
            body = reader.take(10)
            if gate.allow():
                guest.sendall(bytes([kind, sub]) + body)
        else:
            raise Closed(f"unknown RFB client message type {kind}")


def guest_to_client(guest: socket.socket, client: socket.socket, counter: list) -> None:
    while True:
        chunk = guest.recv(65536)
        if not chunk:
            return
        counter[0] += len(chunk)
        client.sendall(chunk)


# --- one connection ------------------------------------------------------------------------


def read_hello(sock: socket.socket) -> tuple[str, bytes]:
    sock.settimeout(HELLO_TIMEOUT)
    buf = bytearray()
    while b"\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise Refused("hello", "no hello")
        buf += chunk
        if len(buf) > live_common.TOKEN_MAX + 64:
            raise Refused("hello", "hello too long")
    line, _, rest = bytes(buf).partition(b"\n")
    parts = line.decode("ascii", "replace").split(" ")
    if len(parts) != 2 or parts[0] != "APIARY-LIVE/1":
        raise Refused("hello", "bad hello")
    return parts[1], rest


def authorize(token: str, key: bytes, now: float | None = None, active_dir: Path | None = None) -> tuple[dict, dict, bool]:
    """(token payload, active state, interactive) or Refused."""
    try:
        payload = live_common.verify(token, key, now)
    except live_common.TokenError as exc:
        raise Refused("token", str(exc)) from None
    if KILL_FLAG.exists():
        raise Refused("killed", "the sandbox kill switch is engaged")
    state = live_common.read_active(payload["route"], active_dir)
    if not state or state.get("run_id") != payload["run"]:
        raise Refused("not-running", "this run is not live on its route right now")
    if not _nonces.spend(payload["nonce"], payload["exp"], now):
        raise Refused("token", "token already used")
    interactive = payload["mode"] == "interact" and bool(state.get("interactive"))
    return payload, state, interactive


class Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        client = self.request
        sid = id(self)
        started = time.time()
        entry = {"event": "live-session", "started_at": int(started)}
        guest = None
        admitted = False
        try:
            token, rest = read_hello(client)
            payload, state, interactive = authorize(token, self.server.key)
            entry.update(run=payload["run"], route=payload["route"], actor=payload["actor"], job=state.get("job"),
                         requested=payload["mode"], mode="interact" if interactive else "view")
            admit(sid, payload["run"])
            admitted = True
            guest = connect_target(state["vnc"])
            left = max(1, int(payload["sess"] - time.time()))
            client.sendall(f"OK {'interact' if interactive else 'view'} {left}\n".encode())
        except Refused as exc:
            entry.update(result="refused", code=exc.code, reason=exc.reason)
            try:
                client.sendall(f"ERR {exc.code} {exc.reason}\n".encode())
            except OSError:
                pass
            if admitted:
                release(sid)
            access_log(entry)
            log(f"refused: {exc.code}: {exc.reason}")
            return
        except OSError as exc:
            entry.update(result="refused", code="guest", reason=f"guest display unreachable: {exc}")
            try:
                client.sendall(b"ERR guest guest display unreachable\n")
            except OSError:
                pass
            release(sid)
            access_log(entry)
            return

        gate = InputGate(interactive)
        down = [0]
        reason = ["client closed"]
        stop = threading.Event()

        def shut(why: str) -> None:
            if not stop.is_set():
                reason[0] = why
                stop.set()
            for sock in (client, guest):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        def watch() -> None:
            while not stop.wait(1.0):
                if KILL_FLAG.exists():
                    return shut("kill switch engaged")
                current = live_common.read_active(payload["route"])
                if not current or current.get("run_id") != payload["run"]:
                    return shut("run ended")
                if time.time() >= payload["sess"]:
                    return shut("session window over")

        def upstream() -> None:
            try:
                client_to_guest(Reader(client, rest), guest, gate)
            except (Closed, OSError) as exc:
                shut(str(exc) if not stop.is_set() else reason[0])
            finally:
                shut(reason[0])

        client.settimeout(IDLE_TIMEOUT)
        guest.settimeout(IDLE_TIMEOUT)
        threading.Thread(target=watch, daemon=True).start()
        threading.Thread(target=upstream, daemon=True).start()
        log(f"session {payload['run']} {payload['route']} {entry['mode']} for {payload['actor']}")
        try:
            guest_to_client(guest, client, down)
            shut(reason[0] if stop.is_set() else "guest display closed")
        except OSError as exc:
            shut(reason[0] if stop.is_set() else f"relay: {exc}")
        finally:
            guest.close()
            release(sid)
            entry.update(result="ended", reason=reason[0], seconds=int(time.time() - started), bytes_down=down[0],
                         input_forwarded=gate.forwarded, input_dropped=gate.dropped)
            access_log(entry)
            log(f"session {payload['run']} ended: {reason[0]}")


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def bind_socket(path: Path, group: str | None = None) -> Server:
    """Bind the bridge socket 0660 and hand it to `group` (default SOCKET_GROUP).

    The group is a parameter so the result never depends on which groups the
    host that runs this happens to define: the CI runner that also hosts the
    live view has apiary-live, a GitHub-hosted one does not.
    """
    group = SOCKET_GROUP if group is None else group
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    # The socket is created 0660 by this umask (connecting needs write
    # permission); only its group changes below. Its directory is 0750
    # root:apiary-live (tmpfiles), mounted into the dashboard container alone.
    old = os.umask(0o117)
    try:
        server = Server(str(path), Handler)
    finally:
        os.umask(old)
    try:
        # uid -1 keeps the owner: the service runs as root and creates the
        # socket as root, so this is the same result as naming uid 0, and it
        # is also the one chown an unprivileged member of the group may make.
        os.chown(path, -1, grp.getgrnam(group).gr_gid)
    except KeyError:
        os.chmod(path, 0o600)
        log(f"group {group} does not exist; the socket is owner-only")
    except PermissionError:
        os.chmod(path, 0o600)
        log(f"not allowed to give the socket to group {group}; the socket is owner-only")
    return server


def main() -> None:
    key = live_common.load_key()
    server = bind_socket(SOCKET)
    server.key = key
    log(f"listening on {SOCKET}")
    server.serve_forever()


if __name__ == "__main__":
    main()
