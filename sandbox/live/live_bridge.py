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

#4338 adds, on the same socket, the run's live data and its control:

    client: "APIARY-FEED/1 <token>\n"          -> live_feed.py events (JSON lines)
    client: "APIARY-STREAM/1 <token> <conn>\n" -> one connection's stream (JSON)
    client: "APIARY-CTL/1 <token>\n"           -> "OK <json>\n" | "ERR ..."

Feed and stream tokens (kind apiary-feed) are for anyone the backend lets read
the run; control tokens (kind apiary-ctl) only for its owner or an admin, one
action each (take control, hand back, add time, stop), written to the route's
request queue for live_control.py. In an interact session the analyst's input
reaches the guest only while the control state says the analyst drives (the
automation has paused); the keys that signal the guest (F13-F15) and the lock
keys are never forwarded from a browser.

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
import live_feed  # noqa: E402

SOCKET = Path(
    os.environ.get("APIARY_LIVE_SOCKET", str(live_common.LIVE_DIR / "sock" / "bridge.sock"))
)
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
ENC_BLOCKED = {-313, -312, -309, -308, -259, ENC_EXT_CLIPBOARD, -261, -262}
# #4338: the guest's control keys (live_control.py) and the lock keys (noVNC's
# LED sync would otherwise press them) never come from a browser. X keysyms:
# F13-F15, Pause, Scroll_Lock, Num_Lock, Caps_Lock; QEMU extended key events
# carry the keysym too and are filtered on it and on their XT keycodes.
RESERVED_KEYSYMS = {0xFFCA, 0xFFCB, 0xFFCC, 0xFF13, 0xFF14, 0xFF7F, 0xFFE5}
RESERVED_KEYCODES = {0x64, 0x65, 0x66, 0x5D, 0x5E, 0x5F, 0x46, 0xC6, 0x45, 0x3A}
MAX_FEED_SESSIONS = int(os.environ.get("APIARY_LIVE_MAX_FEEDS", "8"))
MAX_FEEDS_PER_RUN = int(os.environ.get("APIARY_LIVE_MAX_FEEDS_PER_RUN", "4"))
FEED_IDLE_POLL = 0.25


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
        out = subprocess.run(
            [VIRSH, "-c", LIBVIRT_URI, "vncdisplay", domain],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        ).stdout.strip()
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
    def __init__(
        self,
        interactive: bool,
        per_sec: int = INPUT_EVENTS_PER_SEC,
        route: str = "",
        run_id: str = "",
        control_dir: Path | None = None,
        actor: str = "",
    ):
        self.interactive = interactive
        self.actor = actor
        self.per_sec = per_sec
        self.window = (time.monotonic(), 0)
        self.forwarded = 0
        self.dropped = 0
        self.held = 0
        # #4338: with a control state for this run, input passes only while
        # the analyst drives; without one (older runners) as before.
        self.route, self.run_id, self.control_dir = route, run_id, control_dir
        self._mode = (0.0, True)
        self._touched = 0.0
        # #4568 (apiary-dashboard#612 item 23): the forwarded input, as the run's
        # input log: clicks with their position, key presses counted per second
        # (never which key), so the replay and "user-started" have the moments.
        self._buttons = 0
        self._keys = (0.0, 0)

    def _log(self, entry: dict) -> None:
        if self.route and self.run_id:
            live_common.append_input(
                self.route,
                {
                    "t": round(time.time(), 3),
                    "run_id": self.run_id,
                    "actor": self.actor[:128],
                    **entry,
                },
                self.control_dir,
            )

    def record_key(self, down: bool) -> None:
        if not down:
            return
        now = time.time()
        start, count = self._keys
        if count and now - start >= 1.0:
            self._log(
                {
                    "kind": "keys",
                    "count": count,
                    "t": round(start, 3),
                    "until": round(time.time(), 3),
                }
            )
            start, count = now, 0
        self._keys = (start if count else now, count + 1)

    def record_pointer(self, mask: int, x: int, y: int) -> None:
        pressed = mask & ~self._buttons
        self._buttons = mask
        if pressed & 0x07:
            self.flush_keys()
            button = "left" if pressed & 1 else "middle" if pressed & 2 else "right"
            self._log({"kind": "click", "button": button, "x": x, "y": y})
        elif pressed & 0x18:
            self._log({"kind": "scroll", "x": x, "y": y})

    def flush_keys(self) -> None:
        start, count = self._keys
        if count:
            self._log(
                {
                    "kind": "keys",
                    "count": count,
                    "t": round(start, 3),
                    "until": round(time.time(), 3),
                }
            )
            self._keys = (0.0, 0)

    def analyst_drives(self) -> bool:
        if not self.route:
            return True
        now = time.monotonic()
        checked, drives = self._mode
        if now - checked >= 0.5:
            state = live_common.read_control(self.route, self.run_id, self.control_dir)
            drives = (
                state is None
                or not state.get("controllable")
                or (state.get("mode") == "analyst" and not state.get("stopping"))
            )
            self._mode = (now, drives)
        return drives

    def allow(self) -> bool:
        if not self.interactive:
            self.dropped += 1
            return False
        if not self.analyst_drives():
            self.held += 1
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
        if self.route and now - self._touched >= 1.0:
            self._touched = now
            live_common.touch_input(self.route, self.control_dir)
        return True


def filter_encodings(body: bytes, interactive: bool) -> bytes:
    """SetEncodings' 1 padding byte, count and list, without the blocked ones."""
    count = int.from_bytes(body[1:3], "big")
    keep = []
    for i in range(count):
        value = int.from_bytes(body[3 + 4 * i : 7 + 4 * i], "big", signed=True)
        if value in ENC_BLOCKED or (value == ENC_QEMU_EXT_KEY and not interactive):
            continue
        keep.append(value)
    return (
        b"\x00"
        + len(keep).to_bytes(2, "big")
        + b"".join(v.to_bytes(4, "big", signed=True) for v in keep)
    )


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
        raise Closed(
            f"security type {security[0]} not supported (the guest display has no password; access is the token)"
        )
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
            if int.from_bytes(body[3:7], "big") in RESERVED_KEYSYMS:
                gate.dropped += 1
            elif gate.allow():
                guest.sendall(bytes([kind]) + body)
                gate.record_key(body[0] != 0)
        elif kind == MSG_POINTER_EVENT:
            body = reader.take(5)
            if gate.allow():
                guest.sendall(bytes([kind]) + body)
                gate.record_pointer(
                    body[0], int.from_bytes(body[1:3], "big"), int.from_bytes(body[3:5], "big")
                )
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
            if (
                int.from_bytes(body[2:6], "big") in RESERVED_KEYSYMS
                or int.from_bytes(body[6:10], "big") in RESERVED_KEYCODES
            ):
                gate.dropped += 1
            elif gate.allow():
                guest.sendall(bytes([kind, sub]) + body)
                gate.record_key(int.from_bytes(body[0:2], "big") != 0)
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


HELLOS = {"APIARY-LIVE/1": 2, "APIARY-FEED/1": 2, "APIARY-STREAM/1": 3, "APIARY-CTL/1": 2}


def read_any_hello(sock: socket.socket) -> tuple[str, list[str], bytes]:
    """(hello word, its arguments, bytes after the line) for every protocol on
    this socket."""
    sock.settimeout(HELLO_TIMEOUT)
    buf = bytearray()
    while b"\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise Refused("hello", "no hello")
        buf += chunk
        if len(buf) > live_common.TOKEN_MAX + 128:
            raise Refused("hello", "hello too long")
    line, _, rest = bytes(buf).partition(b"\n")
    parts = line.decode("ascii", "replace").strip().split(" ")
    if not parts or parts[0] not in HELLOS or len(parts) != HELLOS[parts[0]]:
        raise Refused("hello", "bad hello")
    return parts[0], parts[1:], rest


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


def authorize(
    token: str,
    key: bytes,
    now: float | None = None,
    active_dir: Path | None = None,
    kind: str = "apiary-live",
) -> tuple[dict, dict, bool]:
    """(token payload, active state, interactive) or Refused."""
    try:
        payload = live_common.verify(token, key, now, kind)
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


_feeds: dict[int, str] = {}


def admit_feed(session_id: int, run_id: str) -> None:
    with _lock:
        if len(_feeds) >= MAX_FEED_SESSIONS:
            raise Refused("busy", "too many live feeds on this host")
        if sum(1 for r in _feeds.values() if r == run_id) >= MAX_FEEDS_PER_RUN:
            raise Refused("busy", "this run already has the maximum number of live feeds")
        _feeds[session_id] = run_id


def release_feed(session_id: int) -> None:
    with _lock:
        _feeds.pop(session_id, None)


def serve_feed(client: socket.socket, payload: dict, state: dict, entry: dict, sid: int) -> None:
    """Stream the run's live events until the run ends, the session window
    closes, the kill switch is engaged or the client goes."""
    admit_feed(sid, payload["run"])
    gone = threading.Event()

    def watch_client() -> None:
        # The client sends nothing after its hello; EOF or an error means it left.
        try:
            client.settimeout(None)
            while client.recv(1024):
                pass
        except OSError:
            pass
        gone.set()

    threading.Thread(target=watch_client, daemon=True).start()
    feed = live_feed.Feed(
        state, control_reader=lambda: live_common.read_control(payload["route"], payload["run"])
    )
    sent = 0
    reason = "client closed"
    try:
        left = max(1, int(payload["sess"] - time.time()))
        client.sendall(f"OK feed {left}\n".encode())
        client.settimeout(IDLE_TIMEOUT)
        client.sendall((json.dumps(feed.hello()) + "\n").encode())
        last_check = 0.0
        while not gone.is_set():
            now = time.time()
            if now - last_check >= 1.0:
                last_check = now
                if KILL_FLAG.exists():
                    reason = "kill switch engaged"
                    break
                current = live_common.read_active(payload["route"])
                if not current or current.get("run_id") != payload["run"]:
                    # One more round so the last lines of every file go out.
                    for ev in feed.poll(now):
                        client.sendall((json.dumps(ev, separators=(",", ":")) + "\n").encode())
                        sent += 1
                    reason = "run ended"
                    break
                if now >= payload["sess"]:
                    reason = "session window over"
                    break
            events = feed.poll(now)
            if not events:
                gone.wait(FEED_IDLE_POLL)
                continue
            # Blocking sends: a slow reader slows the file reading (backpressure).
            for ev in events:
                client.sendall((json.dumps(ev, separators=(",", ":")) + "\n").encode())
            sent += len(events)
        try:
            client.sendall((json.dumps({"k": "end", "reason": reason}) + "\n").encode())
        except OSError:
            pass
    except OSError as exc:
        reason = f"relay: {exc}"
    finally:
        feed.close()
        release_feed(sid)
        entry.update(
            result="ended",
            reason=reason,
            events=sent,
            seconds=int(time.time() - entry["started_at"]),
        )
        access_log(entry)


def serve_stream(client: socket.socket, state: dict, conn: str, entry: dict) -> None:
    feeds = state.get("feeds") or {}
    if not feeds.get("pcap"):
        raise Refused("no-source", "this run has no live capture")
    client.sendall(b"OK stream\n")
    dump = live_feed.stream_dump(Path(feeds["pcap"]), conn, feeds.get("guest_net", ""))
    client.sendall((json.dumps(dump, separators=(",", ":")) + "\n").encode())
    entry.update(result="served", conn=conn, error=dump.get("error", ""))
    access_log(entry)


def serve_control(client: socket.socket, payload: dict, state: dict, entry: dict) -> None:
    control = live_common.read_control(payload["route"], payload["run"])
    if not control:
        raise Refused("no-control", "this run has no live control on its host")
    if not control.get("controllable"):
        raise Refused("not-controllable", "this run is automatic; it cannot be controlled live")
    if control.get("stopping") and payload["action"] != "stop":
        raise Refused("stopping", "the run is stopping")
    if payload["action"] in ("take", "release") and not state.get("interactive"):
        raise Refused("not-interactive", "this run was not started with analyst control")
    request = {
        "run_id": payload["run"],
        "action": payload["action"],
        "seconds": int(payload.get("seconds", 0)),
        "actor": payload["actor"],
        "at": round(time.time(), 3),
        "nonce": payload["nonce"],
    }
    live_common.append_request(payload["route"], request)
    client.sendall(
        (
            "OK "
            + json.dumps(
                {
                    "queued": payload["action"],
                    "seconds": request["seconds"],
                    "ends_by": control.get("ends_by"),
                    "cap_ends_by": control.get("cap_ends_by"),
                    "mode": control.get("mode"),
                }
            )
            + "\n"
        ).encode()
    )
    entry.update(result="queued", action=payload["action"], seconds=request["seconds"])
    access_log(entry)


class Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        client = self.request
        sid = id(self)
        started = time.time()
        entry = {"event": "live-session", "started_at": int(started)}
        guest = None
        admitted = False
        try:
            word, args, rest = read_any_hello(client)
            if word != "APIARY-LIVE/1":
                kind = "apiary-ctl" if word == "APIARY-CTL/1" else "apiary-feed"
                entry["event"] = {
                    "APIARY-FEED/1": "live-feed",
                    "APIARY-STREAM/1": "live-stream",
                    "APIARY-CTL/1": "live-control",
                }[word]
                payload, state, _ = authorize(args[0], self.server.key, kind=kind)
                entry.update(
                    run=payload["run"],
                    route=payload["route"],
                    actor=payload["actor"],
                    job=state.get("job"),
                )
                if word == "APIARY-FEED/1":
                    serve_feed(client, payload, state, entry, sid)
                elif word == "APIARY-STREAM/1":
                    serve_stream(client, state, args[1], entry)
                else:
                    serve_control(client, payload, state, entry)
                return
            token = args[0]
            payload, state, interactive = authorize(token, self.server.key)
            entry.update(
                run=payload["run"],
                route=payload["route"],
                actor=payload["actor"],
                job=state.get("job"),
                requested=payload["mode"],
                mode="interact" if interactive else "view",
            )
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

        gate = InputGate(
            interactive, route=payload["route"], run_id=payload["run"], actor=str(payload["actor"])
        )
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
            gate.flush_keys()
            entry.update(
                result="ended",
                reason=reason[0],
                seconds=int(time.time() - started),
                bytes_down=down[0],
                input_forwarded=gate.forwarded,
                input_dropped=gate.dropped,
                input_held=gate.held,
            )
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
