"""Shared pieces of the sandbox live view (#4220): the per-run token and the
active-run state the runners publish.

The token is minted by the backend (live_view.rs) and checked here, on the
sandbox host, by the live bridge. Format, both sides:

    <base64url(payload JSON)>.<base64url(HMAC-SHA256(key, first part))>

payload = {"v": 1, "kind": "apiary-live", "run": "run_<hex>", "route": "...",
           "actor": "<username>", "mode": "view"|"interact", "iat": <s>,
           "exp": <s, connect window>, "sess": <s, session end>, "nonce": "<hex>"}

The key is a root 0600 file on the host (/etc/apiary/live-view-key) and the
backend's LIVE_VIEW_KEY. A token opens one connection (the nonce is spent on
use) within its connect window, to the run it names, and only while that run
is the one its route is running.

The active-run state is one JSON file per route under ACTIVE_DIR, written by the
route's runner when a run with live video boots and removed when the guest is
gone. The bridge never takes a VNC target from the token: it takes it from here.
Stdlib only.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import tempfile
import time
from pathlib import Path

LIVE_DIR = Path(os.environ.get("APIARY_LIVE_DIR", "/run/apiary-live"))
ACTIVE_DIR = Path(os.environ.get("APIARY_LIVE_ACTIVE_DIR", str(LIVE_DIR / "active")))
KEY_FILE = Path(os.environ.get("APIARY_LIVE_KEY_FILE", "/etc/apiary/live-view-key"))

ROUTES = ("windows-sandbox", "linux-sandbox", "cape")
MODES = ("view", "interact")
# #4338: token kinds. "apiary-live" opens the screen (modes above); "apiary-feed"
# opens the run's live data feed or one connection's stream (mode "read");
# "apiary-ctl" carries one control action (mode "control") for the run's owner
# or an admin.
KINDS = {"apiary-live": MODES, "apiary-feed": ("read",), "apiary-ctl": ("control",)}
CONTROL_ACTIONS = ("extend", "stop", "take", "release")
EXTEND_MAX_STEP = 600
CONTROL_DIR = Path(os.environ.get("APIARY_LIVE_CONTROL_DIR", str(LIVE_DIR / "control")))
RUN_ID = re.compile(r"^run_[0-9a-f]{8,64}$")
JOB_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
DOMAIN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
TOKEN_MAX = 2048
# A token is for connecting now, not later: the backend issues 60 s.
CONNECT_WINDOW_MAX = 300
# Clock skew tolerated between the backend container and this host.
SKEW = 30
SESSION_MAX = 4 * 3600


class TokenError(ValueError):
    """A token this host refuses. The message is safe to log and to return."""


def b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def load_key(path: Path = KEY_FILE) -> bytes:
    """The shared HMAC key: a root-owned 0600 file, at least 32 bytes of text."""
    st = path.stat()
    if st.st_uid != 0 or (st.st_mode & 0o077):
        raise TokenError(f"{path} must be root-owned and mode 0600")
    key = path.read_text(encoding="utf-8").strip().encode()
    if len(key) < 32:
        raise TokenError(f"{path} holds a key shorter than 32 characters")
    return key


def sign(payload: dict, key: bytes) -> str:
    """Mint a token (the backend's job in production; tests and the CLI use it)."""
    body = b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    mac = hmac.new(key, body.encode(), hashlib.sha256).digest()
    return f"{body}.{b64url_encode(mac)}"


def verify(token: str, key: bytes, now: float | None = None, kind: str = "apiary-live") -> dict:
    """The payload of a well-formed, correctly signed, current token of `kind`,
    or TokenError. The nonce is not checked here (see NonceBook); expiry is."""
    now = time.time() if now is None else now
    if not token or len(token) > TOKEN_MAX or token.count(".") != 1:
        raise TokenError("malformed token")
    body, mac = token.split(".")
    try:
        given = b64url_decode(mac)
    except (ValueError, TypeError):
        raise TokenError("malformed token") from None
    expected = hmac.new(key, body.encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(given, expected):
        raise TokenError("bad signature")
    try:
        payload = json.loads(b64url_decode(body))
    except (ValueError, TypeError):
        raise TokenError("malformed payload") from None
    if kind not in KINDS:
        raise TokenError("unknown token kind")
    if not isinstance(payload, dict) or payload.get("v") != 1 or payload.get("kind") != kind:
        raise TokenError("unknown token version")
    for field in ("iat", "exp", "sess"):
        if not isinstance(payload.get(field), int):
            raise TokenError(f"token field {field} missing")
    if payload["iat"] > now + SKEW:
        raise TokenError("token issued in the future")
    if payload["exp"] - payload["iat"] > CONNECT_WINDOW_MAX:
        raise TokenError("connect window too long")
    if payload["exp"] + SKEW < now:
        raise TokenError("token expired")
    if payload["sess"] <= now or payload["sess"] - payload["iat"] > SESSION_MAX:
        raise TokenError("session window invalid")
    if payload.get("route") not in ROUTES:
        raise TokenError("unknown route")
    if payload.get("mode") not in KINDS[kind]:
        raise TokenError("unknown mode")
    if kind == "apiary-ctl":
        if payload.get("action") not in CONTROL_ACTIONS:
            raise TokenError("unknown control action")
        seconds = payload.get("seconds", 0)
        if not isinstance(seconds, int) or seconds < 0 or seconds > EXTEND_MAX_STEP:
            raise TokenError("bad seconds")
        if payload["action"] == "extend" and seconds == 0:
            raise TokenError("extend needs seconds")
    if not isinstance(payload.get("run"), str) or not RUN_ID.match(payload["run"]):
        raise TokenError("bad run id")
    if not isinstance(payload.get("nonce"), str) or not re.fullmatch(
        r"[0-9a-f]{16,64}", payload["nonce"]
    ):
        raise TokenError("bad nonce")
    if (
        not isinstance(payload.get("actor"), str)
        or not payload["actor"].strip()
        or len(payload["actor"]) > 128
    ):
        raise TokenError("bad actor")
    return payload


class NonceBook:
    """Nonces already used, kept until their token's connect window is over."""

    def __init__(self):
        self._seen: dict[str, float] = {}

    def spend(self, nonce: str, until: float, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        for key in [k for k, v in self._seen.items() if v < now]:
            del self._seen[key]
        if nonce in self._seen:
            return False
        self._seen[nonce] = until + SKEW
        return True


# --- active-run state ----------------------------------------------------------------


def active_path(route: str, directory: Path | None = None) -> Path:
    if route not in ROUTES:
        raise ValueError(f"unknown route {route}")
    return (directory or ACTIVE_DIR) / f"{route}.json"


def publish_active(
    route: str,
    *,
    run_id: str,
    job: str,
    interactive: bool,
    vnc: dict,
    ends_by: float,
    directory: Path | None = None,
    feeds: dict | None = None,
    control: dict | None = None,
) -> Path:
    """Called by a runner once its guest is up with live video on. Atomic replace.

    #4338: `feeds` names the run's live sources on this host (absolute paths of
    files the runner writes while the guest runs: pcap, console, mitm, eve,
    actions; plus guest_net, the guest's address prefix) for live_feed.py;
    `control` the run's control facts (control_mode, started, duration,
    extend_max, idle_fallback) for live_control.py. Neither ever comes from a
    token or from the guest."""
    if not RUN_ID.match(run_id or ""):
        raise ValueError("a live run needs its run id")
    if not JOB_ID.match(job or ""):
        raise ValueError("bad job id")
    check_vnc(vnc)
    directory = directory or ACTIVE_DIR
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    state = {
        "version": 1,
        "route": route,
        "run_id": run_id,
        "job": job,
        "interactive": bool(interactive),
        "vnc": vnc,
        "ends_by": int(ends_by),
        "published_at": int(time.time()),
    }
    if feeds:
        state["feeds"] = check_feeds(feeds)
    if control:
        state["control"] = {
            k: control[k]
            for k in (
                "control_mode",
                "started",
                "duration",
                "extend_max",
                "idle_fallback",
                "boot_allowance",
                "reboot_allowance",
            )
            if k in control
        }
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=f".{route}.")
    with os.fdopen(fd, "w") as handle:
        json.dump(state, handle)
    os.chmod(tmp, 0o600)
    path = active_path(route, directory)
    os.replace(tmp, path)
    return path


def clear_active(route: str, run_id: str = "", directory: Path | None = None) -> None:
    """Remove the route's state (only if it is still this run's, when run_id is given)."""
    path = active_path(route, directory)
    try:
        if run_id and json.loads(path.read_text()).get("run_id") != run_id:
            return
        path.unlink()
    except (FileNotFoundError, ValueError):
        pass


def read_active(route: str, directory: Path | None = None) -> dict | None:
    path = active_path(route, directory)
    try:
        st = path.stat()
        if st.st_uid != 0 and os.geteuid() == 0:
            return None
        state = json.loads(path.read_text())
    except (FileNotFoundError, ValueError, OSError):
        return None
    if (
        not isinstance(state, dict)
        or state.get("route") != route
        or not RUN_ID.match(str(state.get("run_id", "")))
    ):
        return None
    try:
        check_vnc(state.get("vnc"))
    except ValueError:
        return None
    return state


FEED_KEYS = (
    "pcap",
    "console",
    "telemetry",
    "mitm",
    "eve",
    "actions",
    "stats_domain",
    "guest_net",
    "browser_dir",
    # #4370: a running CAPE task's monitor logs (a directory) and its files.json.
    "cape_logs",
    "cape_files",
)


def check_feeds(feeds: dict) -> dict:
    """Only known keys; paths absolute without '..'; guest_net a dotted prefix."""
    out = {}
    for key, value in feeds.items():
        if key not in FEED_KEYS or not value:
            continue
        value = str(value)
        if key == "guest_net":
            if not re.fullmatch(r"[0-9.]{1,15}", value):
                raise ValueError("bad guest_net")
        elif key == "stats_domain":
            if not DOMAIN.match(value):
                raise ValueError("bad stats domain")
        elif not value.startswith("/") or ".." in value.split("/"):
            raise ValueError(f"bad {key} path")
        out[key] = value
    return out


# --- control state (#4338) ----------------------------------------------------------
# One authoritative state file per route, written only by the runner's
# live_control.py (root 0600): who drives the guest (analyst or automation),
# when the session ends, and whether a stop was sent. The bridge appends the
# analyst's requests to <route>.requests.jsonl and touches <route>.input on
# forwarded input; live_control.py consumes both.


def control_path(route: str, name: str, directory: Path | None = None) -> Path:
    if route not in ROUTES or name not in ("state.json", "requests.jsonl", "input", "input.jsonl"):
        raise ValueError("bad control path")
    return (directory or CONTROL_DIR) / f"{route}.{name}"


def write_json_atomic(path: Path, data: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    with os.fdopen(fd, "w") as handle:
        json.dump(data, handle)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def read_control(route: str, run_id: str = "", directory: Path | None = None) -> dict | None:
    try:
        state = json.loads(control_path(route, "state.json", directory).read_text())
    except (FileNotFoundError, ValueError, OSError):
        return None
    if not isinstance(state, dict) or (run_id and state.get("run_id") != run_id):
        return None
    return state


def append_request(route: str, request: dict, directory: Path | None = None) -> None:
    path = control_path(route, "requests.jsonl", directory)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as handle:
        handle.write(json.dumps(request, sort_keys=True) + "\n")


INPUT_LOG_MAX = 4 * 1024 * 1024


def append_input(route: str, entry: dict, directory: Path | None = None) -> bool:
    """#4568 (apiary-dashboard#612 item 23): one forwarded analyst input of the
    route's live session, appended to `<route>.input.jsonl` in the control
    directory; the runner moves this run's lines into its result when the run
    ends. Keys carry no key value (a count only), so typed text never lands on
    disk. Bounded: nothing is added past INPUT_LOG_MAX bytes."""
    path = control_path(route, "input.jsonl", directory)
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            if path.stat().st_size >= INPUT_LOG_MAX:
                return False
        except FileNotFoundError:
            pass
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
        return True
    except OSError:
        return False


def take_inputs(route: str, run_id: str, out: Path, directory: Path | None = None) -> int:
    """Moves the run's input lines out of the route's log into `out` (one JSON
    object per line); lines of other runs stay. Returns how many were moved."""
    path = control_path(route, "input.jsonl", directory)
    try:
        data = path.read_bytes()[: INPUT_LOG_MAX + 65536].decode("utf-8", "replace")
    except (FileNotFoundError, OSError):
        return 0
    mine, rest = [], []
    for line in data.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and entry.get("run_id") == run_id:
            mine.append(line)
        elif isinstance(entry, dict):
            rest.append(line)
    if out.is_symlink():
        return 0
    if mine:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a") as handle:
            handle.write("\n".join(mine) + "\n")
    if rest:
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
        with os.fdopen(fd, "w") as handle:
            handle.write("\n".join(rest) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    else:
        path.unlink(missing_ok=True)
    return len(mine)


def touch_input(route: str, directory: Path | None = None) -> None:
    path = control_path(route, "input", directory)
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        os.close(fd)
        os.utime(path)
    except OSError:
        pass


def check_vnc(vnc) -> None:
    """A VNC target is a libvirt domain on this host (its loopback display) or a
    unix socket path under the live directory or a run directory."""
    if not isinstance(vnc, dict):
        raise ValueError("vnc target missing")
    if vnc.get("kind") == "libvirt":
        if not DOMAIN.match(str(vnc.get("domain", ""))):
            raise ValueError("bad domain")
    elif vnc.get("kind") == "unix":
        path = str(vnc.get("path", ""))
        if not path.startswith("/") or ".." in path.split("/"):
            raise ValueError("bad socket path")
    else:
        raise ValueError("unknown vnc target kind")


def main(argv=None) -> int:
    """CLI for the shell runner (run-linux-sample.sh):
    live_common.py publish --route R --run-id ID --job J --domain D --interactive 0|1 --ends-by EPOCH
                           [--feeds-json JSON] [--control-json JSON]
    live_common.py clear --route R [--run-id ID] [--inputs-to FILE]"""
    import argparse

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    pub = sub.add_parser("publish")
    pub.add_argument("--route", required=True, choices=ROUTES)
    pub.add_argument("--run-id", required=True)
    pub.add_argument("--job", required=True)
    pub.add_argument("--domain", required=True)
    pub.add_argument("--interactive", default="0", choices=("0", "1"))
    pub.add_argument("--ends-by", type=int, required=True)
    pub.add_argument("--feeds-json", default="")
    pub.add_argument("--control-json", default="")
    clr = sub.add_parser("clear")
    clr.add_argument("--route", required=True, choices=ROUTES)
    clr.add_argument("--run-id", default="")
    # #4568: the run's analyst inputs (append_input) moved into its result.
    clr.add_argument("--inputs-to", default="")
    args = parser.parse_args(argv)
    if args.cmd == "publish":
        publish_active(
            args.route,
            run_id=args.run_id,
            job=args.job,
            interactive=args.interactive == "1",
            vnc={"kind": "libvirt", "domain": args.domain},
            ends_by=args.ends_by,
            feeds=json.loads(args.feeds_json) if args.feeds_json else None,
            control=json.loads(args.control_json) if args.control_json else None,
        )
    else:
        clear_active(args.route, args.run_id)
        if args.inputs_to and RUN_ID.match(args.run_id or ""):
            take_inputs(args.route, args.run_id, Path(args.inputs_to))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
