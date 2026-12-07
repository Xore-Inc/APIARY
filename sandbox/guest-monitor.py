#!/usr/bin/env python3
"""honeypot-monitor: the Linux sandbox guest's live monitor (#4338).

Started by guest-runner.sh before the sample on runs with live video. It
reports, as framed lines on the serial console (ttyS0, which the host writes
to the run's console.log; the guest has no other way out and nothing comes
back on it):

  * processes: every new process (pid, parent, uid, name, command line,
    executable) and every exit, from a scan of /proc each second;
  * files: writes, creations, renames into, deletions and permission changes
    in the places samples drop and persist files (temp dirs, the user's home,
    cron and systemd unit dirs), from inotify, with the SHA-256 of a written
    file up to 8 MiB;
  * the control keys from the host (live_control.py), read from the PS/2
    keyboard's evdev device only (a uinput device such as the interaction
    module's never counts): F13 the analyst drives (the interaction module is
    paused), F14 the automation drives again, F15 stop (the sample's time
    window ends now, the runner collects as usual).

Line format: "APIARY1 <crc32 hex> <base64 JSON>\\n". The host checks the frame
and the checksum and treats every field as untrusted (live_feed.guest_event).
Output is rate limited; what is dropped is counted and reported.

    honeypot-monitor --out DIR [--console /dev/ttyS0] [--start-paused]
                     [--sample-pid-file FILE]

Stdlib only; runs as root in the guest.
"""

import argparse
import base64
import ctypes
import ctypes.util
import hashlib
import json
import os
import select
import signal
import struct
import time
import zlib

WATCH_DIRS = [
    "/tmp",
    "/var/tmp",
    "/dev/shm",
    "/home",
    "/root",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/systemd/system",
    "/etc/init.d",
    "/etc/profile.d",
    "/var/spool/cron",
    "/usr/local/bin",
    "/opt",
]
MAX_WATCHES = 400
HASH_MAX = 8 * 1024 * 1024
LINES_PER_SEC = 120
KEY_F13, KEY_F14, KEY_F15 = 183, 184, 185
IN_MODIFY, IN_ATTRIB, IN_CLOSE_WRITE = 0x2, 0x4, 0x8
IN_MOVED_TO, IN_CREATE, IN_DELETE = 0x80, 0x100, 0x200
IN_ISDIR = 0x40000000
MASK = IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE
EV_FORMAT = "llHHi"
EV_SIZE = struct.calcsize(EV_FORMAT)


class Out:
    def __init__(self, path: str):
        try:
            self.fd = os.open(path, os.O_WRONLY | os.O_NOCTTY | os.O_NONBLOCK)
        except OSError:
            self.fd = None
        self.window = (time.monotonic(), 0)
        self.dropped = 0

    def emit(self, event: dict) -> None:
        if self.fd is None:
            return
        start, count = self.window
        now = time.monotonic()
        if now - start >= 1.0:
            if self.dropped:
                dropped, self.dropped = self.dropped, 0
                self.window = (now, 0)
                self.emit({"k": "note", "msg": f"monitor dropped {dropped} events (rate limit)"})
                start, count = self.window
            else:
                start, count = now, 0
        if count >= LINES_PER_SEC:
            self.dropped += 1
            self.window = (start, count)
            return
        self.window = (start, count + 1)
        event.setdefault("t", round(time.time(), 3))
        raw = json.dumps(event, separators=(",", ":")).encode()
        line = b"\nAPIARY1 %08x %s\n" % (zlib.crc32(raw) & 0xFFFFFFFF, base64.b64encode(raw))
        try:
            os.write(self.fd, line)
        except OSError:
            self.dropped += 1


def read_text(path: str, limit: int = 4096) -> str:
    try:
        with open(path, "rb") as handle:
            return handle.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def proc_info(pid: int) -> dict | None:
    stat = read_text(f"/proc/{pid}/stat", 1024)
    if not stat or ")" not in stat:
        return None
    name = stat[stat.find("(") + 1 : stat.rfind(")")]
    fields = stat[stat.rfind(")") + 2 :].split()
    try:
        ppid = int(fields[1])
    except (IndexError, ValueError):
        return None
    if pid == 2 or ppid == 2:
        return None  # kernel threads
    cmd = read_text(f"/proc/{pid}/cmdline").replace("\0", " ").strip()
    uid = -1
    for line in read_text(f"/proc/{pid}/status").splitlines():
        if line.startswith("Uid:"):
            try:
                uid = int(line.split()[1])
            except (IndexError, ValueError):
                pass
            break
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        exe = ""
    try:
        cwd = os.readlink(f"/proc/{pid}/cwd")
    except OSError:
        cwd = ""
    return {
        "k": "proc",
        "pid": pid,
        "ppid": ppid,
        "uid": uid,
        "name": name[:256],
        "cmd": cmd[:4096] or f"[{name}]",
        "exe": exe[:1024],
        "cwd": cwd[:1024],
    }


def pids() -> set:
    return {int(n) for n in os.listdir("/proc") if n.isdigit()}


class Inotify:
    def __init__(self):
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        self.libc = libc
        self.fd = libc.inotify_init1(os.O_NONBLOCK | 0o2000000)
        self.watches: dict[int, str] = {}

    def add(self, path: str) -> None:
        if (
            self.fd < 0
            or len(self.watches) >= MAX_WATCHES
            or not os.path.isdir(path)
            or os.path.islink(path)
        ):
            return
        wd = self.libc.inotify_add_watch(self.fd, path.encode(), MASK)
        if wd >= 0:
            self.watches[wd] = path

    def add_tree(self, root: str, depth: int = 3) -> None:
        self.add(root)
        if depth <= 0:
            return
        try:
            entries = list(os.scandir(root))
        except OSError:
            return
        for entry in entries[:200]:
            if entry.is_dir(follow_symlinks=False) and not entry.name.startswith(".cache"):
                self.add_tree(entry.path, depth - 1)

    def events(self):
        try:
            data = os.read(self.fd, 65536)
        except (BlockingIOError, OSError):
            return
        pos = 0
        while pos + 16 <= len(data):
            wd, mask, _cookie, length = struct.unpack("iIII", data[pos : pos + 16])
            name = data[pos + 16 : pos + 16 + length].rstrip(b"\0").decode("utf-8", "replace")
            pos += 16 + length
            base = self.watches.get(wd)
            if base:
                yield mask, os.path.join(base, name) if name else base


def sha256_of(path: str):
    try:
        st = os.stat(path, follow_symlinks=False)
        if not os.path.isfile(path) or st.st_size > HASH_MAX:
            return st.st_size, ""
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            head = handle.read(64)
            digest.update(head)
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        return st.st_size, digest.hexdigest(), head
    except OSError:
        return -1, ""


def magic_of(head: bytes) -> str:
    for sig, name in (
        (b"\x7fELF", "elf"),
        (b"MZ", "pe"),
        (b"#!", "script"),
        (b"PK\x03\x04", "zip"),
        (b"\x1f\x8b", "gzip"),
        (b"BZh", "bzip2"),
        (b"\xfd7zXZ", "xz"),
        (b"%PDF", "pdf"),
    ):
        if head.startswith(sig):
            return name
    if head and all(32 <= b < 127 or b in (9, 10, 13) for b in head):
        return "text"
    return "binary" if head else "empty"


def keyboards() -> list[str]:
    """evdev nodes of the PS/2 keyboard only."""
    out = []
    try:
        names = sorted(os.listdir("/sys/class/input"))
    except OSError:
        return out
    for node in names:
        if not node.startswith("event"):
            continue
        name = read_text(f"/sys/class/input/{node}/device/name", 256).strip()
        if name.startswith(("AT Translated", "AT Raw")):
            out.append(f"/dev/input/{node}")
    return out


def signal_named(name: str, sig: int) -> int:
    """Signal every process whose command line names `name` (the interaction module)."""
    count = 0
    for pid in pids():
        if name in read_text(f"/proc/{pid}/cmdline", 512) and pid != os.getpid():
            try:
                os.kill(pid, sig)
                count += 1
            except OSError:
                pass
    return count


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--console", default="/dev/ttyS0")
    parser.add_argument("--start-paused", action="store_true")
    parser.add_argument("--sample-pid-file", default="")
    args = parser.parse_args(argv)
    out = Out(args.console)
    me = os.getpid()
    known: dict[int, dict] = {}
    for pid in pids():
        info = proc_info(pid)
        if info:
            known[pid] = info
    out.emit(
        {
            "k": "note",
            "msg": f"monitor started: {len(known)} processes already running",
            "state": "baseline",
        }
    )
    inotify = Inotify()
    for path in WATCH_DIRS:
        inotify.add_tree(path, 3 if path in ("/home", "/tmp", "/root") else 1)
    keys = []
    for node in keyboards():
        try:
            keys.append(os.open(node, os.O_RDONLY | os.O_NONBLOCK))
        except OSError:
            pass
    out.emit(
        {
            "k": "note",
            "msg": f"watching {len(inotify.watches)} directories, {len(keys)} control keyboard(s)",
        }
    )
    paused = args.start_paused
    if paused:
        out.emit(
            {
                "k": "control",
                "state": "analyst",
                "msg": "analyst drives from the start (manual mode)",
            }
        )
    stopping = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stopping.__setitem__("flag", True))
    last_scan = 0.0
    log = open(os.path.join(args.out, "monitor-events.jsonl"), "a", encoding="utf-8")

    def record(event: dict) -> None:
        out.emit(event)
        log.write(json.dumps(event) + "\n")

    while not stopping["flag"]:
        readable = [fd for fd in [inotify.fd] + keys if fd >= 0]
        try:
            ready, _, _ = select.select(readable, [], [], 0.5)
        except (OSError, ValueError):
            ready = []
        if inotify.fd in ready:
            for mask, path in inotify.events():
                if mask & IN_ISDIR:
                    if mask & (IN_CREATE | IN_MOVED_TO):
                        inotify.add_tree(path, 1)
                    continue
                if mask & IN_DELETE:
                    record({"k": "file", "op": "delete", "path": path})
                elif mask & (IN_CLOSE_WRITE | IN_MOVED_TO):
                    facts = sha256_of(path)
                    ev = {
                        "k": "file",
                        "op": "write" if mask & IN_CLOSE_WRITE else "moved-in",
                        "path": path,
                        "size": facts[0],
                    }
                    if len(facts) == 3:
                        ev["sha256"], ev["magic"] = facts[1], magic_of(facts[2])
                    record(ev)
                elif mask & IN_CREATE:
                    record({"k": "file", "op": "create", "path": path})
                elif mask & IN_ATTRIB:
                    try:
                        mode = os.stat(path, follow_symlinks=False).st_mode
                        if mode & 0o111:
                            record({"k": "file", "op": "chmod-exec", "path": path})
                    except OSError:
                        pass
        for fd in keys:
            if fd not in ready:
                continue
            try:
                data = os.read(fd, EV_SIZE * 64)
            except OSError:
                continue
            for i in range(0, len(data) - EV_SIZE + 1, EV_SIZE):
                _s, _u, etype, code, value = struct.unpack(EV_FORMAT, data[i : i + EV_SIZE])
                if etype != 1 or value != 1:
                    continue
                if code == KEY_F13 and not paused:
                    paused = True
                    n = signal_named("honeypot-interact", signal.SIGSTOP)
                    record(
                        {
                            "k": "control",
                            "state": "analyst",
                            "msg": f"analyst drives; interaction paused ({n})",
                        }
                    )
                elif code == KEY_F14 and paused:
                    paused = False
                    n = signal_named("honeypot-interact", signal.SIGCONT)
                    record(
                        {
                            "k": "control",
                            "state": "automation",
                            "msg": f"automation drives; interaction resumed ({n})",
                        }
                    )
                elif code == KEY_F15:
                    pid_text = (
                        read_text(args.sample_pid_file, 32).strip() if args.sample_pid_file else ""
                    )
                    stopped = False
                    if pid_text.isdigit():
                        try:
                            os.kill(int(pid_text), signal.SIGTERM)
                            stopped = True
                        except OSError:
                            pass
                    record(
                        {
                            "k": "control",
                            "state": "stopping",
                            "msg": f"stop signal from the host; sample window ended: {stopped}",
                        }
                    )
        now = time.monotonic()
        if now - last_scan >= 1.0:
            last_scan = now
            current = pids()
            for pid in sorted(current - set(known)):
                info = proc_info(pid)
                if info and pid != me:
                    known[pid] = info
                    record(info)
            for pid in sorted(set(known) - current):
                info = known.pop(pid)
                record({"k": "proc_exit", "pid": pid, "name": info.get("name", "")})
    log.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
