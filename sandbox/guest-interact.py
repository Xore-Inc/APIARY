#!/usr/bin/env python3
"""honeypot-interact: simulated user activity for the Linux sandbox guest (#4227).

The Linux counterpart of CAPE's human module. The guest has no desktop, so the
"user" is a person at the machine's console: a login on a virtual terminal
(`login -f sandbox`, so utmp, `who` and `w` see a logged-in user) and a virtual
keyboard (/dev/uinput) that types into it the way someone does, with uneven
pauses, now and then a typo and a backspace: listing folders, reading and
editing a notes file in nano, checking processes and disk space. A sample that
looks for a present user finds one: a login session with a changing idle time,
files that change in the home folder, a shell history that grows, key events on
/dev/input, a process tree with an interactive shell and an editor. The same
keystrokes show on the guest's screen when the run has live video.

Started by guest-runner.sh before the sample when the run asked for
`interactivity: automated`; it ends at its deadline. It never touches the
sample or its files and sends nothing but key presses.

    honeypot-interact --seconds N --out DIR [--seed S] [--user sandbox] [--vt 3]

Writes DIR/interaction.log (JSON lines: every typed line and key, with its
time), DIR/interaction-who.txt (`who`/`w` samples while it runs) and
DIR/interaction-summary.json (applied, keys sent, commands, session). When the
virtual keyboard or the login cannot be created it says so in the summary
(applied false, reason) and exits 0: the run goes on without interaction and
the record shows that.
"""

import argparse
import fcntl
import json
import os
import random
import signal
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone

# linux/uinput.h
UI_SET_EVBIT = 0x40045564
UI_SET_KEYBIT = 0x40045565
UI_DEV_SETUP = 0x405C5503
UI_DEV_CREATE = 0x5501
UI_DEV_DESTROY = 0x5502
EV_SYN, EV_KEY = 0, 1
BUS_VIRTUAL = 6

# linux/input-event-codes.h for a US keyboard
KEY = {
    "esc": 1, "backspace": 14, "tab": 15, "enter": 28, "ctrl": 29, "shift": 42, "space": 57,
    "up": 103, "down": 108, "left": 105, "right": 106,
}
for _i, _c in enumerate("1234567890"):
    KEY[_c] = 2 + _i
for _code, _row in ((16, "qwertyuiop"), (30, "asdfghjkl"), (44, "zxcvbnm")):
    for _i, _c in enumerate(_row):
        KEY[_c] = _code + _i
PUNCT = {"-": 12, "=": 13, "[": 26, "]": 27, ";": 39, "'": 40, "`": 41, "\\": 43, ",": 51, ".": 52, "/": 53, " ": 57}
SHIFTED = {"_": "-", "+": "=", "{": "[", "}": "]", ":": ";", '"': "'", "~": "`", "|": "\\", "<": ",", ">": ".", "?": "/",
           "!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7", "*": "8", "(": "9", ")": "0"}


def keys_for(char):
    """(key code, needs shift) for one printable ASCII character, or None."""
    if char == "\n":
        return KEY["enter"], False
    if char in PUNCT:
        return PUNCT[char], False
    if char in SHIFTED:
        base = SHIFTED[char]
        return (PUNCT[base] if base in PUNCT else KEY[base]), True
    if char.isalpha() and char.isascii():
        return KEY[char.lower()], char.isupper()
    if char.isdigit() and char.isascii():
        return KEY[char], False
    return None


class Keyboard:
    """A virtual keyboard through /dev/uinput."""

    def __init__(self, path="/dev/uinput"):
        self.fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
        fcntl.ioctl(self.fd, UI_SET_EVBIT, EV_KEY)
        for code in range(1, 120):
            fcntl.ioctl(self.fd, UI_SET_KEYBIT, code)
        name = b"AT Translated Set 2 keyboard"
        fcntl.ioctl(self.fd, UI_DEV_SETUP, struct.pack("HHHH80sI", BUS_VIRTUAL, 0x0001, 0x0001, 1, name, 0))
        fcntl.ioctl(self.fd, UI_DEV_CREATE)
        time.sleep(1.0)  # the console attaches its handler to the new device
        self.count = 0

    def _event(self, etype, code, value):
        now = time.time()
        os.write(self.fd, struct.pack("llHHi", int(now), int((now % 1) * 1_000_000), etype, code, value))

    def key(self, code, down):
        self._event(EV_KEY, code, 1 if down else 0)
        self._event(EV_SYN, 0, 0)

    def tap(self, code, shift=False, ctrl=False):
        if ctrl:
            self.key(KEY["ctrl"], True)
        if shift:
            self.key(KEY["shift"], True)
        self.key(code, True)
        time.sleep(0.02)
        self.key(code, False)
        if shift:
            self.key(KEY["shift"], False)
        if ctrl:
            self.key(KEY["ctrl"], False)
        self.count += 1

    def close(self):
        try:
            fcntl.ioctl(self.fd, UI_DEV_DESTROY)
        finally:
            os.close(self.fd)


STOP = [False]  # set by SIGTERM: the sample finished, the "user" goes home too


RESULT_OWNER = 0  # the guest runner is root and creates the result directory


def result_path(out, name):
    """DIR/name for one of this module's fixed file names; DIR must be a real directory,
    owned by root, and the file must stay inside it (the runner passes its own result dir)."""
    base = os.path.realpath(out)
    st = os.lstat(base)
    if not os.path.isdir(base) or st.st_uid != RESULT_OWNER:
        raise SystemExit(f"--out {out!r} is not a root-owned directory")
    path = os.path.realpath(os.path.join(base, name))
    if os.path.dirname(path) != base:
        raise SystemExit(f"{name} escapes {base}")
    return path


def stamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Session:
    def __init__(self, keyboard, out, rng, deadline, user, vt):
        self.kb, self.rng, self.deadline, self.user, self.vt = keyboard, rng, deadline, user, vt
        self.log = open(result_path(out, "interaction.log"), "a", buffering=1)
        self.commands = []

    def note(self, action, **fields):
        self.log.write(json.dumps({"t": stamp(), "action": action, **fields}) + "\n")

    def alive(self):
        return time.time() < self.deadline and not STOP[0]

    def pause(self, low, high):
        end = min(self.deadline, time.time() + self.rng.uniform(low, high))
        while time.time() < end and not STOP[0]:
            time.sleep(0.2)

    def type_text(self, text, typos=True):
        """Type the text a character at a time; now and then hit a neighbour key and correct it."""
        self.note("type", text=text)
        for char in text:
            if not self.alive():
                return
            mapped = keys_for(char)
            if mapped is None:
                continue
            if typos and char.isalpha() and self.rng.random() < 0.025:
                wrong = self.rng.choice("qwertyuiopasdfghjklzxcvbnm")
                self.kb.tap(KEY[wrong])
                time.sleep(self.rng.uniform(0.15, 0.4))
                self.kb.tap(KEY["backspace"])
                time.sleep(self.rng.uniform(0.05, 0.2))
            self.kb.tap(mapped[0], shift=mapped[1])
            time.sleep(self.rng.uniform(0.05, 0.22) if char != " " else self.rng.uniform(0.08, 0.3))

    def command(self, line):
        self.commands.append(line)
        self.type_text(line)
        self.pause(0.2, 0.6)
        self.kb.tap(KEY["enter"])
        self.note("enter")
        self.pause(1.2, 4.0)

    def chord(self, name, ctrl_key):
        self.note("chord", name=name)
        self.kb.tap(KEY[ctrl_key], ctrl=True)
        self.pause(0.4, 1.0)

    def nano_notes(self):
        self.command("nano Documents/notes.txt")
        self.pause(1.0, 2.0)
        for line in self.rng.choice(NOTES):
            self.type_text(line)
            self.kb.tap(KEY["enter"])
            self.pause(0.6, 2.2)
        self.chord("save", "o")
        self.kb.tap(KEY["enter"])
        self.pause(0.8, 1.6)
        self.chord("exit", "x")
        self.pause(0.8, 1.6)

    def opening(self):
        """What a person does when they sit down: look around, then write a note."""
        self.command("mkdir -p Documents")
        self.command("ls -la")
        self.nano_notes()
        self.command("cat Documents/notes.txt")

    def step(self):
        """One thing a person might do next."""
        steps = [
            lambda: self.command("ls -la"),
            lambda: self.command("pwd"),
            lambda: self.command("df -h | head -5"),
            lambda: self.command("ps aux | head -8"),
            lambda: self.command("uptime"),
            lambda: self.command("date"),
            lambda: self.command("cat Documents/notes.txt"),
            lambda: self.command("ls -la Documents"),
            lambda: self.command("history | tail -5"),
            lambda: self.command("clear"),
            self.nano_notes,
        ]
        self.rng.choice(steps)()
        self.pause(1.0, 6.0)


NOTES = [
    ["Monday", "- send the report to Dana", "- renew the parking permit"],
    ["Call list", "- supplier about the delayed order", "- IT about the new laptop"],
    ["Reminder", "- invoice 4471 needs a second look", "- book the room for Thursday"],
]


def sh(*argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, **kw)


def snapshot(out, label):
    text = f"## {label} {stamp()}\n" + sh("who").stdout + sh("w", "-h").stdout
    with open(result_path(out, "interaction-who.txt"), "a") as handle:
        handle.write(text + "\n")
    return sh("who").stdout


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--user", default="sandbox")
    parser.add_argument("--vt", type=int, default=3)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: STOP.__setitem__(0, True))
    started = stamp()
    deadline = time.time() + max(5, args.seconds)
    summary = {"applied": False, "reason": "", "started_at": started, "user": args.user, "vt": args.vt}

    def finish(**more):
        summary.update(more)
        summary["finished_at"] = stamp()
        with open(result_path(args.out, "interaction-summary.json"), "w") as handle:
            json.dump(summary, handle, indent=2)
        return 0

    try:
        kb = Keyboard()
    except OSError as error:
        return finish(reason=f"no virtual keyboard: {error}")
    try:
        # The login a person at the console would have: utmp sees it.
        sh("env", "TERM=linux", "openvt", "-c", str(args.vt), "-s", "--", "/bin/login", "-f", args.user)
        time.sleep(3.0)
        who = snapshot(args.out, "login")
        if args.user not in who:
            return finish(reason="the console login did not appear in utmp", who=who.strip())
        rng = random.Random(args.seed)
        session = Session(kb, args.out, rng, deadline, args.user, args.vt)
        session.note("start", user=args.user, vt=args.vt)
        session.pause(2.0, 5.0)
        # bash writes its history on exit; this makes it write after every
        # command, so the history file grows while the run goes on.
        session.command("PROMPT_COMMAND='history -a'")
        session.command("clear")
        session.opening()
        mid = time.time() + (deadline - time.time()) / 2
        sampled = False
        while session.alive():
            session.step()
            if not sampled and time.time() >= mid:
                snapshot(args.out, "midway")
                sampled = True
        snapshot(args.out, "end")
        session.note("stop")
        return finish(applied=True, keys_sent=kb.count, commands=session.commands, lines_typed=len(session.commands))
    except Exception as error:  # a module fault must never stop the run
        return finish(reason=f"interaction stopped: {type(error).__name__}: {error}", keys_sent=kb.count)
    finally:
        try:
            sh("chvt", "1")
        except Exception:
            pass
        kb.close()


if __name__ == "__main__":
    sys.exit(main())
