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
    honeypot-interact --desktop --seconds N --out DIR --user USER [--automation JSON]

Desktop mode (#4182, the XFCE desktop image): the same virtual keyboard plus
a virtual pointer, driving the persona's X session the way a person at the
desk does. It watches the session's windows (their titles go into the log)
and answers what comes up: LibreOffice's macro security warning gets "Enable
Macros" (or "Disable Macros" when the run's automation profile says not to
enable them), other question/warning dialogs get their default button, files
a browser saves into ~/Downloads are opened the way a double-click would
(documents in LibreOffice, executables and scripts run, both under strace into
the run's trace directory), and in between the pointer moves, the wheel
scrolls and now and then a few words are typed into the focused document.
The automation profile (#4338) the run carries switches each of those on or
off. Windows are found and raised through xdotool; every click and key goes
through /dev/uinput, so the session sees real device input.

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
from datetime import UTC, datetime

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
    "esc": 1,
    "backspace": 14,
    "tab": 15,
    "enter": 28,
    "ctrl": 29,
    "shift": 42,
    "space": 57,
    "up": 103,
    "down": 108,
    "left": 105,
    "right": 106,
}
for _i, _c in enumerate("1234567890"):
    KEY[_c] = 2 + _i
for _code, _row in ((16, "qwertyuiop"), (30, "asdfghjkl"), (44, "zxcvbnm")):
    for _i, _c in enumerate(_row):
        KEY[_c] = _code + _i
PUNCT = {
    "-": 12,
    "=": 13,
    "[": 26,
    "]": 27,
    ";": 39,
    "'": 40,
    "`": 41,
    "\\": 43,
    ",": 51,
    ".": 52,
    "/": 53,
    " ": 57,
}
SHIFTED = {
    "_": "-",
    "+": "=",
    "{": "[",
    "}": "]",
    ":": ";",
    '"': "'",
    "~": "`",
    "|": "\\",
    "<": ",",
    ">": ".",
    "?": "/",
    "!": "1",
    "@": "2",
    "#": "3",
    "$": "4",
    "%": "5",
    "^": "6",
    "&": "7",
    "*": "8",
    "(": "9",
    ")": "0",
}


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
        fcntl.ioctl(
            self.fd, UI_DEV_SETUP, struct.pack("HHHH80sI", BUS_VIRTUAL, 0x0001, 0x0001, 1, name, 0)
        )
        fcntl.ioctl(self.fd, UI_DEV_CREATE)
        time.sleep(1.0)  # the console attaches its handler to the new device
        self.count = 0

    def _event(self, etype, code, value):
        now = time.time()
        os.write(
            self.fd, struct.pack("llHHi", int(now), int((now % 1) * 1_000_000), etype, code, value)
        )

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
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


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


# --- desktop mode (#4182) -------------------------------------------------------------------------

UI_SET_ABSBIT = 0x40045567
UI_SET_RELBIT = 0x40045566
UI_ABS_SETUP = 0x401C5504
EV_REL, EV_ABS = 2, 3
ABS_X, ABS_Y, REL_WHEEL = 0, 1, 8
BTN_LEFT, BTN_RIGHT = 0x110, 0x111
ABS_MAX = 32767
KEY.update({"alt": 56, "f4": 62, "pagedown": 109, "home": 102})

# Window titles and what a person does about them. First match wins.
DIALOGS = [
    ("macro", r"security warning|macro"),
    # Office-style gates in front of a document's content (protected view,
    # "enable content/editing"): the affirmative button is the default one.
    ("enable", r"protected view|enable (content|editing)|editing (is )?(disabled|restricted)"),
    # First-start and tip windows a person closes without reading.
    ("close", r"^(welcome to libreoffice|tip of the day|what's new)"),
    (
        "default",
        r"^(question|warning|information|confirm|open with|opening |run file|untrusted application|launch application)",
    ),
    ("default", r"(would you like|do you want|keep current format|repair|recovery)"),
]
# Main application windows whose title only looks like a dialog (a page named
# "Warning: ..." in the browser): the dialog rules never press keys in them.
APP_WINDOW = r"( [—-] (Mozilla Firefox|Google Chrome|LibreOffice \w+|Mozilla Thunderbird|Mousepad|Document Viewer))$"
DOC_EXT = (
    ".odt",
    ".ods",
    ".odp",
    ".doc",
    ".docx",
    ".docm",
    ".xls",
    ".xlsx",
    ".xlsm",
    ".ppt",
    ".pptx",
    ".pptm",
    ".rtf",
    ".pdf",
    ".csv",
)


class Pointer:
    """A virtual absolute pointer (and wheel) through /dev/uinput."""

    def __init__(self, path="/dev/uinput"):
        self.fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
        fcntl.ioctl(self.fd, UI_SET_EVBIT, EV_KEY)
        fcntl.ioctl(self.fd, UI_SET_EVBIT, EV_ABS)
        fcntl.ioctl(self.fd, UI_SET_EVBIT, EV_REL)
        for code in (BTN_LEFT, BTN_RIGHT):
            fcntl.ioctl(self.fd, UI_SET_KEYBIT, code)
        fcntl.ioctl(self.fd, UI_SET_RELBIT, REL_WHEEL)
        for axis in (ABS_X, ABS_Y):
            fcntl.ioctl(self.fd, UI_SET_ABSBIT, axis)
            fcntl.ioctl(self.fd, UI_ABS_SETUP, struct.pack("H2x6i", axis, 0, 0, ABS_MAX, 0, 0, 0))
        name = b"Logitech USB Optical Mouse"
        fcntl.ioctl(
            self.fd, UI_DEV_SETUP, struct.pack("HHHH80sI", 0x03, 0x046D, 0xC077, 1, name, 0)
        )
        fcntl.ioctl(self.fd, UI_DEV_CREATE)
        time.sleep(1.0)
        self.x, self.y, self.clicks = ABS_MAX // 2, ABS_MAX // 2, 0

    def _event(self, etype, code, value):
        now = time.time()
        os.write(
            self.fd, struct.pack("llHHi", int(now), int((now % 1) * 1_000_000), etype, code, value)
        )

    def move(self, x, y, rng, steps=None):
        """Glide to (x, y) in device units along a slightly bent line."""
        steps = steps or rng.randint(12, 30)
        sx, sy = self.x, self.y
        bend = rng.uniform(-0.15, 0.15)
        for i in range(1, steps + 1):
            t = i / steps
            e = t * t * (3 - 2 * t)
            px = int(sx + (x - sx) * e + bend * (y - sy) * (1 - t) * t)
            py = int(sy + (y - sy) * e - bend * (x - sx) * (1 - t) * t)
            self._event(EV_ABS, ABS_X, max(0, min(ABS_MAX, px)))
            self._event(EV_ABS, ABS_Y, max(0, min(ABS_MAX, py)))
            self._event(EV_SYN, 0, 0)
            time.sleep(rng.uniform(0.008, 0.025))
        self.x, self.y = x, y

    def click(self, button=BTN_LEFT):
        self._event(EV_KEY, button, 1)
        self._event(EV_SYN, 0, 0)
        time.sleep(0.06)
        self._event(EV_KEY, button, 0)
        self._event(EV_SYN, 0, 0)
        self.clicks += 1

    def wheel(self, notches):
        for _ in range(abs(notches)):
            self._event(EV_REL, REL_WHEEL, -1 if notches > 0 else 1)
            self._event(EV_SYN, 0, 0)
            time.sleep(0.08)

    def close(self):
        try:
            fcntl.ioctl(self.fd, UI_DEV_DESTROY)
        finally:
            os.close(self.fd)


class Desktop:
    """A person at the persona's XFCE desktop (see the module docstring)."""

    def __init__(self, keyboard, pointer, out, rng, deadline, user, automation):
        import pwd
        import re

        self.re = re
        self.kb, self.ptr, self.out, self.rng, self.deadline = keyboard, pointer, out, rng, deadline
        entry = pwd.getpwnam(user)
        self.user, self.uid, self.home = user, entry.pw_uid, entry.pw_dir
        actions = (automation or {}).get("actions") or {}
        self.click_dialogs = actions.get("click_dialogs", True)
        self.enable_macros = actions.get("enable_macros", True)
        self.open_documents = actions.get("open_documents", True)
        self.move_mouse = actions.get("move_mouse", True)
        self.scroll = actions.get("scroll", True)
        self.type_words = actions.get("type_text", True)
        timing = (automation or {}).get("timing") or {}
        self.gap = (
            max(200, int(timing.get("interval_min_ms", 800))) / 1000,
            max(400, int(timing.get("interval_max_ms", 2500))) / 1000,
        )
        self.start_delay = min(60, int(timing.get("start_delay_seconds", 0) or 0))
        self.log = open(result_path(out, "interaction.log"), "a", buffering=1)
        self.seen_titles, self.handled, self.opened = [], [], []
        self.steps = []  # every action on the document, in order, for the run record
        self.edited = set()
        self.downloads_seen = set(self._downloads())
        self.screen = (1280, 800)
        if actions.get("reboot"):
            # #4370: only the Windows guest reboots and resumes; this guest ends
            # its job on a reboot by design (#4047), so the profile's reboot is skipped.
            self.note(
                "reboot skipped",
                reason="the Linux guest does not reboot mid-run (#4047); the profile's reboot runs on Windows guests only",
            )

    def note(self, action, **fields):
        self.log.write(json.dumps({"t": stamp(), "action": action, **fields}) + "\n")

    def step(self, what, title, **fields):
        """One action on a document or its prompts, logged and kept for the summary."""
        entry = {"t": stamp(), "step": what, "window": title[:200], **fields}
        self.steps.append(entry)
        self.note("step", **{k: v for k, v in entry.items() if k != "t"})

    def alive(self):
        return time.time() < self.deadline and not STOP[0]

    def pause(self, low, high):
        end = min(self.deadline, time.time() + self.rng.uniform(low, high))
        while time.time() < end and not STOP[0]:
            time.sleep(0.2)

    def edit_read_only(self, wid, title):
        """A document LibreOffice opened read-only shows "This document is open in
        read-only mode" with an Edit Document button; a person clicks it to get at
        the content. Edit > Edit Mode (Ctrl+Shift+M) is that button. LibreOffice
        reloads the document for editing, so its macro prompt comes again."""
        if wid in self.edited or not (self.click_dialogs or self.enable_macros):
            return
        self.edited.add(wid)
        self.pause(1.0, 2.5)  # reading the infobar first
        self.raise_window(wid, title)
        self.kb.key(KEY["ctrl"], True)
        self.kb.key(KEY["shift"], True)
        self.kb.tap(KEY["m"])
        self.kb.key(KEY["shift"], False)
        self.kb.key(KEY["ctrl"], False)
        self.step("edit document", title, how="Edit Mode (Ctrl+Shift+M)")
        self.pause(2.0, 3.5)

    def env(self):
        return {
            "HOME": self.home,
            "USER": self.user,
            "LOGNAME": self.user,
            "DISPLAY": ":0",
            "XAUTHORITY": os.path.join(self.home, ".Xauthority"),
            "XDG_RUNTIME_DIR": f"/run/user/{self.uid}",
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{self.uid}/bus",
            "PATH": "/usr/local/bin:/usr/bin:/bin",
        }

    def x(self, *argv):
        """An X client (xdotool, wmctrl) as the persona, in its session."""
        proc = subprocess.run(
            ["setpriv", f"--reuid={self.uid}", f"--regid={self.uid}", "--init-groups", *argv],
            capture_output=True,
            text=True,
            timeout=15,
            env=self.env(),
        )
        return proc.stdout

    def windows(self):
        """(id, title) of every managed window (wmctrl -l)."""
        found = []
        for line in self.x("wmctrl", "-l").splitlines():
            parts = line.split(None, 3)
            if len(parts) == 4:
                found.append((parts[0], parts[3]))
        return found

    def geometry(self, wid):
        """The client area on screen (xwininfo's absolute corner: xdotool's
        position is off by the window manager's frame)."""
        info = {}
        for line in self.x("xwininfo", "-id", wid).splitlines():
            if ":" in line:
                key, _, value = line.strip().partition(":")
                info[key.strip()] = value.strip()
        try:
            return (
                int(info["Absolute upper-left X"]),
                int(info["Absolute upper-left Y"]),
                int(info["Width"]),
                int(info["Height"]),
            )
        except (KeyError, ValueError):
            return 0, 0, 0, 0

    def to_device(self, px, py):
        w, h = self.screen
        return int(px * ABS_MAX / max(1, w - 1)), int(py * ABS_MAX / max(1, h - 1))

    def point_at(self, px, py, click=False):
        self.ptr.move(*self.to_device(px, py), self.rng)
        if click:
            time.sleep(self.rng.uniform(0.1, 0.3))
            self.ptr.click()

    def raise_window(self, wid, title):
        self.x("wmctrl", "-i", "-a", wid)
        time.sleep(0.4)
        x, y, w, h = self.geometry(wid)
        if w and h:  # a click on the window's title area, as a person focusing it
            self.point_at(x + w // 2, max(y - 12, 2) if y > 20 else y + 8, click=False)
        return x, y, w, h

    def chord(self, mod, key):
        self.kb.key(KEY[mod], True)
        time.sleep(0.05)
        self.kb.tap(KEY[key])
        time.sleep(0.05)
        self.kb.key(KEY[mod], False)

    def handle_dialogs(self):
        for wid, title in self.windows():
            if title and title not in self.seen_titles:
                self.seen_titles.append(title)
                self.note("window", title=title)
            if not self.click_dialogs and not self.enable_macros:
                continue
            if self.re.search(APP_WINDOW, title):
                if "(read-only)" in title and " — LibreOffice " in title:
                    self.edit_read_only(wid, title)
                continue
            kind = next(
                (k for k, pattern in DIALOGS if self.re.search(pattern, title, self.re.I)), None
            )
            if kind is None or (wid, title) in self.handled:
                continue
            self.pause(0.8, 2.0)  # reading it first
            x, y, w, h = self.raise_window(wid, title)
            if kind == "macro":
                # LibreOffice's macro warning: [Help] [Disable Macros] [Enable Macros]
                # along the bottom; a person clicks the button. The mnemonic
                # (Alt+E / Alt+D) is the fallback while the window stays up.
                share, key, answer = (
                    (0.84, "e", "enable macros")
                    if self.enable_macros
                    else (0.5, "d", "disable macros")
                )
                how = "keyboard"
                if w and h:
                    self.point_at(x + int(w * share), y + h - 19, click=True)
                    how = "click"
                    time.sleep(1.2)
                if any(i == wid for i, _ in self.windows()):
                    self.raise_window(wid, title)
                    self.chord("alt", key)
                    how = "keyboard" if how == "keyboard" else "click, then keyboard"
                self.note("dialog", title=title, answer=answer, how=how, at=[x, y, w, h])
                self.step(answer, title, how=how)
            elif kind == "close":
                self.kb.tap(KEY["esc"])
                self.note("dialog", title=title, answer="closed")
            elif kind == "enable":
                self.kb.tap(KEY["enter"])
                self.step("enable content", title, how="default button")
            elif self.click_dialogs:
                self.kb.tap(KEY["enter"])
                self.note("dialog", title=title, answer="default button")
            self.handled.append((wid, title))
            self.pause(1.0, 2.0)

    def _downloads(self):
        folder = os.path.join(self.home, "Downloads")
        try:
            return [
                os.path.join(folder, n)
                for n in os.listdir(folder)
                if not n.endswith((".part", ".crdownload", ".tmp"))
            ]
        except OSError:
            return []

    def run_download(self, path):
        """What a double-click on a finished download does, under strace."""
        trace = os.path.join(os.path.realpath(self.out), "trace", "strace")
        base = [
            "strace",
            "-ff",
            "-tt",
            "-s",
            "256",
            "-o",
            trace,
            "--",
            "setpriv",
            f"--reuid={self.uid}",
            f"--regid={self.uid}",
            "--init-groups",
            "--no-new-privs",
        ]
        with open(path, "rb") as handle:
            head = handle.read(4)
        if path.lower().endswith(DOC_EXT):
            argv = ["xdg-open", path]
            how = "opened"
        elif head == b"\x7fELF" or head[:2] == b"#!":
            os.chmod(path, 0o700)  # the owner (the persona) may run it, as after "chmod u+x"
            argv = [path]
            how = "ran"
        else:
            argv = ["xdg-open", path]
            how = "opened"
        subprocess.Popen(
            base + argv,
            env=self.env(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=os.path.dirname(path),
            start_new_session=True,
        )
        self.opened.append({"path": path, "how": how})
        self.note("download", path=path, how=how)

    def check_downloads(self):
        for path in self._downloads():
            if path in self.downloads_seen:
                continue
            try:
                size1 = os.path.getsize(path)
                time.sleep(1.0)
                if os.path.getsize(path) != size1:
                    continue  # still being written
            except OSError:
                continue
            self.downloads_seen.add(path)
            if self.open_documents:
                self.pause(1.0, 3.0)
                self.run_download(path)

    def idle_step(self):
        w, h = self.screen
        choice = self.rng.random()
        if self.move_mouse and choice < 0.55:
            self.point_at(self.rng.randint(40, w - 40), self.rng.randint(60, h - 60))
            self.note("mouse", to=[self.ptr.x, self.ptr.y])
        elif self.scroll and choice < 0.8:
            notches = self.rng.choice([2, 3, 4, -2])
            self.ptr.wheel(notches)
            self.note("scroll", notches=notches)
        elif self.type_words and choice < 0.88:
            # A few keys into the focused window, then undone (ctrl+z), the way
            # a person starts a sentence and thinks better of it.
            word = self.rng.choice(["ok", "thanks", "see below", "draft"])
            for char in word:
                mapped = keys_for(char)
                if mapped:
                    self.kb.tap(mapped[0], shift=mapped[1])
                    time.sleep(self.rng.uniform(0.06, 0.2))
            self.pause(0.5, 1.5)
            for _ in word:
                self.kb.tap(KEY["z"], ctrl=True)
                time.sleep(0.05)
            self.note("type", text=word, undone=True)

    def run(self):
        out = self.x("xdotool", "getdisplaygeometry").split()
        if len(out) == 2 and all(v.isdigit() for v in out):
            self.screen = (int(out[0]), int(out[1]))
        self.note("start", user=self.user, screen=list(self.screen), desktop=True)
        self.pause(self.start_delay, self.start_delay + 0.5)
        while self.alive():
            self.handle_dialogs()
            self.check_downloads()
            self.idle_step()
            self.pause(*self.gap)
        self.note("stop")


def session_ready(user, seconds=90):
    """True once the user's X session (xfce4-session and the X socket) runs."""
    import pwd

    uid = pwd.getpwnam(user).pw_uid
    end = time.time() + seconds
    while time.time() < end and not STOP[0]:
        if (
            os.path.exists("/tmp/.X11-unix/X0")
            and sh("pgrep", "-u", str(uid), "-x", "xfce4-session").returncode == 0
        ):
            return True
        time.sleep(1)
    return False


def main_desktop(args):
    started = stamp()
    deadline = time.time() + max(5, args.seconds)
    summary = {
        "applied": False,
        "reason": "",
        "started_at": started,
        "user": args.user,
        "mode": "desktop",
    }
    automation = None
    if args.automation:
        try:
            with open(args.automation, encoding="utf-8") as handle:
                automation = json.load(handle)
        except (OSError, ValueError):
            automation = None
    summary["automation_profile"] = (automation or {}).get("id", "")

    def finish(**more):
        summary.update(more)
        summary["finished_at"] = stamp()
        with open(result_path(args.out, "interaction-summary.json"), "w") as handle:
            json.dump(summary, handle, indent=2)
        return 0

    if not session_ready(args.user):
        return finish(reason="the desktop session of the user did not come up")
    try:
        kb = Keyboard()
        ptr = Pointer()
    except OSError as error:
        return finish(reason=f"no virtual input devices: {error}")
    desk = None
    try:
        desk = Desktop(kb, ptr, args.out, random.Random(args.seed), deadline, args.user, automation)
        desk.run()
        return finish(
            applied=True,
            keys_sent=kb.count,
            clicks=ptr.clicks,
            windows_seen=desk.seen_titles[:100],
            steps=desk.steps[:50],
            dialogs_answered=[t for _, t in desk.handled][:50],
            downloads_opened=desk.opened[:20],
        )
    except Exception as error:  # a module fault must never stop the run
        return finish(
            reason=f"interaction stopped: {type(error).__name__}: {error}",
            keys_sent=kb.count,
            windows_seen=(desk.seen_titles[:100] if desk else []),
        )
    finally:
        kb.close()
        ptr.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--user", default="sandbox")
    parser.add_argument("--vt", type=int, default=3)
    parser.add_argument("--desktop", action="store_true")
    parser.add_argument("--automation", default="")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: STOP.__setitem__(0, True))
    if args.desktop:
        return main_desktop(args)
    started = stamp()
    deadline = time.time() + max(5, args.seconds)
    summary = {
        "applied": False,
        "reason": "",
        "started_at": started,
        "user": args.user,
        "vt": args.vt,
    }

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
        sh(
            "env",
            "TERM=linux",
            "openvt",
            "-c",
            str(args.vt),
            "-s",
            "--",
            "/bin/login",
            "-f",
            args.user,
        )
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
        return finish(
            applied=True,
            keys_sent=kb.count,
            commands=session.commands,
            lines_typed=len(session.commands),
        )
    except Exception as error:  # a module fault must never stop the run
        return finish(
            reason=f"interaction stopped: {type(error).__name__}: {error}", keys_sent=kb.count
        )
    finally:
        try:
            sh("chvt", "1")
        except Exception:
            pass
        kb.close()


if __name__ == "__main__":
    sys.exit(main())
