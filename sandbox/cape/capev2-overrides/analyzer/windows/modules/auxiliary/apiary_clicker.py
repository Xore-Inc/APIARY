# APIARY (#4182): answer dialogs and click like a hand in CAPE's guest.
#
# CAPE's human module answers dialogs with BM_CLICK and moves the mouse, but it
# never presses a mouse button with real input. It also scans for dialogs only
# every few seconds. Samples that check for a person notice both (pafish's
# mouse click, double click and dialog confirmation checks; the confirmation
# must come within 3 s with the cursor inside the dialog). APIARY's own Windows
# guests pass them with a watcher in guest-orchestrator.ps1, and this is the
# same watcher for the CAPE guest:
#   - every 200 ms it looks for a visible top-level window with an enabled
#     button whose text is one of LABELS, moves the cursor there in small steps
#     and presses the left button with real input (mouse_event). When another
#     window covers the button, it falls back to BM_CLICK;
#   - every 0.7-2.2 s it clicks where a click does nothing harmful: on the
#     desktop, or in the left part of the foreground window's title bar. Every
#     third such click is a double click.
#
# It holds still while the analyst drives the guest (apiary_hostkeys.PAUSED,
# set by the host's F13), and does nothing when the task runs without the human
# module (nohuman=1: nobody drives) or with apiary_clicker=0.
#
# Installed by sandbox/cape/install-host.sh and sandbox/install-run-targets.sh
# into CAPE's analyzer. conf/auxiliary.conf.d/61-apiary-clicker.conf enables it
# (apiary_clicker = yes).

import ctypes
import logging
import random
import sys
import time
from ctypes import wintypes
from threading import Event, Thread

from lib.common.abstracts import Auxiliary

log = logging.getLogger(__name__)

LABELS = (
    "ok",
    "yes",
    "run",
    "allow",
    "open",
    "next",
    "next >",
    "install",
    "i agree",
    "i accept",
    "accept",
    "continue",
    "finish",
    "enable content",
    "enable editing",
)
INTERVAL = 0.2
GA_ROOT = 2
BM_CLICK = 0x00F5
MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP = 0x0002, 0x0004
DESKTOP_CLASSES = ("Progman", "WorkerW")
HOSTKEYS = "modules.auxiliary.apiary_hostkeys"
DPI_PER_MONITOR_V2 = -4
HWND_TOPMOST = -1
SWP_NOSIZE, SWP_NOMOVE = 0x0001, 0x0002
WM_NULL, SMTO_ABORTIFHUNG = 0x0000, 0x0002


def label_of(text: str) -> str:
    """A button's text as compared with LABELS: no accelerator, trimmed, lower case."""
    return text.replace("&", "").strip().lower()


def wanted(text: str) -> bool:
    return label_of(text) in LABELS


def path(start, end, steps, jitter):
    """The cursor's way from start to end in `steps` small steps (never a jump)."""
    (x0, y0), (x1, y1) = start, end
    out = []
    for i in range(1, steps + 1):
        out.append(
            (
                x0 + (x1 - x0) * i // steps + jitter(-2, 2),
                y0 + (y1 - y0) * i // steps + jitter(-2, 2),
            )
        )
    out[-1] = (x1, y1)
    return out


def analyst_drives() -> bool:
    hostkeys = sys.modules.get(HOSTKEYS)
    paused = getattr(hostkeys, "PAUSED", None)
    return bool(paused is not None and paused.is_set())


class RECT(ctypes.Structure):
    _fields_ = [
        ("L", ctypes.c_long),
        ("T", ctypes.c_long),
        ("R", ctypes.c_long),
        ("B", ctypes.c_long),
    ]


class ApiaryClicker(Auxiliary, Thread):
    """Answers dialogs and clicks with real mouse input (#4182)."""

    start_priority = 90  # after apiary_hostkeys (100), so a manual task starts paused

    def __init__(self, options=None, config=None):
        Auxiliary.__init__(self, options, config)
        Thread.__init__(self)
        self.daemon = True
        options = options or {}
        off = str(options.get("apiary_clicker", "1")).strip().lower() in ("0", "no", "off", "false")
        self.enabled = not off and not options.get("nohuman")
        self.stopping = Event()
        self.done = set()
        self.dialogs = 0
        self.idle_clicks = 0
        self.quiet_until = 0.0

    # --- Win32 ---------------------------------------------------------------
    def _bind(self):
        u = ctypes.WinDLL("user32", use_last_error=True)
        self.enum_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        u.EnumWindows.argtypes = [self.enum_proc, wintypes.LPARAM]
        u.EnumChildWindows.argtypes = [wintypes.HWND, self.enum_proc, wintypes.LPARAM]
        for name in ("IsWindow", "IsWindowVisible", "IsWindowEnabled", "SetForegroundWindow"):
            getattr(u, name).argtypes = [wintypes.HWND]
        u.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        u.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        u.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(RECT)]
        u.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
        u.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
        u.WindowFromPoint.argtypes = [wintypes.POINT]
        u.WindowFromPoint.restype = wintypes.HWND
        u.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
        u.GetAncestor.restype = wintypes.HWND
        u.GetForegroundWindow.restype = wintypes.HWND
        u.SetWindowPos.argtypes = [
            wintypes.HWND,
            ctypes.c_ssize_t,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.UINT,
        ]
        u.BringWindowToTop.argtypes = [wintypes.HWND]
        u.mouse_event.argtypes = [wintypes.DWORD] * 4 + [ctypes.c_size_t]
        u.SendMessageTimeoutW.argtypes = [
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
            wintypes.UINT,
            wintypes.UINT,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.u = u
        # Window rects and the cursor in the same (physical) pixels: a DPI-unaware
        # thread gets scaled rects on a scaled display, and its click misses the
        # button (seen live: every dialog "covered"). Only this thread.
        try:
            u.SetThreadDpiAwarenessContext.argtypes = [ctypes.c_ssize_t]
            u.SetThreadDpiAwarenessContext.restype = ctypes.c_ssize_t
            u.SetThreadDpiAwarenessContext(DPI_PER_MONITOR_V2)
        except AttributeError:
            pass

    def _text(self, hwnd) -> str:
        buf = ctypes.create_unicode_buffer(256)
        self.u.GetWindowTextW(hwnd, buf, 256)
        return buf.value

    def _class(self, hwnd) -> str:
        buf = ctypes.create_unicode_buffer(128)
        self.u.GetClassNameW(hwnd, buf, 128)
        return buf.value

    def _cursor(self):
        p = wintypes.POINT()
        self.u.GetCursorPos(ctypes.byref(p))
        return p.x, p.y

    def _shown(self, hwnd) -> bool:
        return bool(self.u.IsWindow(hwnd) and self.u.IsWindowVisible(hwnd))

    def _root_at(self, x, y):
        return self.u.GetAncestor(self.u.WindowFromPoint(wintypes.POINT(x, y)), GA_ROOT)

    def _move(self, x, y, pause=(0.012, 0.035)):
        start = self._cursor()
        steps = max(6 + random.randint(0, 4), (abs(x - start[0]) + abs(y - start[1])) // 120)
        for px, py in path(start, (x, y), steps, random.randint):
            self.u.SetCursorPos(px, py)
            time.sleep(random.uniform(*pause))

    def _press(self, double=False):
        self.u.mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0)
        time.sleep(random.uniform(0.045, 0.11))
        self.u.mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0)
        if double:
            time.sleep(random.uniform(0.07, 0.15))
            self.u.mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0)
            time.sleep(random.uniform(0.045, 0.095))
            self.u.mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0)

    # --- dialogs ---------------------------------------------------------------
    def _find_button(self):
        found = []

        def child(hwnd, _):
            if (
                hwnd in self.done
                or not self.u.IsWindowVisible(hwnd)
                or not self.u.IsWindowEnabled(hwnd)
            ):
                return True
            if "button" not in self._class(hwnd).lower() or not wanted(self._text(hwnd)):
                return True
            found.append(hwnd)
            return False

        def top(hwnd, _):
            if not self.u.IsWindowVisible(hwnd) or not self._text(hwnd):
                return True
            self.u.EnumChildWindows(hwnd, self.enum_proc(child), 0)
            if found:
                found.append(hwnd)
                return False
            return True

        self.u.EnumWindows(self.enum_proc(top), 0)
        return (found[0], found[1]) if len(found) == 2 else (None, None)

    def _answer(self, button, window):
        self.done.add(button)
        what = f'"{label_of(self._text(button))}" in "{self._text(window)[:80]}"'
        self.u.SetForegroundWindow(window)
        r = RECT()
        if not self.u.GetWindowRect(button, ctypes.byref(r)):
            return
        x = (r.L + r.R) // 2 + random.randint(-3, 3)
        y = (r.T + r.B) // 2 + random.randint(-2, 2)
        self._move(x, y)
        time.sleep(random.uniform(0.06, 0.14))
        hit = self.u.WindowFromPoint(wintypes.POINT(x, y))
        if hit != button and self.u.GetAncestor(hit, GA_ROOT) != window:
            # Another window is on top (a browser the analysis opened, say): raise
            # the dialog above it and look again before falling back to BM_CLICK.
            self.u.SetWindowPos(window, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE)
            self.u.BringWindowToTop(window)
            time.sleep(random.uniform(0.05, 0.1))
            hit = self.u.WindowFromPoint(wintypes.POINT(x, y))
        self.dialogs += 1
        self.quiet_until = time.monotonic() + 12.0  # no idle click moves the cursor off the button
        if hit == button or self.u.GetAncestor(hit, GA_ROOT) == window:
            # A dialog whose thread is still busy as it opens (the monitor works in
            # the process then, seen live for up to ~7 s) drops clicks: press only
            # while it answers messages, and again while the button is still there.
            started = time.monotonic()
            presses = 0
            while time.monotonic() - started < 10 and self._shown(button):
                result = ctypes.c_size_t()
                responsive = self.u.SendMessageTimeoutW(
                    window, WM_NULL, 0, 0, SMTO_ABORTIFHUNG, 300, ctypes.byref(result)
                )
                if not responsive:
                    time.sleep(0.2)
                    continue
                if self._root_at(*self._cursor()) != window:
                    self._move(x, y)
                self._press()
                presses += 1
                time.sleep(0.5)
            log.info(
                "apiary: clicked %s with the mouse (%d press(es), %s after %.1f s)",
                what,
                presses,
                "closed" if not self._shown(button) else "still open",
                time.monotonic() - started,
            )
        else:
            result = ctypes.c_size_t()
            self.u.SendMessageTimeoutW(button, BM_CLICK, 0, 0, 0x0002, 2000, ctypes.byref(result))
            cursor = self._cursor()
            log.info(
                'apiary: %s is covered (by "%s" at %d,%d; button %d,%d-%d,%d, cursor %d,%d); pressed it with BM_CLICK',
                what,
                self._class(hit) if hit else "",
                x,
                y,
                r.L,
                r.T,
                r.R,
                r.B,
                *cursor,
            )

    # --- idle clicks -------------------------------------------------------------
    def _idle_click(self, double):
        x, y = self._cursor()
        root = self._root_at(x, y)
        if not root or self._class(root) not in DESKTOP_CLASSES:
            fg = self.u.GetForegroundWindow()
            r = RECT()
            if not fg or not self.u.GetWindowRect(fg, ctypes.byref(r)) or r.R - r.L < 200:
                return
            x = r.L + (r.R - r.L) // 4 + random.randint(-20, 20)
            y = max(r.T, 0) + 10 + random.randint(0, 3)
            if self._root_at(x, y) != fg:
                return
            self._move(x, y, (0.012, 0.03))
            time.sleep(random.uniform(0.04, 0.09))
        self._press(double)
        self.idle_clicks += 1

    def run(self):
        if not self.enabled:
            return True
        try:
            self._bind()
        except Exception as exc:
            log.warning("apiary: the clicker could not start: %s", exc)
            return False
        log.info("apiary: clicker running (dialogs every %d ms, idle clicks)", int(INTERVAL * 1000))
        next_idle = time.monotonic() + random.uniform(0.6, 1.8)
        count = 0
        while not self.stopping.wait(INTERVAL):
            if analyst_drives():
                continue
            try:
                if time.monotonic() >= max(next_idle, self.quiet_until):
                    next_idle = time.monotonic() + random.uniform(0.7, 2.2)
                    count += 1
                    self._idle_click(count % 3 == 0)
                button, window = self._find_button()
                if button:
                    self._answer(button, window)
            except Exception as exc:  # one bad window must not end the clicker
                log.debug("apiary: clicker pass failed: %s", exc)
        return True

    def stop(self):
        self.stopping.set()
        if self.enabled:
            log.info(
                "apiary: clicker stopped (%d dialogs answered, %d idle clicks)",
                self.dialogs,
                self.idle_clicks,
            )
