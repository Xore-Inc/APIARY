# APIARY (#4370): hand a CAPE guest between the analyst and CAPE's human module.
#
# CAPE's human module (modules/auxiliary/human.py) moves the mouse, clicks and
# answers dialogs for the whole analysis; it has no way to be paused. APIARY's
# manual and hybrid control modes need that: while the analyst drives the guest
# through the live view, the automation must hold still, and it must carry on
# when the analyst hands control back (or goes idle).
#
# The host says who drives the way it does for APIARY's own Windows and Linux
# guests (sandbox/live/live_control.py): with key presses the analyst can never
# send, because the live bridge drops them, sent by `virsh send-key`:
#   F13  the analyst has control: CAPE's human module pauses
#   F14  the automation drives again
# They are read with a low-level keyboard hook, and keys injected by software
# (LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED) are ignored, so a sample's SendInput
# cannot fake them. The three keys are swallowed, so nothing else sees them.
#
# The pause wraps the human module's own actions (moving the mouse, clicking,
# the window and document passes) so that each one waits while the analyst has
# control; the human module itself is not modified. This module does nothing
# unless the task options carry apiary_control=manual|hybrid (cape-worker.py
# sets it): no hook is installed in any other analysis. manual starts paused.
#
# Installed by sandbox/cape/install-host.sh and sandbox/install-run-targets.sh
# into CAPE's analyzer, which uploads it into the guest with every analysis;
# conf/auxiliary.conf.d/50-apiary.conf enables it (apiary_hostkeys = yes).

import ctypes
import logging
import threading
import time
from ctypes import wintypes
from threading import Thread

from lib.common.abstracts import Auxiliary

log = logging.getLogger(__name__)

VK_F13, VK_F14, VK_F15 = 0x7C, 0x7D, 0x7E
# QEMU's keyboard sends F13..F15 as set-1 scan codes 0x64..0x66 or 0x5D..0x5F depending on the
# device, and Windows does not always map those to VK_F13..VK_F15 (seen live on win11-cape: the
# keys arrived with another virtual key). Matched by scan code too, as the Windows sandbox's
# orchestrator does (windows/orchestrate/guest-orchestrator.ps1).
HOST_KEYS = {
    "pause": (VK_F13, (0x64, 0x5D)),
    "resume": (VK_F14, (0x65, 0x5E)),
    "stop": (VK_F15, (0x66, 0x5F)),
}


def host_key(vk: int, scan: int) -> str:
    """'pause', 'resume', 'stop' or '' for one key down."""
    for name, (code, scans) in HOST_KEYS.items():
        if vk == code or scan in scans:
            return name
    return ""


WH_KEYBOARD_LL = 13
WM_KEYDOWN, WM_SYSKEYDOWN, WM_QUIT = 0x0100, 0x0104, 0x0012
LLKHF_LOWER_IL_INJECTED, LLKHF_INJECTED = 0x02, 0x10
LRESULT = ctypes.c_ssize_t

PAUSED = threading.Event()
STOPPING = threading.Event()
# The human module's actions that wait while the analyst has control.
GATED = (
    "move_mouse_realistically",
    "click_mouse",
    "move_mouse_random",
    "realistic_human_cursor_movement",
    "handle_window_interaction",
    "get_document_window_click_around",
    "get_document_window",
)


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("vkCode", wintypes.DWORD),
        ("scanCode", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)


def _gate(fn):
    def gated(*args, **kwargs):
        while PAUSED.is_set() and not STOPPING.is_set():
            time.sleep(0.25)
        return fn(*args, **kwargs)

    gated.__wrapped__ = fn
    return gated


def gate_human_module():
    """Wraps the human module's actions; returns how many were wrapped."""
    from modules.auxiliary import human

    count = 0
    for name in GATED:
        fn = getattr(human, name, None)
        if callable(fn) and not hasattr(fn, "__wrapped__"):
            setattr(human, name, _gate(fn))
            count += 1
    return count


class ApiaryHostKeys(Auxiliary, Thread):
    """Pauses and resumes CAPE's human module on the host's F13/F14."""

    start_priority = 100  # before the human module starts
    stop_priority = 100  # first to stop, so a paused human module is released

    def __init__(self, options=None, config=None):
        Auxiliary.__init__(self, options, config)
        Thread.__init__(self)
        self.daemon = True
        self.mode = str((options or {}).get("apiary_control", "")).strip().lower()
        self.enabled = self.mode in ("manual", "hybrid") and bool(
            getattr(config, "human_windows", False)
        )
        self.thread_id = 0
        self._proc = None
        self.user32 = None
        if not self.enabled:
            return
        try:
            wrapped = gate_human_module()
        except Exception as exc:  # the analysis goes on with an uncontrollable human module
            log.warning(
                "apiary: could not wrap the human module (%s); the host cannot pause it", exc
            )
            self.enabled = False
            return
        if self.mode == "manual":
            PAUSED.set()
        log.info(
            "apiary: control mode %s, %d human-module actions gated, %s",
            self.mode,
            wrapped,
            "paused until the host hands control to the automation (F14)"
            if PAUSED.is_set()
            else "running until the host pauses it (F13)",
        )

    def _on_key(self, code, wparam, lparam):
        try:
            if code == 0 and wparam in (WM_KEYDOWN, WM_SYSKEYDOWN):
                info = KBDLLHOOKSTRUCT.from_address(lparam)
                which = host_key(info.vkCode, info.scanCode)
                if which:
                    if info.flags & (LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED):
                        log.info("apiary: ignored an injected %s key (not from the host)", which)
                    elif which == "pause" and not PAUSED.is_set():
                        PAUSED.set()
                        log.info(
                            "apiary: the analyst has control; the human module is paused (F13)"
                        )
                    elif which == "resume" and PAUSED.is_set():
                        PAUSED.clear()
                        log.info(
                            "apiary: the automation drives again; the human module resumes (F14)"
                        )
                    return 1
        except Exception as exc:
            log.warning("apiary: key hook error: %s", exc)
        return self.user32.CallNextHookEx(None, code, wparam, lparam)

    def run(self):
        if not self.enabled:
            return True
        try:
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            user32.SetWindowsHookExW.argtypes = [
                ctypes.c_int,
                HOOKPROC,
                wintypes.HINSTANCE,
                wintypes.DWORD,
            ]
            user32.SetWindowsHookExW.restype = wintypes.HHOOK
            user32.CallNextHookEx.argtypes = [
                wintypes.HHOOK,
                ctypes.c_int,
                wintypes.WPARAM,
                wintypes.LPARAM,
            ]
            user32.CallNextHookEx.restype = LRESULT
            user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
            user32.GetMessageW.argtypes = [
                ctypes.POINTER(wintypes.MSG),
                wintypes.HWND,
                wintypes.UINT,
                wintypes.UINT,
            ]
            user32.GetMessageW.restype = wintypes.BOOL
            user32.PostThreadMessageW.argtypes = [
                wintypes.DWORD,
                wintypes.UINT,
                wintypes.WPARAM,
                wintypes.LPARAM,
            ]
            kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
            kernel32.GetModuleHandleW.restype = wintypes.HMODULE
            self.user32 = user32
            self._proc = HOOKPROC(self._on_key)
            hook = user32.SetWindowsHookExW(
                WH_KEYBOARD_LL, self._proc, kernel32.GetModuleHandleW(None), 0
            )
            if not hook:
                log.warning(
                    "apiary: the keyboard hook could not be installed (error %d); the host cannot pause the human module",
                    ctypes.get_last_error(),
                )
                PAUSED.clear()
                return False
            self.thread_id = kernel32.GetCurrentThreadId()
            log.info("apiary: keyboard hook installed (thread %d)", self.thread_id)
            msg = wintypes.MSG()
            got = 1
            while not STOPPING.is_set():
                got = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
                if got <= 0:
                    break
            log.info(
                "apiary: keyboard hook loop ended (%s)",
                "stopping"
                if STOPPING.is_set()
                else f"GetMessageW returned {got}, error {ctypes.get_last_error()}",
            )
            user32.UnhookWindowsHookEx(hook)
        except Exception as exc:
            log.warning("apiary: host key thread failed: %s", exc)
            PAUSED.clear()
            return False
        return True

    def stop(self):
        STOPPING.set()
        PAUSED.clear()
        if self.thread_id and self.user32 is not None:
            self.user32.PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0)
