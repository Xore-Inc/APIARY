#!/usr/bin/env python3
"""The runner side of a live run's control (#4338): who drives the guest, when
the session ends, Add time and Stop.

A runner starts this next to its guest for every run with live video:

    live_control.py serve --route R --run-id ID --domain D --control-mode M
        --duration S --extend-max S --idle-fallback S --boot-allowance S
        [--reboot-allowance S] --actions FILE

It is the only writer of the route's control state
(/run/apiary-live/control/<route>.state.json, root 0600) and of the run's
action log (FILE, JSON lines, exported with the result for the report). The
live bridge only appends the analyst's requests (take control, hand back, add
time, stop) to <route>.requests.jsonl, after checking a single-use control
token the backend minted for the run's owner or an admin, and touches
<route>.input whenever it forwards analyst input.

Control modes (run option control_mode):
  manual     the analyst drives from the start; after idle_fallback seconds
             without analyst input the guest's automation takes over;
  hybrid     the automation drives; the analyst can take control and hand it
             back (an idle analyst also falls back after idle_fallback);
  automatic  the automation drives and nothing is controllable; the session
             end here is only an estimate (the guest keeps its own duration).

With --fixed-end (#4370, CAPE) the guest's own scheduler owns the session
end: CAPE runs the analysis for its task timeout, so Add time and Stop are
refused with that reason, and at the end nothing is sent (no F15). Take and
hand back work as above: CAPE's human module is paused and resumed by the
APIARY auxiliary module in CAPE's analyzer (apiary_hostkeys.py), which reads
the same F13/F14 from the keyboard.

In manual and hybrid runs the session end is this host's: the guest observes
up to its cap (duration + extend_max) and stops when told. The guest is told
through key presses the analyst can never send (the bridge drops them):

  F13  the analyst has control: the guest's automation pauses
  F14  the automation drives again
  F15  stop: the guest ends its observation, collects, and shuts down

The Windows guest's orchestrator counts these with a low-level keyboard hook
and ignores injected keys (a sample's SendInput cannot fake them); the Linux
guest's monitor reads them from the PS/2 keyboard's evdev device. Nothing
here reads anything from the guest. Stdlib only. Run as root.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live_common  # noqa: E402

VIRSH = os.environ.get("VIRSH_PATH", "/usr/bin/virsh")
LIBVIRT_URI = os.environ.get("LIBVIRT_URI", "qemu:///system")
CONTROL_MODES = ("manual", "hybrid", "automatic")
KEY_PAUSE, KEY_RESUME, KEY_STOP = "KEY_F13", "KEY_F14", "KEY_F15"
STOP_RESEND_SECONDS = 60
STOP_RESENDS = 3
TICK = 0.5
MAX_REQUEST_BYTES = 64 * 1024


def send_key(domain: str, key: str) -> bool:
    try:
        subprocess.run(
            [VIRSH, "-c", LIBVIRT_URI, "send-key", domain, "--codeset", "linux", key],
            capture_output=True,
            timeout=15,
            check=True,
        )
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return False


def domain_running(domain: str) -> bool:
    try:
        out = subprocess.run(
            [VIRSH, "-c", LIBVIRT_URI, "domstate", domain],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (subprocess.TimeoutExpired, OSError):
        return True  # unknown: keep the session; the runner ends us when it is done
    return out.returncode == 0 and out.stdout.strip() in ("running", "paused", "in shutdown")


class Control:
    """The control state machine; `now` and the key sender are injectable for tests."""

    def __init__(
        self,
        *,
        route: str,
        run_id: str,
        domain: str,
        control_mode: str,
        duration: int,
        extend_max: int,
        idle_fallback: int,
        boot_allowance: int,
        actions: Path,
        reboot_allowance: int = 0,
        now: float,
        sender=send_key,
        directory: Path | None = None,
        fixed_end: bool = False,
    ):
        if control_mode not in CONTROL_MODES:
            raise ValueError(f"unknown control mode {control_mode}")
        self.route, self.run_id, self.domain = route, run_id, domain
        self.control_mode = control_mode
        self.controllable = control_mode in ("manual", "hybrid")
        self.fixed_end = bool(fixed_end)
        if self.fixed_end:
            extend_max = 0
        self.idle_fallback = max(15, int(idle_fallback))
        self.started = now
        # #4431: an automation profile that reboots the guest costs a shutdown,
        # a boot and a logon; the runner observes that much longer, so the
        # session ends that much later and the workspace says why.
        self.reboot_allowance = max(0, int(reboot_allowance))
        self.ends_by = now + boot_allowance + self.reboot_allowance + duration
        self.cap_ends_by = self.ends_by + (max(0, extend_max) if self.controllable else 0)
        self.mode = "analyst" if control_mode == "manual" else "automation"
        self.mode_since = now
        self.stopping = False
        self.stop_sent_at = 0.0
        self.stop_resends = 0
        self.ended = False
        self.actions = actions
        self.sender = sender
        self.directory = directory
        self.offset = 0
        self.seq = 0
        requests = live_common.control_path(route, "requests.jsonl", directory)
        # Requests of an earlier run on this route are not ours.
        try:
            requests.unlink()
        except FileNotFoundError:
            pass
        session = {
            "control_mode": control_mode,
            "duration": duration,
            "extend_max": extend_max if self.controllable else 0,
            "idle_fallback": self.idle_fallback if self.controllable else 0,
            "drives": self.mode,
        }
        if self.fixed_end:
            session["fixed_end"] = True
        self.action("system", "session", session, now)
        self.write(now)

    # --- outputs ---------------------------------------------------------------------

    def state(self, now: float) -> dict:
        return {
            "version": 1,
            "route": self.route,
            "run_id": self.run_id,
            "control_mode": self.control_mode,
            "controllable": self.controllable,
            "mode": self.mode,
            "mode_since": int(self.mode_since),
            "started": int(self.started),
            "ends_by": int(self.ends_by),
            "cap_ends_by": int(self.cap_ends_by),
            "reboot_allowance": self.reboot_allowance,
            "idle_fallback": self.idle_fallback if self.controllable else 0,
            "stopping": self.stopping,
            "ended": self.ended,
            "updated_at": int(now),
            "actions": self.seq,
            "fixed_end": self.fixed_end,
        }

    def write(self, now: float) -> None:
        live_common.write_json_atomic(
            live_common.control_path(self.route, "state.json", self.directory), self.state(now)
        )

    def action(self, actor: str, action: str, detail: dict, now: float) -> None:
        self.seq += 1
        entry = {
            "seq": self.seq,
            "t": round(now, 3),
            "actor": actor,
            "action": action,
            "detail": detail,
            "by": "analyst" if actor not in ("system", "automation") else actor,
        }
        try:
            self.actions.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.actions, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as handle:
                handle.write(json.dumps(entry, sort_keys=True) + "\n")
        except OSError as exc:
            sys.stderr.write(f"live-control: action log write failed: {exc}\n")

    # --- inputs ----------------------------------------------------------------------

    def last_input(self) -> float:
        try:
            return live_common.control_path(self.route, "input", self.directory).stat().st_mtime
        except OSError:
            return 0.0

    def new_requests(self) -> list[dict]:
        path = live_common.control_path(self.route, "requests.jsonl", self.directory)
        try:
            with path.open("rb") as handle:
                handle.seek(self.offset)
                data = handle.read(MAX_REQUEST_BYTES)
        except OSError:
            return []
        end = data.rfind(b"\n")
        if end < 0:
            return []
        self.offset += end + 1
        out = []
        for line in data[:end].splitlines():
            try:
                request = json.loads(line)
            except ValueError:
                continue
            if isinstance(request, dict) and request.get("run_id") == self.run_id:
                out.append(request)
        return out

    # --- the machine -----------------------------------------------------------------

    def stop(self, actor: str, why: str, now: float) -> None:
        if self.stopping:
            return
        self.stopping = True
        self.stop_sent_at = now
        sent = self.sender(self.domain, KEY_STOP)
        self.action(actor, "stop", {"reason": why, "signal_sent": sent}, now)

    def apply(self, request: dict, now: float) -> None:
        actor = str(request.get("actor", ""))[:128] or "unknown"
        what = request.get("action")
        if not self.controllable:
            self.action(
                actor,
                "refused",
                {"request": what, "reason": "this run is not controllable (automatic mode)"},
                now,
            )
            return
        if self.stopping and what != "stop":
            self.action(actor, "refused", {"request": what, "reason": "the run is stopping"}, now)
            return
        if self.fixed_end and what in ("extend", "stop"):
            self.action(
                actor,
                "refused",
                {
                    "request": what,
                    "reason": "the sandbox keeps its own analysis timer (CAPE): no added time and no early stop",
                },
                now,
            )
            return
        if what == "extend":
            seconds = int(request.get("seconds") or 0)
            before = self.ends_by
            self.ends_by = min(self.cap_ends_by, self.ends_by + max(0, seconds))
            if self.ends_by == before:
                self.action(
                    actor,
                    "refused",
                    {"request": "extend", "reason": "the time cap is reached"},
                    now,
                )
            else:
                self.action(
                    actor,
                    "extend",
                    {
                        "seconds": int(self.ends_by - before),
                        "ends_by": int(self.ends_by),
                        "cap_ends_by": int(self.cap_ends_by),
                    },
                    now,
                )
        elif what == "stop":
            self.stop(actor, "stopped by the analyst", now)
        elif what == "take":
            if self.mode != "analyst":
                sent = self.sender(self.domain, KEY_PAUSE)
                self.mode, self.mode_since = "analyst", now
                self.action(actor, "take-control", {"signal_sent": sent}, now)
        elif what == "release":
            if self.mode == "analyst":
                sent = self.sender(self.domain, KEY_RESUME)
                self.mode, self.mode_since = "automation", now
                self.action(actor, "hand-back", {"signal_sent": sent}, now)

    def tick(self, now: float) -> None:
        for request in self.new_requests():
            self.apply(request, now)
        if self.controllable and not self.stopping:
            if (
                self.mode == "analyst"
                and now - max(self.last_input(), self.mode_since) >= self.idle_fallback
            ):
                sent = self.sender(self.domain, KEY_RESUME)
                self.mode, self.mode_since = "automation", now
                self.action(
                    "system",
                    "idle-fallback",
                    {"idle_seconds": self.idle_fallback, "signal_sent": sent},
                    now,
                )
            if now >= self.ends_by and not self.fixed_end:
                self.stop("system", "time up", now)
        elif (
            self.stopping
            and self.stop_resends < STOP_RESENDS
            and now - self.stop_sent_at >= STOP_RESEND_SECONDS
        ):
            # A guest that missed the key (still booting its hook) gets it again.
            self.stop_resends += 1
            self.stop_sent_at = now
            self.sender(self.domain, KEY_STOP)
        self.write(now)

    def finish(self, now: float, why: str) -> None:
        self.ended = True
        self.action("system", "session-end", {"reason": why}, now)
        self.write(now)


def serve(args) -> int:
    ctl = Control(
        route=args.route,
        run_id=args.run_id,
        domain=args.domain,
        control_mode=args.control_mode,
        duration=args.duration,
        extend_max=args.extend_max,
        idle_fallback=args.idle_fallback,
        boot_allowance=args.boot_allowance,
        reboot_allowance=args.reboot_allowance,
        actions=Path(args.actions),
        now=time.time(),
        fixed_end=args.fixed_end,
    )
    done = {"why": ""}

    def on_term(_sig, _frame):
        done["why"] = "runner ended the session"

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    last_check = 0.0
    while not done["why"]:
        now = time.time()
        ctl.tick(now)
        if now - last_check >= 2:
            last_check = now
            if not domain_running(args.domain):
                done["why"] = "guest stopped"
                break
        if now > ctl.cap_ends_by + 3600:
            done["why"] = "session limit"
            break
        time.sleep(TICK)
    ctl.finish(time.time(), done["why"])
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--route", required=True, choices=live_common.ROUTES)
    s.add_argument("--run-id", required=True)
    s.add_argument("--domain", required=True)
    s.add_argument("--control-mode", required=True, choices=CONTROL_MODES)
    s.add_argument("--duration", type=int, required=True)
    s.add_argument("--extend-max", type=int, default=0)
    s.add_argument("--idle-fallback", type=int, default=120)
    s.add_argument("--boot-allowance", type=int, default=0)
    s.add_argument("--reboot-allowance", type=int, default=0)
    s.add_argument("--actions", required=True)
    s.add_argument(
        "--fixed-end",
        action="store_true",
        help="the guest's scheduler owns the end (CAPE): no extend, no stop",
    )
    args = parser.parse_args(argv)
    if not live_common.RUN_ID.match(args.run_id) or not live_common.DOMAIN.match(args.domain):
        parser.error("bad run id or domain")
    if not args.actions.startswith("/") or ".." in args.actions.split("/"):
        parser.error("bad actions path")
    return serve(args)


if __name__ == "__main__":
    raise SystemExit(main())
