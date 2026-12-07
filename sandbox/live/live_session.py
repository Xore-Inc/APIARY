#!/usr/bin/env python3
"""One run's live view and recording for a route whose guest someone else
starts (CAPE starts win11-cape itself) (#4220).

Waits until the libvirt domain is running, publishes the run to the live
bridge (when it has a Workbench run id), records the screen, and on SIGTERM or
when the domain stops: clears the live state, finishes the recording and prints
its facts as one JSON line. The CAPE worker starts it as a transient root unit
and stops it when the task is done.

    live_session.py --route cape --domain win11-cape --job JOB --out FILE.webm
                    --max-seconds S [--run-id ID] [--interactive 0|1]
                    [--expires-at RFC3339] [--wait-seconds 600]
                    [--feeds-json JSON] [--control-mode M --duration S
                     --idle-fallback S --actions FILE]

#4370: with `--feeds-json` the published state names the task's live sources
(CAPE's dump.pcap, its monitor logs and files.json, the Suricata pass's
eve.json, the action log) for the live feed; with `--control-mode` and a run
id, live_control.py runs beside it with a fixed end (CAPE keeps its own
analysis timer: no added time, no early stop) and writes the action log.
Stdlib only.
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live_common  # noqa: E402
import recorder  # noqa: E402


def domain_running(domain: str) -> bool:
    try:
        done = subprocess.run(
            [recorder.VIRSH, "-c", recorder.LIBVIRT_URI, "domstate", domain],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0 and done.stdout.strip() == "running"


def start_control(args):
    """live_control.py beside the session (#4370): who drives, the analyst's
    take/hand-back requests, the action log. Never raises."""
    script = Path(__file__).resolve().with_name("live_control.py")
    if not script.is_file():
        return None
    try:
        # The CAPE worker cannot write here (its unit is read-only); this root unit can.
        Path(args.actions).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        log = open(Path(args.actions).with_name("live-control.log"), "w")
        return subprocess.Popen(
            [
                sys.executable,
                "-I",
                str(script),
                "serve",
                "--route",
                args.route,
                "--run-id",
                args.run_id,
                "--domain",
                args.domain,
                "--control-mode",
                args.control_mode,
                "--duration",
                str(args.duration),
                "--extend-max",
                "0",
                "--idle-fallback",
                str(args.idle_fallback),
                "--boot-allowance",
                "0",
                "--actions",
                args.actions,
                "--fixed-end",
            ],
            stdout=subprocess.DEVNULL,
            stderr=log,
            close_fds=True,
        )
    except OSError as exc:
        sys.stderr.write(f"live control did not start: {exc}\n")
        return None


def stop_control(proc) -> None:
    try:
        proc.terminate()
        proc.wait(timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        try:
            os.kill(proc.pid, signal.SIGKILL)
        except OSError:
            pass


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--route", required=True, choices=live_common.ROUTES)
    parser.add_argument("--domain", required=True)
    parser.add_argument("--job", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--max-seconds", type=int, required=True)
    parser.add_argument("--run-id", default="")
    parser.add_argument("--interactive", default="0", choices=("0", "1"))
    parser.add_argument("--expires-at", default="")
    parser.add_argument("--wait-seconds", type=int, default=600)
    parser.add_argument("--feeds-json", default="")
    parser.add_argument("--control-mode", default="", choices=("", "automatic", "manual", "hybrid"))
    parser.add_argument("--duration", type=int, default=0)
    parser.add_argument("--idle-fallback", type=int, default=120)
    parser.add_argument("--actions", default="")
    args = parser.parse_args(argv)
    if not live_common.DOMAIN.match(args.domain) or not live_common.JOB_ID.match(args.job):
        parser.error("bad domain or job")
    if args.run_id and not live_common.RUN_ID.match(args.run_id):
        parser.error("bad run id")
    try:
        feeds = live_common.check_feeds(json.loads(args.feeds_json)) if args.feeds_json else {}
    except (ValueError, TypeError) as exc:
        parser.error(f"bad feeds: {exc}")
    if args.actions and (not args.actions.startswith("/") or ".." in args.actions.split("/")):
        parser.error("bad actions path")

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())

    deadline = time.monotonic() + args.wait_seconds
    while not stop.is_set() and not domain_running(args.domain):
        if time.monotonic() > deadline:
            print(json.dumps({"error": f"{args.domain} never started", "file": ""}))
            return 1
        stop.wait(2)
    if stop.is_set():
        print(json.dumps({"error": "stopped before the guest started", "file": ""}))
        return 1

    rec = recorder.Recorder(
        args.domain,
        Path(args.out),
        max_seconds=args.max_seconds,
        expires_at=args.expires_at,
        job=args.job,
        run_id=args.run_id,
    ).start()
    published = False
    control = None
    if args.run_id:
        facts_control = None
        if args.control_mode:
            facts_control = {
                "control_mode": args.control_mode,
                "started": int(time.time()),
                "duration": args.duration,
                "extend_max": 0,
                "idle_fallback": args.idle_fallback,
                "boot_allowance": 0,
            }
        try:
            live_common.publish_active(
                args.route,
                run_id=args.run_id,
                job=args.job,
                interactive=args.interactive == "1",
                vnc={"kind": "libvirt", "domain": args.domain},
                ends_by=time.time() + args.max_seconds,
                feeds=feeds or None,
                control=facts_control,
            )
            published = True
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"live publish failed: {exc}\n")
        control = start_control(args) if published and args.control_mode and args.actions else None
    try:
        while not stop.is_set() and domain_running(args.domain):
            stop.wait(2)
    finally:
        if control is not None:
            stop_control(control)
        if published:
            live_common.clear_active(args.route, args.run_id)
        facts = rec.stop()
    print(json.dumps(facts))
    return 0 if facts.get("file") else 1


if __name__ == "__main__":
    sys.exit(main())
