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
Stdlib only.
"""

import argparse
import json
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
        done = subprocess.run([recorder.VIRSH, "-c", recorder.LIBVIRT_URI, "domstate", domain],
                              capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0 and done.stdout.strip() == "running"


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
    args = parser.parse_args(argv)
    if not live_common.DOMAIN.match(args.domain) or not live_common.JOB_ID.match(args.job):
        parser.error("bad domain or job")
    if args.run_id and not live_common.RUN_ID.match(args.run_id):
        parser.error("bad run id")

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

    rec = recorder.Recorder(args.domain, Path(args.out), max_seconds=args.max_seconds, expires_at=args.expires_at,
                            job=args.job, run_id=args.run_id).start()
    published = False
    if args.run_id:
        try:
            live_common.publish_active(args.route, run_id=args.run_id, job=args.job, interactive=args.interactive == "1",
                                       vnc={"kind": "libvirt", "domain": args.domain},
                                       ends_by=time.time() + args.max_seconds)
            published = True
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"live publish failed: {exc}\n")
    try:
        while not stop.is_set() and domain_running(args.domain):
            stop.wait(2)
    finally:
        if published:
            live_common.clear_active(args.route, args.run_id)
        facts = rec.stop()
    print(json.dumps(facts))
    return 0 if facts.get("file") else 1


if __name__ == "__main__":
    sys.exit(main())
