#!/usr/bin/env python3
"""Host-side readiness probe for the Payload Workbench analyzer catalog (#4031).

The dashboard backend runs in a container and cannot see systemd or libvirt.
This runs on the host every minute (analyzer-readiness.timer) and writes one
JSON report to the dashboard state volume. The backend reads it and marks a
route ready only when this report says so.

What it checks, per route. Everything here is read-only: systemctl show,
virsh domstate, and a read of the Ghidra defaults file. It never starts a unit,
a VM, or a runner, and it never prints a config value.

  linux-sandbox    linux-runner.service and honeypot-sandbox-worker.path active
  windows-sandbox  VM win11-cape running, and a Windows runner unit installed
  windows-ghosts   VM win11-ghosts running, and a GHOSTS runner unit installed
  revdeck          REVDECK_API_BASE non-empty in the Ghidra worker defaults file
  cape             honeypot-cape-worker.path active and VM win11-cape running

No Windows or GHOSTS runner unit exists on this host, so those two routes are
not ready until one is installed and named in RUNNER_UNITS below. A route with
no runner unit is reported as not ready, which is the truth, not a gap to hide.

Usage: analyzer-readiness-probe.py [--out PATH] [--defaults PATH] [--print]
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

DEFAULT_OUT = "/var/lib/docker/volumes/dashboard-state/_data/analyzer-readiness.json"
DEFAULT_DEFAULTS = "/etc/default/honeypot-ghidra"

# The dashboard backend runs as nobody (uid/gid 65534) and reads the report, so
# the report is owned by that user and readable by its group only. The report
# holds route states and reasons, no secrets.
REPORT_OWNER_UID = 65534
REPORT_OWNER_GID = 65534
REPORT_MODE = 0o640

# Runner units that must all be active for a route to count as having a runner.
# An empty list means no runner is installed for that route on this host.
RUNNER_UNITS = {
    "linux-sandbox": ["linux-runner.service", "honeypot-sandbox-worker.path"],
    "windows-sandbox": [],
    "windows-ghosts": [],
    "cape": ["honeypot-cape-worker.path"],
}

# Guest VM each route needs running.
VMS = {
    "windows-sandbox": "win11-cape",
    "windows-ghosts": "win11-ghosts",
    "cape": "win11-cape",
}


def _run(argv):
    """Run a read-only command and return (exit_code, stdout). Never raises."""
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=15, check=False)
        return done.returncode, done.stdout.strip()
    except (OSError, subprocess.TimeoutExpired) as error:
        return 1, str(error)


def unit_state(unit):
    """('active' | 'inactive' | 'not-installed' | 'unknown', detail)."""
    code, load = _run(["systemctl", "show", "-p", "LoadState", "--value", unit])
    if code != 0 or not load:
        return "unknown", "systemctl could not be queried"
    if load == "not-found":
        return "not-installed", "not installed"
    _, active = _run(["systemctl", "is-active", unit])
    return ("active" if active == "active" else "inactive"), active or "unknown"


def vm_state(domain):
    """libvirt state of one domain: 'running', 'shut off', or a reason it is unknown."""
    code, state = _run(["virsh", "-c", "qemu:///system", "domstate", domain])
    if code != 0 or not state:
        return "unknown"
    return state.strip()


def revdeck_api_base_set(defaults_path):
    """True when REVDECK_API_BASE is set to a non-empty value. The value is never returned."""
    try:
        with open(defaults_path, encoding="utf-8") as handle:
            for raw in handle:
                line = raw.strip()
                if line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                if key.strip() == "REVDECK_API_BASE":
                    return bool(value.strip().strip('"').strip("'"))
    except OSError:
        return False
    return False


def route_probe(route, defaults_path):
    """One route's {'ready': bool, 'reason': str}. Every failing check is named."""
    problems = []

    for unit in RUNNER_UNITS.get(route, []):
        state, detail = unit_state(unit)
        if state != "active":
            problems.append(f"runner unit {unit} is {detail}")
    if route in ("windows-sandbox", "windows-ghosts") and not RUNNER_UNITS[route]:
        problems.append("no runner unit is installed for this route on this host")

    domain = VMS.get(route)
    if domain:
        state = vm_state(domain)
        if state != "running":
            problems.append(f"VM {domain} is {state}")

    if route == "revdeck" and not revdeck_api_base_set(defaults_path):
        problems.append("REVDECK_API_BASE is not set in the Ghidra worker defaults")

    if problems:
        return {"ready": False, "reason": "; ".join(problems)}
    return {"ready": True, "reason": ""}


ROUTES = ("linux-sandbox", "windows-sandbox", "windows-ghosts", "revdeck", "cape")


def build_report(defaults_path):
    return {
        "probed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "routes": {route: route_probe(route, defaults_path) for route in ROUTES},
    }


def write_atomic(path, report):
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    handle, tmp = tempfile.mkstemp(prefix=".analyzer-readiness.", dir=directory)
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write("\n")
    os.chown(tmp, REPORT_OWNER_UID, REPORT_OWNER_GID)
    os.chmod(tmp, REPORT_MODE)
    os.replace(tmp, path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--defaults", default=DEFAULT_DEFAULTS)
    parser.add_argument("--print", action="store_true", help="print the report instead of writing it")
    args = parser.parse_args(argv)
    report = build_report(args.defaults)
    if args.print:
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    write_atomic(args.out, report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
