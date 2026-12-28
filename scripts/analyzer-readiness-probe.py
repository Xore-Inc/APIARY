#!/usr/bin/env python3
"""Host-side readiness probe for the Payload Workbench analyzer catalog (#4031).

The dashboard backend runs in a container and cannot see systemd or libvirt.
This runs on the host every minute (analyzer-readiness.timer) and writes one
JSON report to the dashboard state volume. The backend reads it and marks a
route ready only when this report says so.

What it checks, per route. Everything here is read-only: systemctl show,
virsh domstate, a presence check of a few files, the bridge isolation gates
and their drop counters, and a read of the Ghidra defaults file. It never
starts a unit,
a VM, or a runner, and it never prints a config value.

  linux-sandbox    honeypot-sandbox-isolation.service, honeypot-sandbox-worker.path
                   and honeypot-sandbox-web-requests.path active, the guest base
                   image and direct-boot kernel present (#4041) and sealed
                   read-only, and `linux-isolation.sh verify` passing (#4047)
  windows-sandbox  the Windows runner units (worker path, INetSim/DHCP gateway)
                   active, at least one guest image ready (`guest_images`: golden
                   + .sha256, domain defined, evaluation not expired), and
                   `bridge-isolation.sh verify windows` passing (#4048, #4227)
  windows-ghosts   VM win11-ghosts running, and a GHOSTS runner unit installed
  revdeck          REVDECK_API_BASE non-empty in the Ghidra worker defaults file
  cape             CAPE's four services, its INetSim and honeypot-cape-worker.path
                   active, the golden image present, VM win11-cape defined (CAPE
                   starts it per analysis from a fresh overlay), and
                   `bridge-isolation.sh verify cape` passing (#4049), and the
                   golden image's Windows evaluation not expired (below)

Evaluation expiry (#4049). The CAPE golden image runs a 90-day Windows
Enterprise evaluation; after it expires Windows shuts down every hour. The
rebuild (docs/sandbox/cape/golden-image-rebuild.md) installs a sidecar
win11-cape.qcow2.eval next to the image with `expires_utc=<ISO date>`. The
report carries it under `golden_images`; from EVAL_WARN_DAYS before the date
the cape route carries a `warning` (still ready), and once it has passed the
route is not ready until the image is rebuilt.

Isolation (#4047, #4048). For every detonation bridge the report also carries
an `isolation` entry: whether the bridge's gate passes, and the packets its
host table has dropped since it was loaded. A non-zero count on an alerting
chain is an alert: on virbr-hpsbx any inet input or forward drop (nothing
from that bridge should even reach the table, strict rp_filter drops it
first, so a drop means a guest got past rp_filter); on virbr-cape and
virbr-sandbox a forward drop (a guest tried to leave its segment through the
host). The route is then not ready until an operator has looked and reset the
counters (`linux-isolation.sh reset-counters`, `bridge-isolation.sh
reset-counters <cape|windows>`). The backend shows it on source health.
Running a gate (`verify`) is read-only; reading counters is read-only.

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
from datetime import UTC, datetime

DEFAULT_OUT = "/var/lib/docker/volumes/dashboard-state/_data/analyzer-readiness.json"
DEFAULT_DEFAULTS = "/etc/default/honeypot-ghidra"

# The dashboard backend runs as nobody (uid/gid 65534) and reads the report.
# mkstemp creates the file 0600 and the report is handed to that user, so it is
# readable by that user alone. It holds route states and reasons, no secrets.
REPORT_OWNER_UID = 65534
REPORT_OWNER_GID = 65534

# Runner units that must all be active for a route to count as having a runner.
# An empty list means no runner is installed for that route on this host.
#
# linux-sandbox (#4041): the host side is the isolation table, the queue
# worker's path unit and the dashboard handoff's path unit. linux-runner.service
# is the GUEST unit that runs the sample inside the VM; it is never installed
# on the host and must not be checked for here.
RUNNER_UNITS = {
    "linux-sandbox": [
        "honeypot-sandbox-isolation.service",
        "honeypot-sandbox-worker.path",
        "honeypot-sandbox-web-requests.path",
    ],
    # #4227: the request path unit and the guest's INetSim + DHCP on virbr-sandbox.
    "windows-sandbox": [
        "honeypot-windows-sandbox-worker.path",
        "honeypot-windows-gateway.service",
    ],
    "windows-ghosts": [],
    "cape": [
        "cape.service",
        "cape-processor.service",
        "cape-rooter.service",
        "cape-web.service",
        "honeypot-cape-inetsim.service",
        "honeypot-cape-worker.path",
    ],
}

# Guest VM each route needs running.
# Files a route needs on the host, checked for presence only (never read).
REQUIRED_FILES = {
    "linux-sandbox": [
        "/var/lib/honeypot-sandbox/base/ubuntu-noble.qcow2",
        "/var/lib/honeypot-sandbox/base/boot/vmlinuz",
        "/var/lib/honeypot-sandbox/base/boot/initrd.img",
    ],
    "cape": [
        "/var/dockge/sandbox/golden-images/win11-cape.qcow2",
        "/etc/default/honeypot-cape",
    ],
}

# Guest VM each route needs running. The Windows sandbox's domain is
# win11-sandbox (orchestrate/run_sample.py VM_DOMAIN); #4031 listed win11-cape
# here by mistake.
VMS = {
    "windows-ghosts": "win11-ghosts",
}

# Guest VM a route needs defined but not necessarily running: CAPE's own
# machinery (capekvm.py) boots it per analysis from a fresh overlay and powers
# it off afterwards, so "shut off" is its idle state.
VMS_DEFINED = {
    "cape": "win11-cape",
}

# #4057: containers a route cannot work without. Their unit stays "active" when
# the container has died or stopped answering, so the container is asked.
ROUTE_CONTAINERS = {
    "cape": {"sbx-cape-inetsim": "INetSim (the guest's DNS)"},
}

# #4227: the Windows sandbox runs one of several guest images; each is its own
# libvirt domain (booted per run from a fresh overlay, "shut off" when idle)
# and golden image. The route is ready when at least one image is.
WINDOWS_IMAGES = {
    "win11": ("win11-sandbox", "/var/dockge/sandbox/golden-images/win11-sandbox.qcow2"),
    "win10": ("win10-sandbox", "/var/dockge/sandbox/golden-images/win10-sandbox.qcow2"),
    "server2025": (
        "server2025-sandbox",
        "/var/dockge/sandbox/golden-images/server2025-sandbox.qcow2",
    ),
}
WINDOWS_RUNBOOK = "apiary-sandbox: docs/sandbox/windows/golden-image-rebuild.md"


def guest_image_probe(image, now=None):
    domain, golden = WINDOWS_IMAGES[image]
    problems = []
    if not os.path.isfile(golden):
        problems.append(f"golden image {os.path.basename(golden)} is not built")
    elif not os.path.isfile(golden + ".sha256"):
        problems.append(f"golden image {os.path.basename(golden)} has no .sha256")
    state = vm_state(domain)
    if state not in ("shut off", "running"):
        problems.append(f"VM {domain} is {state}")
    evaluation = golden_eval(golden + ".eval", now)
    if evaluation and evaluation["days_left"] < 0:
        problems.append(
            f"the Windows evaluation expired on {evaluation['expires_utc']}; rebuild it ({WINDOWS_RUNBOOK})"
        )
    return {"ready": not problems, "reason": "; ".join(problems)}


# #4182: the Linux sandbox's other guests. "default" (the desktop or console
# image) is the route itself; the Debian ARM server needs its sealed image,
# persona, the aarch64 emulator and firmware; Android 14 its sealed AVD image,
# the emulator and /dev/kvm (linux-android/), or it says why not.
LINUX_BASE = "/var/lib/honeypot-sandbox/base"
ARM_QEMU = "/opt/apiary-qemu-aarch64/bin/qemu-system-aarch64"
ARM_FIRMWARE = (
    "/usr/share/edk2/aarch64/QEMU_EFI-silent-pflash.raw",
    "/usr/share/edk2/aarch64/vars-template-pflash.raw",
)
ANDROID_DIR = "/var/lib/honeypot-sandbox/android"
ANDROID_UNAVAILABLE = ANDROID_DIR + "/UNAVAILABLE"


def sealed_problems(path):
    problems = []
    name = os.path.basename(path)
    if not os.path.isfile(path):
        return [f"{name} is not built"]
    if not os.path.isfile(path + ".sha256"):
        problems.append(f"{name} has no .sha256")
    try:
        st = os.stat(path)
        if st.st_uid != 0 or st.st_mode & 0o222:
            problems.append(f"{name} is not root-owned read-only")
    except OSError:
        problems.append(f"{name} cannot be read")
    return problems


def linux_guest_probe(image):
    problems = []
    if image == "debian-arm64":
        disk = os.path.join(LINUX_BASE, "debian-arm64.qcow2")
        problems += sealed_problems(disk)
        if not os.path.isfile(disk[: -len(".qcow2")] + ".persona.json"):
            problems.append("debian-arm64.persona.json is missing")
        if not os.access(ARM_QEMU, os.X_OK):
            problems.append(
                "the aarch64 emulator is not installed (linux-arm/build-qemu-aarch64.sh)"
            )
        problems += [
            f"firmware {os.path.basename(f)} is missing (edk2-aarch64)"
            for f in ARM_FIRMWARE
            if not os.path.isfile(f)
        ]
    elif image == "android14":
        try:
            with open(ANDROID_UNAVAILABLE, encoding="utf-8") as handle:
                problems.append(
                    handle.read().strip()[:300] or "the Android guest is marked unavailable"
                )
        except OSError:
            pass
        if not problems:
            golden = os.path.join(ANDROID_DIR, "golden", "android14.avd")
            if not os.path.isfile(os.path.join(golden, "SHA256SUMS")) or not os.path.isfile(
                os.path.join(golden, "userdata-qemu.img")
            ):
                problems.append(
                    "the golden AVD is not built (linux-android/android-guest.sh build)"
                )
            else:
                try:
                    st = os.stat(os.path.join(golden, "userdata-qemu.img"))
                    if st.st_uid != 0 or st.st_mode & 0o222:
                        problems.append("the golden AVD is not root-owned read-only")
                except OSError:
                    problems.append("the golden AVD cannot be read")
            for need in (
                "sdk/emulator/emulator",
                "sdk/system-images/android-34/default/x86_64/system.img",
                "android14.persona.json",
            ):
                if not os.path.exists(os.path.join(ANDROID_DIR, need)):
                    problems.append(f"{need} is missing (linux-android/build-android-image.sh)")
            if not os.access("/dev/kvm", os.R_OK | os.W_OK):
                problems.append("/dev/kvm is not usable")
    return {"ready": not problems, "reason": "; ".join(problems)}


def guest_images_report(now=None):
    return {
        "windows-sandbox": {image: guest_image_probe(image, now) for image in WINDOWS_IMAGES},
        "linux-sandbox": {
            "default": {"ready": True, "reason": ""},
            **{image: linux_guest_probe(image) for image in ("debian-arm64", "android14")},
        },
    }


LIBEXEC = "/usr/local/libexec/honeypot-sandbox"

# APIARY#4673: a run's subfolder and working directory. Every installed file on
# the way has to know them (file: a text only the newer one holds): an older one
# drops them without a word and the sample runs in its usual place.
RUN_LAYOUT_FILES = {
    "linux-sandbox": {
        "run_layout.py": "def layout(",
        "run-linux-sample.sh": "start_subfolder",
        "guest-runner.sh": "make_inside",
        "export-result.py": "layout-error.txt",
        "guest_files.py": "def take(",
    },
    "windows-sandbox": {
        "run_layout.py": "def layout(",
        "windows/orchestrate/winsbx.py": "run_layout",
        "windows/orchestrate/run_sample.py": "start_subfolder",
        "windows/orchestrate/guest-orchestrator.ps1": "Join-Inside",
    },
}


def _holds(path, mark):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return mark in handle.read(4 * 1024 * 1024)
    except OSError:
        return False


def run_layout_readiness():
    """{route: {"ready": bool, "reason": str}}: whether the installed sandbox
    scripts take a run's subfolder and working directory."""
    report = {}
    for route, needed in RUN_LAYOUT_FILES.items():
        older = [name for name, mark in needed.items() if not _holds(f"{LIBEXEC}/{name}", mark)]
        reason = (
            f"not installed in the version that takes them: {', '.join(older)}" if older else ""
        )
        report[route] = {"ready": not older, "reason": reason}
    return report


# Windows evaluation expiry of each route's golden image (#4049).
GOLDEN_EVAL = {
    "cape": "/var/dockge/sandbox/golden-images/win11-cape.qcow2.eval",
    "windows-sandbox": "/var/dockge/sandbox/golden-images/win11-sandbox.qcow2.eval",
}
EVAL_WARN_DAYS = 14
RUNBOOK = "apiary-sandbox: docs/sandbox/cape/golden-image-rebuild.md"
RUNBOOKS = {
    "cape": RUNBOOK,
    "windows-sandbox": "apiary-sandbox: docs/sandbox/windows/golden-image-rebuild.md",
}

# Detonation bridges, their gate, their counters and which counted inet chains
# raise an alert when non-zero (see the module docstring).
BRIDGES = {
    "virbr-hpsbx": {
        "route": "linux-sandbox",
        "verify": [f"{LIBEXEC}/linux-isolation.sh", "verify"],
        "counters": [f"{LIBEXEC}/linux-isolation.sh", "counters"],
        "reset": "linux-isolation.sh reset-counters",
        "alert_chains": ("input", "forward"),
    },
    "virbr-cape": {
        "route": "cape",
        "verify": [f"{LIBEXEC}/bridge-isolation.sh", "verify", "cape"],
        "counters": [f"{LIBEXEC}/bridge-isolation.sh", "counters", "cape"],
        "reset": "bridge-isolation.sh reset-counters cape",
        "alert_chains": ("forward",),
    },
    "virbr-sandbox": {
        "route": "windows-sandbox",
        "verify": [f"{LIBEXEC}/bridge-isolation.sh", "verify", "windows"],
        "counters": [f"{LIBEXEC}/bridge-isolation.sh", "counters", "windows"],
        "reset": "bridge-isolation.sh reset-counters windows",
        "alert_chains": ("forward",),
    },
}

SEAL_STATUS = [f"{LIBEXEC}/seal-linux-base.sh", "status"]

# #4102 phase 3: the per-run network modes (sandbox/netgw/netgw.py). The egress
# bridge's host guard is one more "bridge" for the isolation report: a drop in
# its input or forward chains means the gateway let something through that the
# guard had to stop. Packets dropped because a run's time cap ran out count
# under `output` and are not an alert.
NETGW = f"{LIBEXEC}/netgw.py"
EGRESS_BRIDGE = "br-sbxegr"


def netgw_installed():
    return os.path.exists(NETGW)


def network_mode_readiness():
    """{route: {mode: {"ready": bool, "reason": str}}} from `netgw.py readiness`.
    Fails closed: with netgw missing or broken every non-isolated mode is not ready."""
    if not netgw_installed():
        return {}
    code, out = _run(["python3", "-I", NETGW, "readiness"], timeout=120)
    try:
        data = json.loads(out)
        routes = data.get("routes", {})
        if code != 0 or not isinstance(routes, dict):
            raise ValueError("readiness failed")
        return routes
    except ValueError:
        reason = "the network-mode readiness check failed to run"
        return {
            route: {
                mode: {"ready": False, "reason": reason}
                for mode in ("fakenet", "mitm", "tor", "guarded", "proxy")
            }
            for route in ("linux-sandbox", "cape", "windows-sandbox")
        }


def _run(argv, timeout=15):
    """Run a read-only command and return (exit_code, stdout). Never raises."""
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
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


def container_problem(name, what):
    """Why the container cannot serve, or "". "starting" counts as serving: the
    CAPE worker restarts INetSim before every analysis."""
    code, out = _run(
        [
            "docker",
            "inspect",
            "-f",
            "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
            name,
        ]
    )
    status, _, health = out.partition(" ")
    if code != 0 or status != "running":
        return f"{what} is not running"
    if health.strip() == "unhealthy":
        return f"{what} does not answer"
    return ""


def parse_counters(text):
    """{"inet": {"input": n, ...}, "arp": {"input": n}} from `counters` output
    ("<family> <chain> <packets>" per counted drop rule; a chain with two drop
    rules is summed)."""
    drops = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 3 or not parts[2].isdigit():
            continue
        family, chain, packets = parts
        drops.setdefault(family, {})
        drops[family][chain] = drops[family].get(chain, 0) + int(packets)
    return drops


def bridge_isolation(bridge):
    """One bridge's gate and drop counters. Fails closed: a gate that cannot be
    run, times out or prints a FAIL line is "not verified"."""
    spec = BRIDGES[bridge]
    code, out = _run(spec["verify"], timeout=60)
    failures = [line[len("FAIL: ") :] for line in out.splitlines() if line.startswith("FAIL")]
    verified = code == 0 and not failures
    if not verified and not failures:
        failures = [f"isolation gate did not run ({out.splitlines()[-1] if out else 'no output'})"]
    _, counters = _run(spec["counters"])
    drops = parse_counters(counters)
    inet = drops.get("inet", {})
    alerting = {
        chain: inet.get(chain, 0) for chain in spec["alert_chains"] if inet.get(chain, 0) > 0
    }
    reason = ""
    if alerting:
        detail = ", ".join(f"{chain} {count}" for chain, count in sorted(alerting.items()))
        reason = (
            f"isolation alert on {bridge}: the host table dropped packets ({detail}); "
            f"investigate, then reset with {spec['reset']}"
        )
    return {
        "route": spec["route"],
        "verified": verified,
        "failures": failures[:5],
        "drops": {
            "input": inet.get("input", 0),
            "forward": inet.get("forward", 0),
            "output": inet.get("output", 0),
            "arp": drops.get("arp", {}).get("input", 0),
        },
        "alert": bool(alerting),
        "reason": reason,
    }


def isolation_report():
    report = {bridge: bridge_isolation(bridge) for bridge in BRIDGES}
    if netgw_installed():
        BRIDGES[EGRESS_BRIDGE] = {
            "route": "network-modes",
            "verify": ["python3", "-I", NETGW, "guard", "verify"],
            "counters": ["python3", "-I", NETGW, "guard", "counters-lines"],
            "reset": "netgw.py guard reset-counters",
            "alert_chains": ("input", "forward"),
        }
        report[EGRESS_BRIDGE] = bridge_isolation(EGRESS_BRIDGE)
    return report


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


def golden_eval(path, now=None):
    """{"expires_utc": str, "days_left": int} from a golden image's .eval
    sidecar, or None when there is none or it cannot be parsed."""
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        return None
    for line in text.splitlines():
        key, _, value = line.strip().partition("=")
        if key == "expires_utc" and value:
            try:
                expires = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                return None
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=UTC)
            now = now or datetime.now(UTC)
            return {
                "expires_utc": expires.strftime("%Y-%m-%dT%H:%MZ"),
                "days_left": int((expires - now).total_seconds() // 86400),
            }
    return None


def route_probe(route, defaults_path, isolation=None, now=None):
    """One route's {'ready': bool, 'reason': str}. Every failing check is named."""
    problems = []

    for unit in RUNNER_UNITS.get(route, []):
        state, detail = unit_state(unit)
        if state != "active":
            problems.append(f"runner unit {unit} is {detail}")
    if route in ("windows-sandbox", "windows-ghosts") and not RUNNER_UNITS[route]:
        problems.append("no runner unit is installed for this route on this host")

    if route == "windows-sandbox":
        images = guest_images_report(now)["windows-sandbox"]
        if not any(state["ready"] for state in images.values()):
            problems.append(
                "no guest image is ready ("
                + "; ".join(f"{k}: {v['reason']}" for k, v in images.items())
                + ")"
            )

    for name, what in ROUTE_CONTAINERS.get(route, {}).items():
        problem = container_problem(name, what)
        if problem:
            problems.append(problem)

    for path in REQUIRED_FILES.get(route, []):
        if not os.path.isfile(path):
            problems.append(f"{path} is missing")

    domain = VMS.get(route)
    if domain:
        state = vm_state(domain)
        if state != "running":
            problems.append(f"VM {domain} is {state}")
    domain = VMS_DEFINED.get(route)
    if domain:
        state = vm_state(domain)
        if state not in ("shut off", "running"):
            problems.append(f"VM {domain} is {state}")

    if route == "linux-sandbox":
        code, out = _run(SEAL_STATUS)
        if code != 0:
            failed = [line[len("FAIL: ") :] for line in out.splitlines() if line.startswith("FAIL")]
            problems.append(
                "base image is not sealed read-only" + (f" ({failed[0]})" if failed else "")
            )

    for bridge, spec in BRIDGES.items():
        if spec["route"] != route:
            continue
        state = (isolation or {}).get(bridge) or bridge_isolation(bridge)
        if not state["verified"]:
            problems.append(f"{bridge} isolation gate fails: " + "; ".join(state["failures"][:3]))
        if state["alert"]:
            problems.append(state["reason"])

    if route == "revdeck" and not revdeck_api_base_set(defaults_path):
        problems.append("REVDECK_API_BASE is not set in the Ghidra worker defaults")

    warning = ""
    if route in GOLDEN_EVAL:
        evaluation = golden_eval(GOLDEN_EVAL[route], now)
        if evaluation and evaluation["days_left"] < 0:
            problems.append(
                f"the golden image's Windows evaluation expired on {evaluation['expires_utc']} "
                f"(Windows shuts down every hour); rebuild it ({RUNBOOKS.get(route, RUNBOOK)})"
            )
        elif evaluation and evaluation["days_left"] <= EVAL_WARN_DAYS:
            warning = (
                f"the golden image's Windows evaluation expires on {evaluation['expires_utc']} "
                f"({evaluation['days_left']} days); rebuild it before then ({RUNBOOKS.get(route, RUNBOOK)})"
            )

    if problems:
        return {"ready": False, "reason": "; ".join(problems)}
    if warning:
        return {"ready": True, "reason": "", "warning": warning}
    return {"ready": True, "reason": ""}


ROUTES = ("linux-sandbox", "windows-sandbox", "windows-ghosts", "revdeck", "cape", "statictools")

# #4224: build-time image inventories (sandbox/image-inventory.py), one file per
# route and image. Listed only while the inventory matches the image on disk.
INVENTORY_DIR = os.environ.get("IMAGE_INVENTORY_DIR", "/var/lib/apiary-image-inventory")
INVENTORY_DISK_DIRS = {
    "windows-sandbox": os.environ.get("WINDOWS_GOLDEN_DIR", "/var/dockge/sandbox/golden-images"),
    "cape": os.environ.get("WINDOWS_GOLDEN_DIR", "/var/dockge/sandbox/golden-images"),
    "linux-sandbox": "/var/lib/honeypot-sandbox/base",
}
MAX_INVENTORY_BYTES = 2 * 1024 * 1024


def _inventory_current(route, data):
    """True when the inventory was read from the image now on disk: the build's
    sha256 sidecar matches, or (no sidecar) the image is older than the inventory."""
    disk_name = str(data.get("disk", ""))
    if not disk_name or "/" in disk_name or disk_name.startswith("."):
        return False
    disk = os.path.join(INVENTORY_DISK_DIRS[route], disk_name)
    sidecar = disk + ".sha256"
    try:
        if os.path.isfile(sidecar):
            with open(sidecar) as fh:
                return fh.read().split()[0].lower() == str(data.get("image_sha256", "")).lower()
        generated = datetime.strptime(
            str(data.get("generated_at", "")), "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=UTC)
        return os.stat(disk).st_mtime <= generated.timestamp()
    except (OSError, ValueError, IndexError):
        return False


def image_inventory_report():
    """{route: {image: inventory}} for every current inventory file."""
    report = {}
    for route in INVENTORY_DISK_DIRS:
        directory = os.path.join(INVENTORY_DIR, route)
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            continue
        for name in names:
            path = os.path.join(directory, name)
            if not name.endswith(".json") or os.path.islink(path) or not os.path.isfile(path):
                continue
            try:
                if os.path.getsize(path) > MAX_INVENTORY_BYTES:
                    continue
                with open(path) as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                continue
            if (
                data.get("route") != route
                or data.get("image") != name[:-5]
                or not _inventory_current(route, data)
            ):
                continue
            keep = (
                "image",
                "generated_at",
                "image_sha256",
                "os",
                "os_version",
                "arch",
                "locales",
                "software_sets",
                "browsers",
                "applications",
                "hotfixes",
            )
            report.setdefault(route, {})[data["image"]] = {
                k: data.get(k) for k in keep if k in data
            }
    return report


def statictools_probe(defaults_path):
    """#4225: the statictools route needs the Ghidra worker's path unit (it drains
    *.statictools requests) and the statictools sidecar answering /v1/health."""
    problems = []
    state, detail = unit_state("honeypot-ghidra-worker.path")
    if state != "active":
        problems.append(f"runner unit honeypot-ghidra-worker.path is {detail}")
    base = "http://127.0.0.1:9091"
    try:
        with open(defaults_path) as fh:
            for line in fh:
                if line.startswith("STATICTOOLS_API_BASE="):
                    base = line.split("=", 1)[1].strip().strip('"').rstrip("/")
    except OSError:
        pass
    if not base:
        problems.append("STATICTOOLS_API_BASE is empty in the Ghidra worker defaults")
    elif not base.startswith("http://127.0.0.1:") and not base.startswith("http://localhost:"):
        problems.append("STATICTOOLS_API_BASE is not a loopback address; not probed")
    else:
        import urllib.request

        try:
            with urllib.request.urlopen(f"{base}/v1/health", timeout=5) as response:
                if json.loads(response.read(4096) or b"{}").get("status") != "ok":
                    problems.append("statictools sidecar health is not ok")
        except (OSError, ValueError) as exc:
            problems.append(f"statictools sidecar does not answer ({exc.__class__.__name__})")
    return {"ready": not problems, "reason": "; ".join(problems)}


def build_report(defaults_path):
    isolation = isolation_report()
    return {
        "probed_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "routes": {
            route: (
                statictools_probe(defaults_path)
                if route == "statictools"
                else route_probe(route, defaults_path, isolation)
            )
            for route in ROUTES
        },
        "isolation": isolation,
        "network_modes": network_mode_readiness(),
        "guest_images": guest_images_report(),
        "run_layout": run_layout_readiness(),
        "image_inventory": image_inventory_report(),
        "golden_images": {route: golden_eval(path) for route, path in GOLDEN_EVAL.items()},
    }


def write_atomic(path, report):
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    handle, tmp = tempfile.mkstemp(prefix=".analyzer-readiness.", dir=directory)
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write("\n")
    os.chown(tmp, REPORT_OWNER_UID, REPORT_OWNER_GID)
    os.replace(tmp, path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--defaults", default=DEFAULT_DEFAULTS)
    parser.add_argument(
        "--print", action="store_true", help="print the report instead of writing it"
    )
    args = parser.parse_args(argv)
    report = build_report(args.defaults)
    if args.print:
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    write_atomic(args.out, report)
    for route, state in report["routes"].items():
        if state.get("warning"):
            print(f"{route}: {state['warning']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
