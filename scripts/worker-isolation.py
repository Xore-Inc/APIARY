#!/usr/bin/env python3
"""How the workers really run, against what their reviewed stack files say (#4696).

    worker-isolation.py observe STACKS...                > observation.json
    worker-isolation.py compare STACKS... < observation.json

STACKS is a checkout with stacks/<stack>/stack.yml. scripts/isolation-audit.sh
runs both, one after the other.

The expectation comes from the stack file and, for what it leaves out, from the
image it pins: its user and its volumes. The observation comes from the kernel
(/proc/<pid>/status) and Docker's view of the running container. So an
inherited setting counts, and one the swarm drops on deploy does not.

Two answers, kept apart:
  observed     agrees, differs or unmeasured. No approval changes it.
  disposition  whether somebody has approved a setting that differs, or that is
               weaker than the baseline: approved, review_due, expired,
               incomplete or none.

compare prints totals only, one "<tier><TAB><text>" per line: the caller's log
is public. Names and settings go to --details, readable by its owner alone.
Approvals are read from the host (--approvals), never from the repository.
"""

import argparse
import hashlib
import json
import os
import posixpath
import subprocess
import sys
from collections import Counter
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import yaml

MAX_AGE = timedelta(hours=1)
APPROVAL_FIELDS = ("reason", "owner", "review_by", "expires")
# What a worker without special needs runs with. Writable mounts and the paths
# of the host have no baseline: what a job reads and stores is its own business,
# only a change is of interest.
BASELINE = {
    "user": "non-root",
    "no_new_privileges": True,
    "seccomp": True,
    "read_only_root": True,
    "capabilities": [],
    "host_access": [],
}
# Docker's default set (moby, profiles/caps): a container that drops nothing.
DEFAULT_CAPABILITIES = {
    "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
    "NET_BIND_SERVICE", "NET_RAW", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
}  # fmt: skip
CAPABILITIES = (
    "CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID KILL SETGID SETUID SETPCAP LINUX_IMMUTABLE "
    "NET_BIND_SERVICE NET_BROADCAST NET_ADMIN NET_RAW IPC_LOCK IPC_OWNER SYS_MODULE SYS_RAWIO "
    "SYS_CHROOT SYS_PTRACE SYS_PACCT SYS_ADMIN SYS_BOOT SYS_NICE SYS_RESOURCE SYS_TIME "
    "SYS_TTY_CONFIG MKNOD LEASE AUDIT_WRITE AUDIT_CONTROL SETFCAP MAC_OVERRIDE MAC_ADMIN SYSLOG "
    "WAKE_ALARM BLOCK_SUSPEND AUDIT_READ PERFMON BPF CHECKPOINT_RESTORE"
).split()


# What gives a container a part of the host, whether or not it may write there.
ENGINE_PATHS = (
    "/run/docker.sock",
    "/run/containerd",
    "/run/crio",
    "/run/podman",
    "/var/lib/containerd",
    "/var/lib/containers",
    "/var/lib/docker",
)
SYSTEM_PATHS = (
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/mnt",
    "/media",
    "/proc",
    "/root",
    "/run",
    "/sys",
    "/usr",
    "/var/log",
)
# Below a system path, but made for our own services, or nothing at all.
OWN_PATHS = ("/dev/null", "/etc/apiary")
LABEL_OFF = ("apparmor:unconfined", "label:disable", "systempaths:unconfined")


def normal(source: str) -> str:
    """One spelling for a path: /etc/../run//x and /var/run/x are /run/x."""
    path = "/" + posixpath.normpath("/" + source).lstrip("/")
    return path.removeprefix("/var") if (path + "/").startswith("/var/run/") else path


def below(path: str, parent: str) -> bool:
    return (path + "/").startswith(parent.rstrip("/") + "/")


def host_path(source: str) -> str | None:
    """What a bind mount of this path gives away; never the path itself. A
    folder that holds such a path gives it away too."""
    path = normal(source)
    # A rootless engine has its socket below the user's own folder in /run.
    rootless = below(path, "/run/user") and path.endswith(("/docker.sock", "/podman.sock"))
    if rootless or any(below(path, p) or below(p, path) for p in ENGINE_PATHS):
        return "container engine"
    if any(below(path, p) for p in OWN_PATHS):
        return None
    if any(below(path, p) or below(p, path) for p in SYSTEM_PATHS):
        return "system path"
    return None


def path_marks(sources) -> list[str]:
    """A mark for each path of the host, so that two lists can be compared
    without naming one."""
    return sorted({hashlib.sha256(normal(s).encode()).hexdigest()[:16] for s in sources})


def stack_services(roots: list[Path]) -> dict[str, dict]:
    services = {}
    for root in roots:
        files = sorted(root.glob("stacks/*/stack.yml"))
        if not files:
            raise SystemExit(f"no stacks/*/stack.yml below {root}")
        for file in files:
            stack = yaml.safe_load(file.read_text())
            networks = stack.get("networks") or {}
            for name, spec in stack["services"].items():
                on_host = any(
                    (networks.get(n) or {}).get("name", n) == "host"
                    for n in spec.get("networks") or []
                )
                services[f"{file.parent.name}_{name}"] = spec | (
                    {"network_mode": "host"} if on_host else {}
                )
    return services


def mounts(spec: dict) -> list[tuple[str, str, str, bool]]:
    """Kind, source, target and whether it is read-only."""
    found = []
    for mount in spec.get("volumes") or []:
        if isinstance(mount, str):
            source, _, rest = mount.partition(":")
            target, _, options = rest.partition(":")
            kind = "bind" if source.startswith(("/", ".")) else "volume"
            read_only = "ro" in options.split(",")
        else:
            kind, source, target = mount["type"], mount.get("source") or "", mount["target"]
            read_only = mount.get("read_only", False)
        found.append((kind, source, target.rstrip("/"), read_only))
    return found


def writable_mounts(spec: dict) -> set[str]:
    return {
        f"{k} {target}"
        for k, _, target, read_only in mounts(spec)
        if not read_only and k != "tmpfs"
    }


def host_access(modes: dict[str, str], devices, options, binds) -> list[str]:
    """The host's namespaces, devices, labels and paths a container has."""
    found = {f"host {kind}" for kind, mode in modes.items() if mode == "host"}
    if devices:
        found.add("devices")
    if any(option.startswith(LABEL_OFF) for option in options):
        found.add("no security label")
    return sorted(found | {part for source in binds if (part := host_path(source))})


def user_class(user: str) -> str:
    return "root" if user.split(":")[0] in ("", "0", "root") else "non-root"


def capability(name: str) -> str:
    return name.upper().removeprefix("CAP_")


def expected_profile(spec: dict, image: dict | None) -> dict:
    """Without the image, what it would add stays out: see inherits()."""
    options = [str(o).replace("=", ":") for o in spec.get("security_opt") or []]
    dropped = {capability(c) for c in spec.get("cap_drop") or []}
    kept = set() if "ALL" in dropped else DEFAULT_CAPABILITIES - dropped
    user = spec.get("user")
    if user is None:
        user = image["user"] if image else "unknown"
    volumes = image["volumes"] if image else []
    binds = [source for kind, source, _, _ in mounts(spec) if kind == "bind"]
    return {
        "user": user_class(str(user)),
        "no_new_privileges": "no-new-privileges:false" not in options,
        "seccomp": "seccomp:unconfined" not in options,
        "read_only_root": bool(spec.get("read_only", False)),
        "capabilities": sorted(kept | {capability(c) for c in spec.get("cap_add") or []}),
        "host_access": host_access(
            {
                "network": spec.get("network_mode"),
                "pid": spec.get("pid"),
                "ipc": spec.get("ipc"),
                "user": spec.get("userns_mode"),
                "uts": spec.get("uts"),
                "cgroup": spec.get("cgroup"),
            },
            spec.get("devices"),
            options,
            binds,
        ),
        "host_paths": path_marks(binds),
        "writable": sorted(writable_mounts(spec) | {f"volume {v.rstrip('/')}" for v in volumes}),
    }


def inherits(field: str, spec: dict) -> bool:
    """Whether the image has a say in this setting."""
    return field == "writable" or (field == "user" and spec.get("user") is None)


def repository(image: str) -> str:
    """The image's name without tag and digest."""
    name = image.partition("@")[0]
    return name.rpartition(":")[0] if ":" in name.rpartition("/")[2] else name


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout


def process_status(pid: int) -> dict:
    """The kernel's answer, {} when it cannot be read."""
    try:
        text = Path(os.getenv("APIARY_PROC", "/proc"), str(pid), "status").read_text()
        status = dict(line.split(":", 1) for line in text.splitlines() if ":" in line)
        bounding = int(status["CapBnd"], 16)
        return {
            "user": "root" if status["Uid"].split()[1] == "0" else "non-root",
            "no_new_privileges": status["NoNewPrivs"].strip() == "1",
            "seccomp": status["Seccomp"].strip() == "2",
            "capabilities": sorted(c for i, c in enumerate(CAPABILITIES) if bounding >> i & 1),
        }
    except (OSError, KeyError, ValueError, IndexError):
        return {}


def observe(services: dict[str, dict]) -> dict:
    """The fields compare() needs and nothing else: no environment, no secret,
    no source path, no address."""
    label = "com.docker.swarm.service.name"
    running = [
        line.split("\t")
        for line in docker(
            "ps", "--format", f'{{{{.Names}}}}\t{{{{.Label "{label}"}}}}\t{{{{.Image}}}}'
        ).splitlines()
    ]
    names = [name for name, service, _ in running if service in services]
    stacks = tuple({name.split("_", 1)[0] + "_" for name in services})
    known = {repository(spec["image"]) for spec in services.values()}
    unreviewed = sum(
        service not in services and (service.startswith(stacks) or repository(image) in known)
        for _, service, image in running
    )
    tasks = []
    for row in json.loads(docker("inspect", *names)) if names else []:
        binds = [m["Source"] for m in row["Mounts"] if m["Type"] == "bind"]
        measured = process_status(row["State"]["Pid"]) | {
            "read_only_root": row["HostConfig"]["ReadonlyRootfs"],
            "host_access": host_access(
                {
                    "network": row["HostConfig"]["NetworkMode"],
                    "pid": row["HostConfig"]["PidMode"],
                    "ipc": row["HostConfig"]["IpcMode"],
                    "user": row["HostConfig"]["UsernsMode"],
                    "uts": row["HostConfig"]["UTSMode"],
                    "cgroup": row["HostConfig"]["CgroupnsMode"],
                }
                | ({"network": "host"} if "host" in row["NetworkSettings"]["Networks"] else {}),
                row["HostConfig"]["Devices"],
                [str(o).replace("=", ":") for o in row["HostConfig"]["SecurityOpt"] or []],
                binds,
            ),
            "host_paths": path_marks(binds),
            "writable": sorted(
                f"{m['Type']} {m['Destination'].rstrip('/')}"
                for m in row["Mounts"]
                if m["RW"] and m["Type"] != "tmpfs"
            ),
        }
        tasks.append(
            {
                "worker": row["Config"]["Labels"][label],
                "started_at": row["State"]["StartedAt"],
                "measured": measured,
            }
        )
    images = {}
    for name in sorted({spec["image"] for spec in services.values()}):
        try:
            config = json.loads(docker("image", "inspect", name))[0]["Config"]
        except subprocess.CalledProcessError:
            continue
        images[name] = {
            "user": config.get("User") or "",
            "volumes": sorted(config.get("Volumes") or {}),
        }
    return {
        "observed_at": datetime.now(UTC).isoformat(),
        "tasks": tasks,
        "images": images,
        "unreviewed": unreviewed,
    }


def judge(field: str, expected, measured) -> str:
    """Stricter than reviewed agrees: only a loss of isolation is a difference."""
    if measured is None:
        return "unmeasured"
    if field == "user":
        same = measured == "non-root" or expected == "root"
    elif field in ("capabilities", "host_access", "host_paths", "writable"):
        same = set(measured) <= set(expected)
    else:
        same = measured or not expected
    return "agrees" if same else "differs"


def below_baseline(field: str, measured) -> bool:
    return (
        field in BASELINE
        and measured is not None
        and judge(field, BASELINE[field], measured) == "differs"
    )


def disposition(approval: dict | None, today: date) -> str:
    if approval is None:
        return "none"
    try:
        if not all(str(approval[f]).strip() for f in APPROVAL_FIELDS):
            return "incomplete"
        review_by, expires = (date.fromisoformat(approval[f]) for f in ("review_by", "expires"))
    except (KeyError, TypeError, ValueError):
        return "incomplete"
    if expires <= today:
        return "expired"
    return "review_due" if review_by <= today else "approved"


def compare(services: dict, observation: dict, approvals: list[dict], now: datetime) -> dict:
    age = now - datetime.fromisoformat(observation["observed_at"])
    stale = not timedelta(minutes=-5) <= age <= MAX_AGE
    approved = {(a.get("worker"), a.get("setting")): a for a in approvals if isinstance(a, dict)}
    workers, dormant = [], []
    for name, spec in sorted(services.items()):
        image = observation["images"].get(spec["image"])
        profile = expected_profile(spec, image)
        revision = hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()[:12]
        tasks = [t for t in observation["tasks"] if t["worker"] == name]
        if not tasks:
            if (spec.get("deploy") or {}).get("replicas") == 0:
                dormant.append(name)
                continue
            tasks = [{"started_at": None, "measured": {}}]
        for task in tasks:
            settings = {}
            for field, expected in profile.items():
                measured = None if stale else task["measured"].get(field)
                observed = judge(field, expected, measured)
                if observed == "differs" and image is None and inherits(field, spec):
                    observed = "unmeasured"  # the image, not on this host, may explain it
                setting = {"observed": observed, "expected": expected, "measured": measured}
                weak = below_baseline(field, measured)
                if weak or observed == "differs":
                    setting["below_baseline"] = weak
                    setting["disposition"] = disposition(approved.get((name, field)), now.date())
                settings[field] = setting
            results = {s["observed"] for s in settings.values()}
            workers.append(
                {
                    "worker": name,
                    "profile_revision": revision,
                    "started_at": task["started_at"],
                    "observed": next(
                        r for r in ("differs", "unmeasured", "agrees") if r in results
                    ),
                    "settings": settings,
                }
            )
    return {
        "observed_at": observation["observed_at"],
        "stale": stale,
        "workers": workers,
        "dormant": dormant,
        "unreviewed": observation.get("unreviewed", 0),
    }


def totals(report: dict) -> list[tuple[str, str]]:
    """Counts only: these lines are published."""
    observed = Counter(w["observed"] for w in report["workers"])
    count = len(report["workers"])
    settings = [s for w in report["workers"] for s in w["settings"].values()]
    drift = Counter(s["disposition"] for s in settings if s["observed"] == "differs")
    weak = Counter(
        s["disposition"] for s in settings if s["observed"] != "differs" and "disposition" in s
    )
    lines = []
    if observed["agrees"]:
        lines.append(
            (
                "ok",
                f"{observed['agrees']} of {count} worker task(s) run as their reviewed stack says",
            )
        )
    if drift["approved"]:
        lines.append(
            (
                "expect",
                f"{drift['approved']} setting(s) differ from the reviewed stack, approved for now",
            )
        )
    if open_drift := drift.total() - drift["approved"]:
        lines.append(
            (
                "bad",
                f"{open_drift} setting(s) differ from the reviewed stack without a valid approval: "
                "changed on this host, or a merged stack is not deployed yet",
            )
        )
    if observed["unmeasured"]:
        why = "the observation is out of date" if report["stale"] else "a measurement is missing"
        lines.append(("unmeasured", f"{observed['unmeasured']} of {count} worker task(s): {why}"))
    if weak["approved"]:
        lines.append(
            ("expect", f"{weak['approved']} setting(s) below the baseline, approved for now")
        )
    states = ("none", "incomplete", "review_due", "expired")
    if any(weak[s] for s in states):
        words = ("no approval", "approval incomplete", "review due", "approval expired")
        parts = ", ".join(f"{weak[s]} {w}" for s, w in zip(states, words, strict=True) if weak[s])
        lines.append(("warn", f"setting(s) below the baseline: {parts}"))
    if report["unreviewed"]:
        lines.append(
            ("warn", f"{report['unreviewed']} running worker container(s) without a reviewed stack")
        )
    if report["dormant"]:
        lines.append(
            ("info", f"{len(report['dormant'])} worker(s) switched off, not counted above")
        )
    return lines


def load_approvals(path: Path) -> tuple[list[dict], bool]:
    try:
        approvals = json.loads(path.read_text())["approvals"]
        return (approvals, True) if isinstance(approvals, list) else ([], False)
    except FileNotFoundError:
        return [], True
    except (OSError, ValueError, KeyError, TypeError):
        return [], False


def write_details(path: Path, report: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fresh = path.with_suffix(".new")
    fresh.unlink(missing_ok=True)
    with os.fdopen(os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
        json.dump(report, out, indent=1)
    fresh.replace(path)


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("command", choices=("observe", "compare"))
    parser.add_argument("stacks", nargs="+", type=Path)
    parser.add_argument(
        "--approvals", type=Path, default=Path("/etc/apiary/isolation-approvals.json")
    )
    parser.add_argument("--details", type=Path)
    args = parser.parse_args()
    services = stack_services(args.stacks)
    if args.command == "observe":
        json.dump(observe(services), sys.stdout)
        return 0
    approvals, readable = load_approvals(args.approvals)
    report = compare(services, json.load(sys.stdin), approvals, datetime.now(UTC))
    lines = totals(report)
    if not readable:
        lines.append(("unmeasured", "the approvals on this host cannot be read, none counts"))
    if args.details:
        try:
            write_details(args.details, report)
        except OSError:
            lines.append(("unmeasured", "the detailed result could not be written"))
    for tier, text in lines:
        print(tier, text, sep="\t")
    return 0


if __name__ == "__main__":
    sys.exit(main())
