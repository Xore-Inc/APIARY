#!/usr/bin/env python3
"""Sum the CPU/memory limits the stack files already declare, per profile.

#3328 asks for resource sizing per host role in docs/deploy-profiles/README.md.
Hand-writing that table means it is wrong the first time somebody edits a
`cpus:` or a `memory:` line, so derive it from swarm/stacks/ instead and let a
test compare the published table against this. A stack that a module repository
owns is read from there, at the commit modules/lock.json pins.

A limit is a ceiling, not a reservation, so the total is an upper bound on what
that profile can ask the host for -- not a prediction of steady-state use. A
stack with no declared limit contributes nothing and is reported separately,
because an undeclared limit is the one number that can silently exceed the
host: Docker will not stop it.

Sizing the analysis-plane workers, the dashboard/elk/keycloak backbone and the
VPS is deliberately out of scope, the same way the profile roster itself scopes
them (see the "Not covered here" note in the README).
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ops/swarm"))
import module_pins  # noqa: E402

PROFILES = ROOT / "deploy-profiles"

MEM_UNITS = {"K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}

# Profile entries that run as more than one stack, or under another name. Every
# other entry is sensor-<entry> or <entry>.
SEVERAL = {
    "canarytokens": ["canarytokens", "canarytokens-redis"],
    "cisco-asa-honeypot": ["sensor-cisco-asa"],
    "citrix-honeypot": ["sensor-citrix"],
    "conpot": [
        "sensor-conpot",
        "sensor-conpot-guardian",
        "sensor-conpot-iec104",
        "sensor-conpot-kamstrup",
        "sensor-conpot-s7-1200",
        "sensor-conpot-s7-1500",
    ],
    "dashboard": ["backend-api", "dashboard", "dashboard-sessions"],
    "elk": ["elasticsearch", "elk", "kibana"],
    "galah": ["galah-broker", "sensor-galah"],
    "http": ["sensor-api-honeypot", "sensor-http"],
    "rdp-honeypot": ["sensor-rdp"],
    "tanner": ["sensor-snare", "tanner", "tanner-redis"],
}


def to_bytes(value: str) -> int:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([KMGT]?)", str(value).strip(), re.I)
    if not m:
        return 0
    return int(float(m.group(1)) * MEM_UNITS.get(m.group(2).upper(), 1))


def declared_limits(text: str) -> tuple[float, int]:
    """Sum deploy.resources.limits over the services of one stack file."""
    import yaml  # only the sizes need it; --unknown runs without

    cpus, mem = 0.0, 0
    for service in yaml.safe_load(text)["services"].values():
        deploy = service.get("deploy") or {}
        limits = (deploy.get("resources") or {}).get("limits") or {}
        replicas = deploy.get("replicas", 1)
        cpus += float(limits.get("cpus", 0)) * replicas
        mem += to_bytes(limits.get("memory", "0")) * replicas
    return cpus, mem


def stack_names(entry: str) -> list[str]:
    """The stacks one profile line stands for, here or in a module; empty for an unknown name.

    Reads only files of this repository, so it needs neither the network nor PyYAML.
    """
    known = {p.parent.name for p in ROOT.glob("swarm/stacks/*/stack.yml")}
    known |= set(module_pins.stacks(ROOT))
    names = SEVERAL.get(entry) or [n for n in (f"sensor-{entry}", entry) if n in known]
    return names if all(n in known for n in names) else []


def stacks_for(entry: str) -> list[str]:
    """The text of the stack files one profile line stands for; an unknown name is an error."""
    if not (names := stack_names(entry)):
        raise SystemExit(f"{entry}: no stack under swarm/stacks or in modules/")
    return [module_pins.stack_text(ROOT, name) for name in names]


def profile_totals(path: Path) -> tuple[int, float, int, list[str]]:
    """(entries, cpus, memory bytes, entries without any limit)"""
    cpus, mem, undeclared = 0.0, 0, []
    entries = profile_entries(path)
    for entry in entries:
        limits = [declared_limits(text) for text in stacks_for(entry)]
        cpus += sum(c for c, _ in limits)
        mem += sum(m for _, m in limits)
        if not any(c or m for c, m in limits):
            undeclared.append(entry)
    return len(entries), cpus, mem, undeclared


def profile_entries(path: Path) -> list[str]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def main() -> int:
    if sys.argv[1:2] == ["--check"]:
        # For validate-deploy-profile.sh: which lines of one profile name no stack, and
        # which name a sensor (a stack that apiary-sensors owns).
        owners = module_pins.stacks(ROOT)
        for entry in profile_entries(Path(sys.argv[2])):
            if not (names := stack_names(entry)):
                print("unknown", entry)
            elif any(owners.get(name, ("",))[0] == "apiary-sensors" for name in names):
                print("sensor", entry)
        return 0
    for profile in sorted(PROFILES.glob("*.txt")):
        entries, cpus, mem, undeclared = profile_totals(profile)
        print(f"{profile.stem}: {entries} stacks, {cpus:.1f} cpus, {mem / 1024**3:.1f} GiB")
        if undeclared:
            print(f"  no declared limit: {', '.join(undeclared)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
