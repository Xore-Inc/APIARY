#!/usr/bin/env python3
"""Fail if the hub firewall would drop a declared or live WG-published port."""

import re
import sys
from pathlib import Path

import yaml  # Already used by the repository's Compose checks.

root = Path(__file__).resolve().parents[2]
allowlist = Path(__file__).with_name("hosts") / "homeserver-wg-ports.txt"
allowed = {
    tuple(line.split())
    for line in allowlist.read_text().splitlines()
    if line and not line.startswith("#")
}
required: set[tuple[str, ...]] = set()


for path in (root / "arcane/home").rglob("compose.y*ml"):
    for service in (yaml.safe_load(path.read_text()).get("services") or {}).values():
        for spec in service.get("ports", []) or []:
            if not isinstance(spec, str):
                raise ValueError(f"unsupported Compose port in {path}: {spec!r}")
            spec = re.sub(r"\$\{[^}:]+:-([^}]+)\}", r"\1", spec)
            if "${" in spec:
                raise ValueError(f"unresolved Compose port in {path}: {spec}")
            host, published, target = spec.rsplit(":", 2)
            if host in {"10.8.0.2", "0.0.0.0"}:  # noqa: S104 - compares a compose bind address
                required.add((target.partition("/")[2] or "tcp", published))

# Every port the relay dials here (#3219: a rule without its row reaches nothing).
stack = yaml.safe_load((root / "swarm/stacks/vps-portbridge/stack.yml").read_text())
for line in stack["services"]["portbridge"]["environment"]:
    if line.startswith("RULES="):
        for rule in line.removeprefix("RULES=").split():
            proto, _public, address, published = rule.split(":")[:4]
            if address == "10.8.0.2":
                required.add((proto, published))

if len(sys.argv) > 2:
    raise SystemExit("usage: check-home-wg-ports.py [live-ports-file]")
if len(sys.argv) == 2:
    live: set[tuple[str, ...]] = {
        tuple(line.split()) for line in Path(sys.argv[1]).read_text().splitlines()
    }
    # Wildcard pentagi terminal ports have no documented hub consumer (#3604).
    live -= {("tcp", "28012"), ("tcp", "28013")}
    required |= live

missing = sorted(required - allowed)
if missing:
    print(
        "Missing WG-published ports:",
        *[f"{proto}/{port}" for proto, port in missing],
        sep="\n",
        file=sys.stderr,
    )
    sys.exit(1)
print(f"WG allowlist covers {len(required)} required ports")
