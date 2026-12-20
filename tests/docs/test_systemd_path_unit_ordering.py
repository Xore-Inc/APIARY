#!/usr/bin/env python3
"""No boot ordering cycles through a .path unit (#3742, upgrade 2026-12-20).

With default dependencies a .path unit is ordered Before=paths.target, which
basic.target waits for, and every ordinary service is ordered After=basic.target.
So a .path unit that is After= a service, or a service that is Before= a .path
unit, closes a cycle. systemd breaks it at boot by deleting an arbitrary start
job: firewalld on 2026-11-13 (#3742); docker, wg-quick@wg0, firewalld and the
sandbox isolation tables on 2026-12-20. Ordering belongs on the triggered
.service, which runs later and can wait for anything.
"""

import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _units(suffix):
    out = subprocess.run(
        ["git", "ls-files", f"*{suffix}"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.split()
    return [ROOT / p for p in out]


def _unit_section(path):
    """Directives of the [Unit] section as (key, values) pairs."""
    pairs, section = [], None
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("["):
            section = line
            continue
        if section == "[Unit]" and "=" in line:
            key, value = line.split("=", 1)
            pairs.append((key.strip(), value.split()))
    return pairs


def _default_deps(pairs):
    return not any(k == "DefaultDependencies" and v == ["no"] for k, v in pairs)


def test_path_units_are_not_ordered_after_services():
    bad = []
    for unit in _units(".path"):
        pairs = _unit_section(unit)
        if not _default_deps(pairs):
            continue
        for key, values in pairs:
            if key == "After":
                bad += [
                    f"{unit.relative_to(ROOT)}: After={v}" for v in values if v.endswith(".service")
                ]
    assert bad == [], "order the triggered .service instead:\n" + "\n".join(bad)


def test_services_are_not_ordered_before_path_units():
    bad = []
    for unit in _units(".service"):
        pairs = _unit_section(unit)
        if not _default_deps(pairs):
            continue
        for key, values in pairs:
            if key == "Before":
                bad += [
                    f"{unit.relative_to(ROOT)}: Before={v}" for v in values if v.endswith(".path")
                ]
    assert bad == [], "order before the triggered .service instead:\n" + "\n".join(bad)
