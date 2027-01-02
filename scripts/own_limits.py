"""Limits whose range is public and whose value is not: whoever knows the value knows
how far he can go.

The value comes from a private file of the host. One that is missing there or outside
its range is named, and a value of this installation's own takes its place: drawn once
from the lower quarter of the range and kept, so it is never "no limit" and never the
same everywhere. vps/portbridge/limits.go and ops/firewall/home-uplink-share.sh do the
same for theirs."""

from __future__ import annotations

import random
import sys
from collections.abc import Mapping
from pathlib import Path
from tempfile import NamedTemporaryFile

Ranges = Mapping[str, tuple[int, int]]


def settings(path: Path) -> dict[str, str]:
    """NAME=number lines; # starts a comment. Empty when there is no such file."""
    try:
        text = path.read_text()
    except FileNotFoundError:
        return {}
    except OSError:
        print(f"{path} cannot be read", file=sys.stderr)
        return {}
    pairs = (line.split("#")[0].partition("=") for line in text.splitlines())
    return {name.strip(): value.strip() for name, sep, value in pairs if sep}


def limits(wanted: Ranges, given: Mapping[str, str], own_path: Path) -> dict[str, int]:
    """Never prints a value."""

    def within(source: Mapping[str, str], name: str) -> int | None:
        value = source.get(name, "")
        low, high = wanted[name]
        return int(value) if value.isdecimal() and low <= int(value) <= high else None

    out, own, drawn = {}, settings(own_path), False
    for name, (low, high) in wanted.items():
        value = within(given, name)
        if value is None:
            print(
                f"{name} is missing in the private settings or outside {low} to {high}, "
                "using this installation's own value",
                file=sys.stderr,
            )
            value = within(own, name)
        if value is None:
            value = random.SystemRandom().randint(low, low + (high - low) // 4)
            own[name], drawn = str(value), True
        out[name] = value
    if drawn:
        try:
            # Made with mode 0600.
            with NamedTemporaryFile("w", dir=own_path.parent, delete=False) as new:
                new.writelines(f"{name}={value}\n" for name, value in own.items())
            Path(new.name).replace(own_path)
        except OSError:
            print(f"own values cannot be kept in {own_path}", file=sys.stderr)
    return out
