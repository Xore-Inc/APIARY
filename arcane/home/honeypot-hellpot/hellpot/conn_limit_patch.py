#!/usr/bin/env python3
"""Lift HellPot's per-client connection cap to its overall one.

internal/http/router.go hard-codes `MaxConnsPerIP: 10`. That is meant per
attacker, but every connection reaches this sensor from one address, the
WireGuard tunnel peer (portbridge on the raw door, socat on the proxied one),
so the cap was 10 connections for all attackers together. A tarpit holds a
connection for as long as the client stays, so the cap filled and fasthttp
refused the next clients before HellPot logged a request (246 refusals from
2026-10-18 to 2026-12-21, "The number of connections from 10.8.0.1 exceeds
MaxConnsPerIP=10").

`Concurrency: config.MaxWorkers` (256 by default) stays the limit, so one
constant bounds the sensor.

Same shape as router_patch.py: an exact-match replacement at image build time
that fails the build when upstream's line changes.
"""

from pathlib import Path

TARGET = Path("/build/internal/http/router.go")

OLD = "MaxConnsPerIP:      10,"
NEW = "MaxConnsPerIP:      config.MaxWorkers,"


def main():
    text = TARGET.read_text()
    if NEW in text:
        return  # already patched
    count = text.count(OLD)
    if count != 1:
        raise SystemExit(f"conn_limit_patch.py: expected exactly 1 match, found {count}")
    TARGET.write_text(text.replace(OLD, NEW, 1))


if __name__ == "__main__":
    main()
