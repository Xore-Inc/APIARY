#!/usr/bin/env python3
"""Alarm when PCAP stops reaching Arkime (#4353).

pcap-sync copies closed Suricata pcaps from the VPS (sshfs) into arkime-raw,
where arkime-capture imports them. The newest file on each side is compared:
the VPS side fresh and arkime-raw stale is a pcap-sync failure (on 2026-12-04
the container died in a VPS outage and nothing restarted it, so Arkime got no
packets from 11:31 to 13:20Z); both stale is the VPS side (Suricata or the
mount). The watchdog timer (scripts/pcap-sync-watchdog.sh) restarts a stopped
pcap-sync; this watch is the alarm for whatever the watchdog cannot fix.

Only recordings count: files whose name matches the rule the copier uses
(swarm/stacks/elk/configs/pcap-recording.ere). An empty folder and one that
cannot be read are reported apart, and neither gives the all-clear.

One open issue labelled `pcap-flow-alarm` (plus `ops`) while the flow is
stale, a comment only when its state changes, closed when pcaps flow again.
Runs from .github/workflows/feed-freshness-watch.yml on the honeypot-home
deploy runner (both directories are world-readable).

Exit status: 0 flowing, 1 stalled.
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
import pathlib
import re
import sys

LABEL = "pcap-flow-alarm"
PCAP_SRC = "/opt/stacks/apiary/logs/suricata/pcap"
PCAP_DST = "/opt/stacks/apiary/logs/arkime-raw"
# Same layout in the checkout and under /usr/local/libexec/apiary-watch.
RULE_FILE = (
    pathlib.Path(__file__).resolve().parents[1] / "swarm/stacks/elk/configs/pcap-recording.ere"
)

_spec = importlib.util.spec_from_file_location(
    "ffw", os.path.join(os.path.dirname(os.path.abspath(__file__)), "feed-freshness-watch.py")
)
ffw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ffw)


def newest_recording(path: str, rule: re.Pattern) -> tuple[str, float | None]:
    """("ok", newest mtime), ("empty", None) or ("unreadable", None).

    A listing that fails part way counts as unreadable; what it had returned
    says nothing about the newest file.
    """
    newest = None
    try:
        with os.scandir(path) as it:
            for e in it:
                if not rule.fullmatch(e.name):
                    continue
                try:
                    if e.is_file(follow_symlinks=False):
                        m = e.stat(follow_symlinks=False).st_mtime
                        newest = m if newest is None or m > newest else newest
                except FileNotFoundError:
                    continue  # removed by retention while we listed
    except OSError:
        return "unreadable", None
    return ("empty", None) if newest is None else ("ok", newest)


def assess_pcap(now: dt.datetime, src: str, dst: str, max_age_min: float) -> dict:
    ts = now.timestamp()
    rule = re.compile(RULE_FILE.read_text().strip())
    s_read, s = newest_recording(src, rule)
    d_read, d = newest_recording(dst, rule)
    s_age = None if s is None else (ts - s) / 60
    d_age = None if d is None else (ts - d) / 60
    # The first 20 characters of a reason tell the states apart (main).
    if d_read == "unreadable":
        state, why = "stale", "arkime-raw cannot be read"
    elif s_read == "unreadable":
        state, why = "stale", "the VPS side cannot be read: the sshfs mount"
    elif d_age is not None and d_age <= max_age_min:
        state, why = "fresh", ""
    elif s_age is not None and s_age <= max_age_min:
        state, why = (
            "stale",
            "the VPS side still writes pcaps but none reached arkime-raw: pcap-sync is down or wedged",
        )
    else:
        state, why = "stale", "no new pcap on either side: Suricata on the VPS or the sshfs mount"
    return {
        "state": state,
        "reason": why,
        "source": s_read,
        "dest": d_read,
        "source_age_min": round(s_age, 1) if s_age is not None else None,
        "dest_age_min": round(d_age, 1) if d_age is not None else None,
        "max_age_min": max_age_min,
    }


def newest_text(read: str, age: float | None) -> str:
    if read == "ok":
        return f"{age} min old"
    return "none there" if read == "empty" else "cannot be read"


def pcap_body(p: dict) -> str:
    return "\n".join(
        [
            "PCAP flow (#4353): arkime-raw has received no new pcap for longer than the window.",
            "",
            f"- newest pcap on the VPS side (sshfs): {newest_text(p['source'], p['source_age_min'])}",
            f"- newest pcap in arkime-raw: {newest_text(p['dest'], p['dest_age_min'])} (window {p['max_age_min']} min)",
            f"- reading: {p['reason']}",
            "",
            "Check `docker service ps elk_pcap-sync`, `systemctl status apiary-pcap-sync-watchdog` and the sshfs mount "
            "(docs/SENSORS.md, pcap-sync).",
        ]
    )


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--pcap-src", default=PCAP_SRC)
    p.add_argument("--pcap-dst", default=PCAP_DST)
    p.add_argument("--max-age-min", type=float, default=60)
    p.add_argument("--dry-run", action="store_true")
    a = p.parse_args(argv)
    now = dt.datetime.now(dt.UTC)
    pc = assess_pcap(now, a.pcap_src, a.pcap_dst, a.max_age_min)
    stale = [f"pcap:{pc['reason'][:20]}"] if pc["state"] == "stale" else []
    pc["action"] = ffw.sync_issue(
        LABEL, "PCAP flow stalled: no new pcap in arkime-raw", stale, pcap_body(pc), a.dry_run
    )
    print(json.dumps(pc, indent=1))
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
