#!/usr/bin/env python3
"""Per-interface summary of a detonation's `tcpdump -i any` capture (#4047).

The runner captures the sandbox subnet on every host interface while the
guest runs. Sandbox traffic belongs on the bridge and on the guest's own tap;
a packet from the subnet on any other interface (an uplink, WireGuard, a
Docker bridge) is egress.

`tcpdump -r` cannot be trusted for the interface name: it resolves the
capture's interface index at read time, and the guest's tap no longer exists
then (it prints "?"). This reads the index straight from each packet's
LINKTYPE_LINUX_SLL2 header and names it from `ip -o link` snapshots taken
while the guest was running. An index no snapshot names counts as egress, so
an unknown interface can never be read as harmless.

Usage: egress-summary.py PCAP --allowed NAME[,NAME] --links FILE [--links FILE] --cap N
Writes one JSON object to stdout. Stdlib only; reads a root-owned capture of
attacker traffic, so it parses headers only and never the payload.
"""

import argparse
import json
import re
import struct
import sys

LINKTYPE_LINUX_SLL2 = 276


def interface_names(paths):
    names = {}
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    match = re.match(r"^(\d+):\s+([^:@\s]+)", line)
                    if match:
                        names.setdefault(int(match.group(1)), match.group(2))
        except OSError:
            continue
    return names


def packets_by_ifindex(path):
    counts = {}
    total = 0
    with open(path, "rb") as handle:
        header = handle.read(24)
        if len(header) < 24:
            return counts, total
        magic = header[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise ValueError("not a pcap file")
        linktype = struct.unpack(endian + "I", header[20:24])[0] & 0x0FFFFFFF
        if linktype != LINKTYPE_LINUX_SLL2:
            raise ValueError(f"link type {linktype}, expected LINUX_SLL2 ({LINKTYPE_LINUX_SLL2})")
        while True:
            record = handle.read(16)
            if len(record) < 16:
                break
            incl_len = struct.unpack(endian + "I", record[8:12])[0]
            data = handle.read(incl_len)
            if len(data) < incl_len:
                break
            total += 1
            # SLL2: protocol (2), reserved (2), interface index (4, network order), ...
            ifindex = struct.unpack(">I", data[4:8])[0] if len(data) >= 8 else -1
            counts[ifindex] = counts.get(ifindex, 0) + 1
    return counts, total


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    parser.add_argument(
        "--allowed",
        required=True,
        help="comma-separated interface names where sandbox traffic belongs",
    )
    parser.add_argument(
        "--links", action="append", default=[], help="`ip -o link` snapshot (repeatable)"
    )
    parser.add_argument("--cap", type=int, default=0, help="packet cap the capture ran with")
    parser.add_argument("--filter", default="")
    args = parser.parse_args(argv)
    allowed = {name for name in args.allowed.split(",") if name}
    names = interface_names(args.links)
    try:
        counts, total = packets_by_ifindex(args.pcap)
        error = ""
    except (OSError, ValueError) as exc:
        counts, total, error = {}, 0, str(exc)
    by_interface = {}
    off_bridge = 0
    for ifindex, count in sorted(counts.items()):
        name = names.get(ifindex, f"ifindex-{ifindex}")
        by_interface[name] = by_interface.get(name, 0) + count
        if name not in allowed:
            off_bridge += count
    summary = {
        "packets": total,
        "off_bridge_packets": off_bridge,
        "by_interface": by_interface,
        "allowed_interfaces": sorted(allowed),
        "truncated": bool(args.cap and total >= args.cap),
        "packet_cap": args.cap,
        "snaplen": 256,
        "filter": args.filter,
    }
    if error:
        # An unreadable capture is not evidence of zero egress.
        summary["error"] = error
        summary["off_bridge_packets"] = -1
    json.dump(summary, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
