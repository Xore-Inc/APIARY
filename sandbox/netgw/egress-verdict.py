#!/usr/bin/env python3
"""egress-verdict.py: does the egress a run produced match its network mode?
(#4102 phase 3)

Reads the per-run capture of the egress bridge (netgw.py writes
egress-bridge.pcap for the real-network modes) and prints one JSON object:
what left, where it went, and whether that is what the mode allows.

  isolated, fakenet, mitm   nothing may have left: no capture, or an empty one.
  tor                       TCP only, and every destination is a Tor relay
                            (the relay list is read from the Tor client's own
                            cached consensus).
  guarded                   public destinations only, none of our own, no
                            blocked port, UDP only to NTP/QUIC or the logged
                            resolver's upstreams, ICMP echo only (plus the
                            unreachable errors the gateway's own kernel sends
                            back to a late reply).
  proxy                     same checks as guarded.

Stdlib only; reads files, changes nothing.

Usage: egress-verdict.py --mode MODE --netgw-dir DIR [--tor-consensus FILE]
                         [--upstreams "9.9.9.9 149.112.112.112"] [--deny-file FILE]
"""

import argparse
import ipaddress
import json
import re
import struct
import sys
from collections import Counter
from pathlib import Path

GATEWAY = "198.19.0.2"
PRIVATE = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
]
ABUSE_TCP = {
    22,
    23,
    2323,
    25,
    465,
    587,
    2525,
    135,
    137,
    138,
    139,
    445,
    1433,
    3306,
    5432,
    2375,
    2376,
    3389,
    5555,
    5900,
    5901,
    6379,
    9200,
    11211,
    27017,
    7547,
    853,
    37215,
    52869,
    49152,
    49153,
    60001,
    81,
    6660,
    6661,
    6662,
    6663,
    6664,
    6665,
    6666,
    6667,
    6668,
    6669,
    6697,
    7000,
}
UDP_ALLOWED = {123, 443}


def packets(path):
    """(proto, src, dst, sport, dport, flags) for each IPv4 packet of an Ethernet pcap."""
    data = Path(path).read_bytes()
    if len(data) < 24:
        return
    magic = struct.unpack("<I", data[:4])[0]
    if magic == 0xA1B2C3D4 or magic == 0xA1B23C4D:
        end = "<"
    elif struct.unpack(">I", data[:4])[0] in (0xA1B2C3D4, 0xA1B23C4D):
        end = ">"
    else:
        raise ValueError("not a classic pcap file")
    network = struct.unpack(end + "I", data[20:24])[0]
    if network != 1:
        raise ValueError(f"link type {network} is not Ethernet")
    pos = 24
    while pos + 16 <= len(data):
        incl = struct.unpack(end + "I", data[pos + 8 : pos + 12])[0]
        frame = data[pos + 16 : pos + 16 + incl]
        pos += 16 + incl
        if len(frame) < 34 or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        proto = ip[9]
        src = ".".join(str(b) for b in ip[12:16])
        dst = ".".join(str(b) for b in ip[16:20])
        sport = dport = flags = 0
        if proto in (6, 17) and len(ip) >= ihl + 4:
            sport, dport = struct.unpack(">HH", ip[ihl : ihl + 4])
            if proto == 6 and len(ip) >= ihl + 14:
                flags = ip[ihl + 13]
        icmp_type = ip[ihl] if proto == 1 and len(ip) > ihl else -1
        yield proto, src, dst, sport, dport, flags, icmp_type


def is_private(ip):
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in PRIVATE)


def relays(consensus):
    """Relay IPv4 addresses from a microdescriptor or full consensus ("r" lines)."""
    found = set()
    try:
        text = Path(consensus).read_text(errors="replace")
    except OSError:
        return found
    for line in text.splitlines():
        if line.startswith("r "):
            parts = line.split()
            for token in parts:
                if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", token):
                    found.add(token)
                    break
    return found


def deny_set(path):
    out = []
    if path:
        for line in Path(path).read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                try:
                    out.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    pass
    return out


def verdict(mode, pcap, consensus, upstreams, deny):
    result = {
        "mode": mode,
        "pcap": str(pcap) if pcap else "",
        "packets": 0,
        "reasons": [],
        "match": True,
    }
    if mode in ("isolated", "fakenet", "mitm"):
        count = sum(1 for _ in packets(pcap)) if pcap and Path(pcap).exists() else 0
        result.update(packets=count, expectation="no egress")
        if count:
            result["match"] = False
            result["reasons"].append(f"{count} packets left the gateway in a mode with no egress")
        return result
    if not pcap or not Path(pcap).exists():
        result.update(
            expectation="egress only through the mode's path", note="no egress capture present"
        )
        result["match"] = False
        result["reasons"].append("egress capture missing, so the egress cannot be verified")
        return result
    dst_ips, ports, protos = Counter(), Counter(), Counter()
    private = ours = abuse = other_proto = udp_bad = icmp_bad = 0
    for proto, src, dst, _sport, dport, flags, icmp_type in packets(pcap):
        result["packets"] += 1
        outbound = src == GATEWAY
        if not outbound and dst != GATEWAY:
            continue
        peer = dst if outbound else src
        protos[proto] += 1
        if proto not in (1, 6, 17):
            other_proto += 1
            continue
        if outbound:
            dst_ips[peer] += 1
            if is_private(peer):
                private += 1
            if any(ipaddress.ip_address(peer) in net for net in deny):
                ours += 1
            if proto == 6 and (flags & 0x02) and not (flags & 0x10) and dport in ABUSE_TCP:
                abuse += 1
            if proto == 6:
                ports[dport] += 1
            if proto == 17:
                ports[-dport] += 1
                if dport not in UDP_ALLOWED and not (dport == 53 and peer in upstreams):
                    udp_bad += 1
            if proto == 1 and icmp_type not in (8, 3):
                icmp_bad += 1
    result.update(
        destinations=len(dst_ips),
        top_destinations=dst_ips.most_common(10),
        tcp_dst_ports=sorted(((p, c) for p, c in ports.items() if p > 0), key=lambda x: -x[1])[:15],
        protocols={str(k): v for k, v in protos.items()},
    )
    reasons = result["reasons"]
    if mode == "tor":
        known = relays(consensus) if consensus else set()
        unmatched = sorted(ip for ip in dst_ips if ip not in known)
        result.update(
            expectation="TCP to Tor relays only",
            relays_in_consensus=len(known),
            unmatched=unmatched[:20],
            tor_relays_contacted=len(dst_ips) - len(unmatched),
        )
        if not known:
            reasons.append("the Tor consensus could not be read, so relay membership is unverified")
        if unmatched:
            reasons.append(f"{len(unmatched)} destinations are not Tor relays")
        if protos.get(17) or protos.get(1) or other_proto:
            reasons.append("non-TCP packets left the gateway in tor mode")
        if private or ours:
            reasons.append("packets addressed to private or own addresses left the gateway")
    else:
        result.update(expectation="public destinations only, no blocked ports, UDP/ICMP restricted")
        if private:
            reasons.append(f"{private} packets to private addresses")
        if ours:
            reasons.append(f"{ours} packets to our own addresses")
        if abuse:
            reasons.append(f"{abuse} connection attempts to blocked ports")
        if udp_bad:
            reasons.append(f"{udp_bad} UDP packets outside NTP/QUIC/resolver")
        if icmp_bad or other_proto:
            reasons.append(
                "ICMP other than echo or an unreachable error, or a non TCP/UDP/ICMP protocol, left the gateway"
            )
    result["match"] = not reasons
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", required=True)
    parser.add_argument("--netgw-dir", required=True)
    parser.add_argument("--tor-consensus", default="")
    parser.add_argument("--upstreams", default="9.9.9.9 149.112.112.112")
    parser.add_argument("--deny-file", default="")
    args = parser.parse_args()
    pcap = Path(args.netgw_dir) / "egress-bridge.pcap"
    consensus = args.tor_consensus
    result = verdict(
        args.mode, pcap, consensus, set(args.upstreams.split()), deny_set(args.deny_file)
    )
    print(json.dumps(result, indent=1))
    return 0 if result["match"] else 1


if __name__ == "__main__":
    sys.exit(main())
