#!/usr/bin/env python3
"""netgw.py: per-run network modes for the detonation bridges (#4102 phase 3).

One gateway per detonation bridge. The guest's only neighbour on the bridge is
a container on an internal macvlan (the gateway); what that container does with
the guest's packets is the network mode:

  isolated  INetSim only (the default; run-linux-sample.sh / CAPE keep their
            own path for it, this tool only gates it).
  fakenet   INetSim "rich" profile: every INetSim service plus a catch-all
            that answers any address and any port (nft redirect in the gateway
            namespace).
  mitm      INetSim plus mitmproxy in transparent mode: the guest's TLS is
            decrypted with a long-lived CA that is installed in the golden
            images; per-run SSL key log and decoded HTTP flows.
  tor       Egress only through a Tor client (transparent proxy mode) with an
            exit-country choice. Nothing else leaves.
  guarded   Real internet through one controlled path: per-run pps/bps and
            connection-rate limits, abuse ports blocked, DNS through our own
            logged resolver, a per-run time cap, a kill switch. Optional
            mitmproxy in front (tls_intercept).
  proxy     Provider mode (VPN or proxy a person configures). Ships disabled.

Layers, so that one failing layer is not a breach:
  1. gateway namespace (nft table inet sbx_gw, applied from the host with
     nsenter; the containers carry no NET_ADMIN): anti-spoof, private and own
     address deny, abuse ports, rate limits, redirects.
  2. host egress guard (table inet honeypot_sandbox_egress, priority -300):
     nothing leaves the egress bridge unless the gateway address is in the
     `armed` set (entries expire: the per-run time cap), never to private or
     own addresses, never through another uplink. A packet that reaches this
     layer and is dropped means layer 1 leaked: that is the alert.
  3. the bridge isolation tables that already exist (linux-isolation.sh,
     bridge-isolation.sh): the guest still cannot reach any host socket.

Stdlib only. Run as root. Never prints credentials.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

VERSION = 1

# --- paths ---------------------------------------------------------------------------

LIBEXEC = Path(os.environ.get("NETGW_LIBEXEC", "/usr/local/libexec/honeypot-sandbox"))
CONF_FILE = Path(os.environ.get("NETGW_CONF", "/etc/honeypot-sandbox/netgw.conf"))
CONF_DIR = CONF_FILE.parent
CA_DIR = Path(os.environ.get("NETGW_CA_DIR", str(CONF_DIR / "ca")))
PROVIDERS_DIR = Path(os.environ.get("NETGW_PROVIDERS_DIR", str(CONF_DIR / "providers.d")))
STATE_DIR = Path(os.environ.get("NETGW_STATE_DIR", "/var/lib/honeypot-sandbox/netgw"))
RUN_STATE_DIR = Path(os.environ.get("NETGW_RUN_DIR", "/run/honeypot-sandbox"))
KILL_FLAG = STATE_DIR / "killed"
GUARD_TABLE = "honeypot_sandbox_egress"
GW_TABLE = "sbx_gw"

# The images the gateways run. rebuild-netgw-images.sh points these at its candidate images
# (SBX_NETGW_IMAGE / SBX_INETSIM_IMAGE) so the mode gates prove a rebuilt image before it takes
# the :local tag; the proof binds image IDs, so it stays valid once the same image is tagged :local.
NETGW_IMAGE = os.environ.get("SBX_NETGW_IMAGE") or "honeypot-sandbox-netgw:local"
INETSIM_IMAGE = os.environ.get("SBX_INETSIM_IMAGE") or "honeypot-sandbox-inetsim:local"
EGRESS_NET = "sbx-egress"
EGRESS_BRIDGE = "br-sbxegr"
EGRESS_SUBNET = "198.19.0.0/24"
EGRESS_HOST_IP = "198.19.0.1"
EGRESS_GW_IP = "198.19.0.2"

UID_MITM = 1100
UID_DNS = 1101

MODES = ("isolated", "fakenet", "mitm", "tor", "guarded", "proxy")
REAL_NET_MODES = ("tor", "guarded", "proxy")

# Exit countries a run may ask for. A small fixed list: it is validated on the
# host as well as by the backend, and nothing in it is a shell or torrc
# metacharacter.
TOR_COUNTRIES = (
    "any",
    "at",
    "ca",
    "ch",
    "cz",
    "de",
    "es",
    "fi",
    "fr",
    "gb",
    "ie",
    "is",
    "it",
    "nl",
    "no",
    "pl",
    "ro",
    "se",
    "us",
)

# Everything an internet-bound packet from a sample must never be sent to:
# RFC 1918, CGNAT (overlay/VPN ranges), loopback, link-local (cloud metadata),
# the benchmarking range both sandbox subnets live in, documentation ranges,
# multicast and reserved.
PRIVATE4 = (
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

# TCP destination ports blocked in every real-network mode (see
# docs/sandbox/network-modes.md for the reason behind each group).
ABUSE_TCP_BASE = (
    22,  # SSH brute force
    23,
    2323,  # telnet scanning (Mirai, Mozi families)
    25,
    465,
    587,
    2525,  # SMTP and submission: spam
    135,
    137,
    138,
    139,
    445,  # RPC, NetBIOS, SMB: worms (WannaCry, Conficker)
    1433,
    3306,
    5432,  # SQL servers
    2375,
    2376,  # Docker API
    3389,  # RDP
    5555,  # Android Debug Bridge
    5900,
    5901,  # VNC
    6379,
    9200,
    11211,
    27017,  # Redis, Elasticsearch, Memcached, MongoDB
    7547,  # TR-069 (router hijacking)
    37215,
    52869,
    49152,
    49153,
    60001,
    81,  # IoT exploit and UPnP ports (Huawei HG532, Realtek SDK, UPnP SOAP,
    # camera web panels): what a Mozi sample scanned in the first guarded detonation
    853,  # DNS over TLS: DNS must go through the logged resolver
)
ABUSE_TCP_IRC = (6660, 6661, 6662, 6663, 6664, 6665, 6666, 6667, 6668, 6669, 6697, 7000)
# UDP is closed except NTP and QUIC (plus DNS, which is redirected to the
# logged resolver before this rule sees it).
UDP_ALLOWED = (123, 443)

DEFAULTS = {
    "SBX_EGRESS_UPLINK": "ens9f0",
    "SBX_GUARD_PPS": "1500",
    "SBX_GUARD_MBPS": "2",
    "SBX_GUARD_NEW_CONN_PER_SEC": "20",
    "SBX_GUARD_NEW_CONN_BURST": "40",
    "SBX_BLOCK_IRC": "1",
    "SBX_DNS_UPSTREAMS": "9.9.9.9 149.112.112.112",
    "SBX_TIME_CAP_MAX_SECONDS": "900",
    "SBX_DENY_EXTRA": "",
    "SBX_COLLECT_PCAP_PACKETS": "500000",
}


class NetgwError(Exception):
    pass


def log(message: str) -> None:
    print(message, flush=True)


# --- profiles -------------------------------------------------------------------------


@dataclass(frozen=True)
class Profile:
    name: str
    bridge: str
    subnet: str
    gw_ip: str
    guest_ip: str
    docker_net: str
    net_managed: bool
    ipam_gateway: str
    gate: tuple[str, ...]
    gw_container: str
    legacy_container: str = ""
    restore: tuple[str, ...] = ()
    dns_port_note: str = ""

    @property
    def gw_base(self) -> str:
        return self.gw_container


PROFILES = {
    "linux": Profile(
        name="linux",
        bridge="virbr-hpsbx",
        subnet="198.18.0.0/24",
        gw_ip="198.18.0.1",
        guest_ip="198.18.0.2",
        docker_net="sbx-net-linux",
        net_managed=True,
        ipam_gateway="198.18.0.254",
        gate=(str(LIBEXEC / "linux-isolation.sh"), "verify"),
        gw_container="sbx-gw-linux",
    ),
    "cape": Profile(
        name="cape",
        bridge="virbr-cape",
        subnet="10.40.50.0/24",
        gw_ip="10.40.50.2",
        guest_ip="10.40.50.50",
        docker_net="honeypot-cape-inetsim_cape-sandbox",
        net_managed=False,
        ipam_gateway="10.40.50.254",
        gate=(str(LIBEXEC / "bridge-isolation.sh"), "verify", "cape"),
        gw_container="sbx-gw-cape",
        legacy_container="sbx-cape-inetsim",
        restore=("systemctl", "restart", "honeypot-cape-inetsim.service"),
    ),
    "ghosts": Profile(
        name="ghosts",
        bridge="virbr-ghosts",
        subnet="10.20.30.0/24",
        gw_ip="10.20.30.2",
        guest_ip="10.20.30.50",
        docker_net="honeypot-ghosts-dhcp_ghosts-sandbox",
        net_managed=False,
        ipam_gateway="10.20.30.254",
        gate=(str(LIBEXEC / "bridge-isolation.sh"), "verify", "ghosts"),
        gw_container="sbx-gw-ghosts",
    ),
    # #4227: the Windows sandbox (win11-sandbox and the other images on virbr-sandbox).
    # Isolated mode is the long-running INetSim of honeypot-windows-gateway.service at
    # the same address; a run's gateway replaces it and the service is restarted after.
    "windows": Profile(
        name="windows",
        bridge="virbr-sandbox",
        subnet="10.10.10.0/24",
        gw_ip="10.10.10.1",
        guest_ip="10.10.10.2",
        docker_net="honeypot-windows-gateway_windows-sandbox",
        net_managed=False,
        ipam_gateway="10.10.10.253",
        gate=(str(LIBEXEC / "bridge-isolation.sh"), "verify", "windows"),
        gw_container="sbx-gw-windows",
        legacy_container="sbx-windows-inetsim",
        restore=("systemctl", "restart", "honeypot-windows-gateway.service"),
    ),
}

ROUTE_OF_PROFILE = {"linux": "linux-sandbox", "cape": "cape", "windows": "windows-sandbox"}

# Libvirt domains a run on each bridge can be: the kill switch destroys them.
SANDBOX_DOMAINS = (
    "win11-cape",
    "win11-ghosts",
    "win11-sandbox",
    "win10-sandbox",
    "server2025-sandbox",
)

# --- config -----------------------------------------------------------------------------


def load_config(path: Path | None = None) -> dict[str, str]:
    """KEY=VALUE lines, root-owned file, never sourced by a shell."""
    cfg = dict(DEFAULTS)
    path = path or CONF_FILE
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if key in DEFAULTS:
                cfg[key] = value.strip().strip('"').strip("'")
    return cfg


def cfg_int(cfg: dict[str, str], key: str, low: int, high: int) -> int:
    try:
        value = int(cfg[key])
    except ValueError as error:
        raise NetgwError(f"{key} is not a number") from error
    if not low <= value <= high:
        raise NetgwError(f"{key} must be between {low} and {high}")
    return value


def abuse_tcp_ports(cfg: dict[str, str]) -> list[int]:
    ports = list(ABUSE_TCP_BASE)
    if cfg.get("SBX_BLOCK_IRC", "1") != "0":
        ports += list(ABUSE_TCP_IRC)
    return sorted(set(ports))


def parse_cidrs(text: str) -> list[str]:
    out = []
    for token in re.split(r"[\s,]+", text.strip()):
        if not token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError as error:
            raise NetgwError(f"not an address or network: {token!r}") from error
        if net.version != 4:
            continue
        out.append(str(net))
    return out


# --- shell helpers ---------------------------------------------------------------------


def run(
    argv: list[str], *, check: bool = True, timeout: int = 60, input_text: str | None = None
) -> subprocess.CompletedProcess:
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, input=input_text)
    if check and proc.returncode != 0:
        raise NetgwError(
            f"{' '.join(shlex.quote(a) for a in argv[:4])} failed: {(proc.stderr or proc.stdout).strip()[:400]}"
        )
    return proc


def docker(*args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    return run(["docker", *args], check=check, timeout=timeout)


def now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_text(*parts: str) -> str:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part.encode())
        digest.update(b"\0")
    return digest.hexdigest()


# --- nft rendering (pure) ----------------------------------------------------------------


def nft_set(values) -> str:
    return ", ".join(str(v) for v in values)


def wg_endpoints() -> list[str]:
    """Public endpoints of every WireGuard peer: our own infrastructure.
    Fails closed: when `wg` itself fails, the endpoints are unknown, and an
    error is raised rather than an empty list taken for "no tunnels" (#4394)."""
    out = []
    proc = run(["wg", "show", "all", "endpoints"], check=False)
    if proc.returncode != 0:
        raise NetgwError(
            f"wg show all endpoints failed: {(proc.stderr or proc.stdout).strip()[:200]}"
        )
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and re.match(r"^\d+\.\d+\.\d+\.\d+:\d+$", parts[2]):
            out.append(parts[2].rsplit(":", 1)[0])
    return sorted(set(out))


def ours_addresses(cfg: dict[str, str]) -> list[str]:
    """Addresses the sandbox must never reach even though they are public:
    the WireGuard peers' endpoints (our VPS) and the operator's own list."""
    items = [f"{ip}/32" for ip in wg_endpoints()]
    items += parse_cidrs(cfg.get("SBX_DENY_EXTRA", ""))
    return sorted(set(items))


def render_host_guard(
    cfg: dict[str, str], ours: list[str], abuse_ports: list[int] | None = None
) -> str:
    """The host egress guard. Priority -300 runs ahead of Docker and firewalld;
    a drop here is final. Only the gateway's egress address may send, and only
    while it is in `armed` (entries carry a timeout: the per-run time cap)."""
    uplink = cfg["SBX_EGRESS_UPLINK"]
    abuse = nft_set(abuse_ports if abuse_ports is not None else abuse_tcp_ports(cfg))
    elements = f"\n    elements = {{ {nft_set(ours)} }}" if ours else ""
    return f"""table inet {GUARD_TABLE} {{
  set armed {{
    type ipv4_addr
    flags timeout
  }}
  set private4 {{
    type ipv4_addr
    flags interval
    elements = {{ {nft_set(PRIVATE4)} }}
  }}
  set ours4 {{
    type ipv4_addr
    flags interval{elements}
  }}
  set abuse_tcp {{
    type inet_service
    elements = {{ {abuse} }}
  }}

  chain input {{
    type filter hook input priority -300; policy accept;
    iifname "{EGRESS_BRIDGE}" counter drop comment "host-input"
  }}

  chain forward {{
    type filter hook forward priority -300; policy accept;
    oifname "{EGRESS_BRIDGE}" ct state established,related return
    oifname "{EGRESS_BRIDGE}" counter drop comment "inbound-initiated"
    iifname "{EGRESS_BRIDGE}" ip saddr != @armed counter drop comment "unarmed"
    iifname "{EGRESS_BRIDGE}" ip daddr @private4 counter drop comment "private-dst"
    iifname "{EGRESS_BRIDGE}" ip daddr @ours4 counter drop comment "ours-dst"
    iifname "{EGRESS_BRIDGE}" oifname != "{uplink}" counter drop comment "wrong-uplink"
    iifname "{EGRESS_BRIDGE}" meta l4proto != {{ tcp, udp, icmp }} counter drop comment "protocol"
    iifname "{EGRESS_BRIDGE}" tcp dport @abuse_tcp counter drop comment "abuse-tcp"
    iifname "{EGRESS_BRIDGE}" limit rate over 6000/second burst 200 packets counter drop comment "pps"
  }}
}}
"""


@dataclass
class GwPlan:
    profile: Profile
    mode: str
    guest_if: str = "eth0"
    egress_if: str = "eth1"
    tls_intercept: bool = False
    tor_country: str = "any"
    pps: int = 1500
    mbps: int = 2
    conn_rate: int = 20
    conn_burst: int = 40
    abuse: list[int] = field(default_factory=list)
    ours: list[str] = field(default_factory=list)
    dns_upstreams: list[str] = field(default_factory=list)
    vpn_if: str = ""

    @property
    def real_net(self) -> bool:
        return self.mode in REAL_NET_MODES

    @property
    def intercept(self) -> bool:
        return self.mode == "mitm" or (self.mode == "guarded" and self.tls_intercept)


# Ports INetSim answers on, by the rich profile: the catch-all redirect keeps
# these as they are and sends every other port to the dummy services.
INETSIM_TCP = (7, 9, 13, 17, 19, 21, 25, 37, 53, 79, 80, 110, 113, 443, 465, 990, 995, 6667)
INETSIM_UDP = (7, 9, 13, 17, 19, 37, 53, 69, 123, 514)
MITM_PORT = 8080
DNS_PORT = 5353
TOR_TRANS_PORT = 9040
INTERCEPT_PORTS = (80, 443, 8080, 8443)


def render_gateway(plan: GwPlan) -> str:
    """The nft table loaded into the gateway namespace."""
    p = plan.profile
    g, e = plan.guest_if, plan.egress_if
    guest, gw = p.guest_ip, p.gw_ip
    real = plan.real_net
    lines: list[str] = []
    add = lines.append
    add(f"table inet {GW_TABLE} {{")
    add(
        "  set private4 {\n    type ipv4_addr\n    flags interval\n    elements = { "
        + nft_set(PRIVATE4)
        + " }\n  }"
    )
    ours = f"\n    elements = {{ {nft_set(plan.ours)} }}" if plan.ours else ""
    add("  set ours4 {\n    type ipv4_addr\n    flags interval" + ours + "\n  }")
    add(
        "  set abuse_tcp {\n    type inet_service\n    elements = { "
        + nft_set(plan.abuse or [0])
        + " }\n  }"
    )
    add(
        "  set served_tcp {\n    type inet_service\n    elements = { "
        + nft_set(INETSIM_TCP)
        + " }\n  }"
    )
    add(
        "  set served_udp {\n    type inet_service\n    elements = { "
        + nft_set(INETSIM_UDP)
        + " }\n  }"
    )

    # 1. stateless guard on arrival, before NAT and conntrack
    add("  chain guard {")
    add("    type filter hook prerouting priority raw; policy accept;")
    add(f'    iifname "{g}" fib daddr type {{ broadcast, multicast }} drop')
    add(f'    iifname "{g}" meta nfproto ipv6 counter drop comment "ipv6"')
    add(f'    iifname "{g}" ip saddr != {{ {guest}, 0.0.0.0 }} counter drop comment "spoof"')
    if real:
        add(
            f'    iifname "{g}" ip daddr != {gw} ip daddr @private4 counter drop comment "private-dst"'
        )
        add(f'    iifname "{g}" ip daddr @ours4 counter drop comment "ours-dst"')
        add(f'    iifname "{g}" tcp dport @abuse_tcp counter drop comment "abuse-tcp"')
    if plan.mode == "tor":
        add(f'    iifname "{g}" meta l4proto != {{ tcp, udp }} counter drop comment "tor-protocol"')
        add(f'    iifname "{g}" udp dport != 53 counter drop comment "tor-udp"')
    add("  }")

    # 2. redirects
    add("  chain nat_pre {")
    add("    type nat hook prerouting priority dstnat; policy accept;")
    pre = f'iifname "{g}" ip saddr {guest}'
    if plan.mode == "fakenet":
        add(f"    {pre} udp dport 53 redirect to :53")
        add(f"    {pre} tcp dport @served_tcp redirect")
        add(f"    {pre} meta l4proto tcp redirect to :1")
        add(f"    {pre} udp dport @served_udp redirect")
        add(f"    {pre} meta l4proto udp redirect to :1")
    elif plan.mode == "tor":
        add(f"    {pre} udp dport 53 redirect to :{DNS_PORT}")
        add(f"    {pre} tcp dport 53 redirect to :{DNS_PORT}")
        add(f"    {pre} meta l4proto tcp redirect to :{TOR_TRANS_PORT}")
    elif plan.mode == "guarded":
        add(f"    {pre} udp dport 53 redirect to :{DNS_PORT}")
        add(f"    {pre} tcp dport 53 redirect to :{DNS_PORT}")
        if plan.intercept:
            add(f"    {pre} tcp dport {{ {nft_set(INTERCEPT_PORTS)} }} redirect to :{MITM_PORT}")
    elif plan.mode == "mitm":
        add(f"    {pre} tcp dport {{ {nft_set(INTERCEPT_PORTS)} }} redirect to :{MITM_PORT}")
    add("  }")

    # 3. what may reach a gateway socket
    add("  chain input {")
    add("    type filter hook input priority filter; policy drop;")
    add('    iifname "lo" accept')
    add("    ct state invalid drop")
    add("    ct state established,related accept")
    gwmatch = f'iifname "{g}" ip saddr {guest} ip daddr {gw}'
    add(f"    {gwmatch} icmp type echo-request limit rate 10/second accept")
    if plan.mode in ("fakenet", "mitm"):
        add(f"    {gwmatch} meta l4proto {{ tcp, udp }} accept")
    elif plan.mode == "tor":
        add(f"    {gwmatch} tcp dport {{ {TOR_TRANS_PORT}, {DNS_PORT} }} accept")
        add(f"    {gwmatch} udp dport {DNS_PORT} accept")
    elif plan.mode == "guarded":
        add(f"    {gwmatch} meta l4proto {{ tcp, udp }} th dport {DNS_PORT} accept")
        if plan.intercept:
            add(f"    {gwmatch} tcp dport {MITM_PORT} accept")
    add('    counter drop comment "input-default"')
    add("  }")

    # 4. what is forwarded (only guarded, and the provider mode)
    add("  chain forward {")
    add("    type filter hook forward priority filter; policy drop;")
    if plan.mode in ("guarded", "proxy"):
        out_if = plan.vpn_if or e
        add(
            f'    iifname "{out_if}" oifname "{g}" ct state established,related limit rate over {plan.mbps} mbytes/second counter drop comment "rate-down"'
        )
        add(f'    iifname "{out_if}" oifname "{g}" ct state established,related accept')
        add("    ct state invalid drop")
        add(f'    iifname "{g}" oifname "{out_if}" ip saddr {guest} jump egress_guard')
    add('    counter drop comment "forward-default"')
    add("  }")

    if plan.mode in ("guarded", "proxy"):
        add("  chain egress_guard {")
        add('    ip daddr @private4 counter drop comment "private-dst"')
        add('    ip daddr @ours4 counter drop comment "ours-dst"')
        add('    tcp dport @abuse_tcp counter drop comment "abuse-tcp"')
        add(
            f'    meta l4proto udp udp dport != {{ {nft_set(UDP_ALLOWED)} }} counter drop comment "udp-closed"'
        )
        add(
            f'    meta l4proto {{ tcp, udp }} ct state new limit rate over {plan.conn_rate}/second burst {plan.conn_burst} packets counter drop comment "conn-rate"'
        )
        add(f'    limit rate over {plan.pps}/second burst 100 packets counter drop comment "pps"')
        add(f'    limit rate over {plan.mbps} mbytes/second counter drop comment "bps"')
        add('    icmp type echo-request limit rate 5/second counter accept comment "icmp-echo"')
        add('    meta l4proto { tcp, udp } counter accept comment "egress"')
        add('    counter drop comment "other-protocol"')
        add("  }")

    # 5. processes in the namespace (Tor, mitmproxy, the resolver) may only
    #    leave through the same rules
    add("  chain output {")
    add("    type filter hook output priority filter; policy accept;")
    if real:
        out_if = plan.vpn_if or e
        add(f'    oifname "{e}" ip daddr @private4 counter drop comment "out-private"')
        add(f'    oifname "{e}" ip daddr @ours4 counter drop comment "out-ours"')
        add(f'    oifname "{e}" tcp dport @abuse_tcp counter drop comment "out-abuse"')
        if plan.mode in ("guarded", "proxy"):
            # Intercepted traffic leaves from mitmproxy (this chain), not through forward, so the
            # rate limits have to apply here too. Without them a large download through the
            # interceptor ran past the guard (the host guard's pps backstop counted it).
            add(
                f'    oifname "{e}" limit rate over {plan.pps}/second burst 100 packets counter drop comment "out-pps"'
            )
            add(
                f'    oifname "{e}" limit rate over {plan.mbps} mbytes/second counter drop comment "out-bps"'
            )
            ups = nft_set(plan.dns_upstreams) if plan.dns_upstreams else "0.0.0.0"  # noqa: S104 - nft placeholder when no DNS upstream is set
            add(
                f'    oifname "{out_if}" meta skuid {UID_DNS} ip daddr {{ {ups} }} meta l4proto {{ tcp, udp }} th dport 53 accept'
            )
            add(
                f'    oifname "{out_if}" meta skuid {UID_DNS} counter drop comment "resolver-other"'
            )
            add(
                f'    oifname "{e}" meta l4proto udp udp dport != {{ {nft_set(UDP_ALLOWED)} }} counter drop comment "out-udp-closed"'
            )
        if plan.mode == "tor":
            add(f'    oifname "{e}" meta l4proto != tcp counter drop comment "out-not-tcp"')
        add(
            f'    oifname "{e}" meta l4proto {{ tcp, udp }} ct state new limit rate over {plan.conn_rate * 2}/second burst {plan.conn_burst * 2} packets counter drop comment "out-conn-rate"'
        )
    add("  }")

    if plan.mode in ("guarded", "proxy"):
        out_if = plan.vpn_if or e
        add("  chain masq {")
        add("    type nat hook postrouting priority srcnat; policy accept;")
        add(f'    oifname "{out_if}" ip saddr {guest} masquerade')
        add("  }")
    add("}")
    return "\n".join(lines) + "\n"


def render_torrc(plan: GwPlan) -> str:
    cc = plan.tor_country
    if cc not in TOR_COUNTRIES:
        raise NetgwError(f"tor exit country {cc!r} is not one of {', '.join(TOR_COUNTRIES)}")
    out = [
        "DataDirectory /data",
        "ClientOnly 1",
        "AvoidDiskWrites 1",
        "ClientUseIPv6 0",
        "SafeLogging 1",
        "Log notice file /out/tor.log",
        "SocksPort 127.0.0.1:9050",
        f"TransPort {plan.profile.gw_ip}:{TOR_TRANS_PORT}",
        f"DNSPort {plan.profile.gw_ip}:{DNS_PORT}",
    ]
    if cc != "any":
        out += [f"ExitNodes {{{cc}}}", "StrictNodes 1"]
    return "\n".join(out) + "\n"


def render_dnsmasq(plan: GwPlan) -> str:
    out = [
        f"port={DNS_PORT}",
        f"listen-address={plan.profile.gw_ip}",
        "bind-interfaces",
        "no-resolv",
        "no-hosts",
        "no-daemon",
        "cache-size=300",
        "stop-dns-rebind",
        "log-queries=extra",
        "log-facility=/out/dnsmasq.log",
    ]
    out += [f"server={u}" for u in plan.dns_upstreams]
    return "\n".join(out) + "\n"


INETSIM_BASE = """# generated by netgw.py ({profile}, {mode})
service_bind_address  0.0.0.0
service_run_as_user   root
start_service dns
dns_default_ip        {gw}
dns_bind_port         53
start_service http
http_bind_port        80
http_fakemode         yes
http_default_fakefile sample.html text/html
start_service https
https_bind_port       443
https_default_fakefile sample.html text/html
start_service smtp
smtp_bind_port        25
start_service ftp
ftp_bind_port         21
start_service irc
irc_bind_port         6667
start_service syslog
syslog_bind_port      514
"""

INETSIM_RICH = """# rich profile: every INetSim service; any other port is served by the dummy
# services through the catch-all redirect in the gateway namespace
start_service smtps
start_service pop3
start_service pop3s
start_service ftps
start_service tftp
start_service ntp
start_service finger
start_service ident
start_service time_tcp
start_service time_udp
start_service daytime_tcp
start_service daytime_udp
start_service echo_tcp
start_service echo_udp
start_service discard_tcp
start_service discard_udp
start_service quotd_tcp
start_service quotd_udp
start_service chargen_tcp
start_service chargen_udp
start_service dummy_tcp
start_service dummy_udp
dummy_bind_port       1
"""


def render_inetsim(plan: GwPlan) -> str:
    text = INETSIM_BASE.format(profile=plan.profile.name, mode=plan.mode, gw=plan.profile.gw_ip)
    if plan.mode == "fakenet":
        text += INETSIM_RICH
    return text


# --- docker ----------------------------------------------------------------------------


def container_exists(name: str) -> bool:
    return docker("inspect", "-f", "{{.Id}}", name, check=False).returncode == 0


def container_pid(name: str) -> int:
    pid = int(docker("inspect", "-f", "{{.State.Pid}}", name).stdout.strip() or "0")
    if pid <= 0:
        raise NetgwError(f"container {name} has no process")
    return pid


def image_id(image: str) -> str:
    proc = docker("image", "inspect", "-f", "{{.Id}}", image, check=False)
    return proc.stdout.strip() if proc.returncode == 0 else ""


def netns(
    pid: int,
    argv: list[str],
    *,
    check: bool = True,
    input_text: str | None = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess:
    return run(
        ["nsenter", "-t", str(pid), "-n", *argv],
        check=check,
        input_text=input_text,
        timeout=timeout,
    )


def namespace_ifaces(pid: int, profile: Profile) -> dict[str, str]:
    """Interface names inside the gateway namespace, found by address."""
    data = json.loads(netns(pid, ["ip", "-j", "-4", "addr"]).stdout or "[]")
    found = {}
    for link in data:
        for addr in link.get("addr_info", []):
            if addr.get("local") == profile.gw_ip:
                found["guest"] = link["ifname"]
            if addr.get("local") == EGRESS_GW_IP:
                found["egress"] = link["ifname"]
    return found


def remove_container(name: str) -> None:
    if container_exists(name):
        docker("rm", "-f", name, check=False, timeout=60)


def common_flags(name: str, *, user: str, mem: str = "512m", pids: int = 256) -> list[str]:
    return [
        "--name",
        name,
        "--user",
        user,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,size=64m",  # noqa: S108 - tmpfs mount inside the container
        "--pids-limit",
        str(pids),
        "--memory",
        mem,
        "--cpus",
        "1.0",
        "--restart",
        "no",
        "--log-driver",
        "json-file",
        "--log-opt",
        "max-size=10m",
        "--log-opt",
        "max-file=2",
    ]


# --- state, proofs, kill ---------------------------------------------------------------


def ensure_dirs() -> None:
    for path in (STATE_DIR, STATE_DIR / "proofs", STATE_DIR / "run"):
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(0o700)
    RUN_STATE_DIR.mkdir(parents=True, exist_ok=True)


def killed() -> bool:
    return KILL_FLAG.exists()


def proof_path(profile: str, mode: str) -> Path:
    return STATE_DIR / "proofs" / f"{profile}-{mode}.json"


def provider_summary() -> dict:
    """Non-secret fields of the configured provider, for hashing and display."""
    result = {"configured": False, "reason": "no provider configured"}
    if not PROVIDERS_DIR.is_dir():
        return result
    for path in sorted(PROVIDERS_DIR.glob("*.conf")):
        try:
            data = parse_provider(path)
        except NetgwError as error:
            result = {"configured": False, "reason": f"provider {path.stem}: {error}"}
            continue
        return {
            "configured": True,
            "name": path.stem,
            "type": data["type"],
            "endpoint": data["endpoint"],
            "reason": "",
        }
    return result


PROVIDER_TYPES = ("wireguard", "socks5", "http")
PROVIDER_RUNTIME = ("wireguard",)


def parse_provider(path: Path) -> dict:
    """providers.d/<name>.conf: type, endpoint, credentials_file. The conf names
    the credentials file; its contents are never read here, never printed, and
    the file must be root-owned 0600."""
    text = path.read_text()
    data: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        data[key.strip()] = value.strip().strip('"').strip("'")
    if data.get("type") not in PROVIDER_TYPES:
        raise NetgwError(f"type must be one of {', '.join(PROVIDER_TYPES)}")
    endpoint = data.get("endpoint", "")
    if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}:\d{1,5}", endpoint):
        raise NetgwError("endpoint must be host:port")
    cred = data.get("credentials_file", "")
    if not cred.startswith("/"):
        raise NetgwError("credentials_file must be an absolute path")
    cred_path = Path(cred)
    if not cred_path.is_file():
        raise NetgwError("credentials_file does not exist")
    st = cred_path.stat()
    if st.st_uid != 0 or (st.st_mode & 0o777) != 0o600:
        raise NetgwError("credentials_file must be owned by root with mode 0600")
    if data["type"] not in PROVIDER_RUNTIME:
        raise NetgwError(
            f"type {data['type']} is accepted in the configuration but this build has no runtime for it yet"
        )
    return {
        "type": data["type"],
        "endpoint": endpoint,
        "credentials_file": cred,
        "address": data.get("address", ""),
        "peer_public_key": data.get("peer_public_key", ""),
    }


# The abuse list as it stood when the modes that cannot egress (fakenet, mitm) were proven.
# Those modes' rules never use the list, so their proof must not depend on it: the list is
# frozen here for their fingerprint, and growing it re-proves only the modes that use it.
FINGERPRINT_ABUSE_NO_EGRESS = sorted(
    set(
        (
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
        )
        + ABUSE_TCP_IRC
    )
)


def config_fingerprint(profile: Profile, mode: str, cfg: dict[str, str]) -> str:
    """What a proof covers. Any change to the rules, the images, the CA, the
    guard settings or the provider invalidates the proof, so the benign probe
    has to run again before a detonation. Guarded mode is proven with and
    without TLS interception, so both rulesets are part of it."""
    variants = [False, True] if mode == "guarded" else [False]
    texts = []
    for intercept in variants:
        plan = GwPlan(
            profile=profile,
            mode=mode,
            abuse=abuse_tcp_ports(cfg)
            if mode in REAL_NET_MODES
            else list(FINGERPRINT_ABUSE_NO_EGRESS),
            pps=int(cfg["SBX_GUARD_PPS"]),
            mbps=int(cfg["SBX_GUARD_MBPS"]),
            conn_rate=int(cfg["SBX_GUARD_NEW_CONN_PER_SEC"]),
            conn_burst=int(cfg["SBX_GUARD_NEW_CONN_BURST"]),
            dns_upstreams=cfg["SBX_DNS_UPSTREAM" + "S"].split(),
            tls_intercept=intercept,
        )
        texts += [
            render_gateway(plan),
            render_inetsim(plan),
            render_torrc(plan) if mode == "tor" else "",
            render_dnsmasq(plan),
        ]
    ca = ""
    if (CA_DIR / "ca.pem").exists():
        ca = hashlib.sha256((CA_DIR / "ca.pem").read_bytes()).hexdigest()
    provider = json.dumps(
        {k: v for k, v in provider_summary().items() if k != "reason"}, sort_keys=True
    )
    # The host guard only matters to the modes that can reach it.
    return sha256_text(
        str(VERSION),
        *texts,
        render_host_guard(
            cfg, [], None if mode in REAL_NET_MODES else list(FINGERPRINT_ABUSE_NO_EGRESS)
        ),
        image_id(NETGW_IMAGE),
        image_id(INETSIM_IMAGE),
        ca,
        provider if mode == "proxy" else "",
    )


# --- verification --------------------------------------------------------------------------


class Checks:
    def __init__(self) -> None:
        self.failures: list[str] = []
        self.passes = 0

    def check(self, ok: bool, name: str) -> bool:
        if ok:
            self.passes += 1
            print(f"PASS: {name}")
        else:
            self.failures.append(name)
            print(f"FAIL: {name}")
        return ok


def nft_counters(table_json: dict) -> dict[str, int]:
    """Packets per rule comment from `nft -j list table`."""
    counts: dict[str, int] = {}
    for item in table_json.get("nftables", []):
        rule = item.get("rule")
        if not rule:
            continue
        comment = rule.get("comment")
        if not comment:
            continue
        for expr in rule.get("expr", []):
            if "counter" in expr:
                counts[comment] = counts.get(comment, 0) + int(expr["counter"].get("packets", 0))
    return counts


def host_guard_counters() -> dict[str, int]:
    proc = run(["nft", "-j", "list", "table", "inet", GUARD_TABLE], check=False)
    if proc.returncode != 0:
        return {}
    return nft_counters(json.loads(proc.stdout))


LEAK_COMMENTS = (
    "host-input",
    "inbound-initiated",
    "private-dst",
    "ours-dst",
    "wrong-uplink",
    "protocol",
    "abuse-tcp",
    "pps",
)


def guard_counters_lines() -> str:
    """ "<family> <chain> <packets>" for the readiness probe. `forward` and
    `input` are leaks (layer 1 let something through that layer 2 had to
    stop) and raise the alert; `output` counts packets dropped because the
    time cap had run out, which is the cap working, not a leak."""
    counts = host_guard_counters()
    leak_in = counts.get("host-input", 0)
    leak_fwd = sum(counts.get(k, 0) for k in LEAK_COMMENTS if k != "host-input")
    return (
        f"inet input {leak_in}\ninet forward {leak_fwd}\ninet output {counts.get('unarmed', 0)}\n"
    )


def guard_loaded_text() -> str:
    proc = run(["nft", "list", "table", "inet", GUARD_TABLE], check=False)
    return proc.stdout if proc.returncode == 0 else ""


def strip_counters(text: str) -> str:
    text = re.sub(r"counter packets \d+ bytes \d+", "counter", text)
    text = re.sub(r"\s+#\s*handle \d+", "", text)
    text = re.sub(r"\s+elements = \{[^}]*\}", " elements = {...}", text) if False else text
    return text


def canonical_in_scratch_netns(rules: str, table: str) -> str:
    """Loads a ruleset into a throwaway namespace and lists it, so a live table
    can be compared with the repository's text in nft's own format."""
    name = f"netgw-render-{os.getpid()}"
    run(["ip", "netns", "add", name])
    try:
        run(["ip", "netns", "exec", name, "nft", "-f", "-"], input_text=rules)
        return strip_counters(
            run(["ip", "netns", "exec", name, "nft", "list", "table", "inet", table]).stdout
        )
    finally:
        run(["ip", "netns", "del", name], check=False)


def strip_set_elements(text: str) -> str:
    """Set contents that are filled at run time (armed, ours4) are checked on
    their own; the structure is what is compared."""
    out: list[str] = []
    in_runtime_set = False
    skipping = False
    for line in text.splitlines():
        stripped = line.strip()
        if re.match(r"set (armed|ours4) \{", stripped):
            in_runtime_set = True
        elif in_runtime_set and stripped == "}":
            in_runtime_set = False
        if in_runtime_set and stripped.startswith("elements = {"):
            skipping = "}" not in stripped
            continue
        if skipping:
            if "}" in stripped:
                skipping = False
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def check_egress_layer(c: Checks, cfg: dict[str, str]) -> None:
    """The host side of every real-network mode: the guard table, the egress
    bridge, the uplink and the own-address deny set."""
    guard = strip_set_elements(strip_counters(guard_loaded_text()))
    want = (
        strip_set_elements(canonical_in_scratch_netns(render_host_guard(cfg, []), GUARD_TABLE))
        if shutil.which("ip")
        else ""
    )
    c.check(
        bool(guard) and guard == want,
        f"host egress guard table matches the repository ({GUARD_TABLE})",
    )
    c.check(
        docker("network", "inspect", EGRESS_NET, check=False).returncode == 0,
        f"docker network {EGRESS_NET} exists",
    )
    info = docker(
        "network",
        "inspect",
        "-f",
        '{{index .Options "com.docker.network.bridge.name"}} {{(index .IPAM.Config 0).Subnet}}',
        EGRESS_NET,
        check=False,
    ).stdout.split()
    c.check(
        info == [EGRESS_BRIDGE, EGRESS_SUBNET], f"{EGRESS_NET} is {EGRESS_BRIDGE} {EGRESS_SUBNET}"
    )
    route = run(
        ["ip", "-4", "route", "get", "1.1.1.1", "from", EGRESS_GW_IP, "iif", EGRESS_BRIDGE],
        check=False,
    )
    dev = re.search(r"\bdev (\S+)", route.stdout)
    c.check(
        bool(dev) and dev.group(1) == cfg["SBX_EGRESS_UPLINK"],
        f"public traffic from {EGRESS_BRIDGE} routes out {cfg['SBX_EGRESS_UPLINK']} only",
    )
    fwd = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()
    c.check(fwd == "1", "ip_forward is on (the guard, not forwarding, is the control)")
    ours = ours_addresses(cfg)
    c.check(
        ours_covered(ours, loaded_ours()),
        f"own-infrastructure deny set holds the {len(ours)} WireGuard/extra addresses",
    )
    c.check(not killed(), "kill switch is not engaged")


def verify_static(
    profile: Profile,
    mode: str,
    cfg: dict[str, str],
    *,
    allow_unproven: bool = False,
    gate_ok: bool | None = None,
) -> Checks:
    c = Checks()
    if mode not in MODES:
        c.check(False, f"mode {mode} is known")
        return c
    # The bridge's own gate (table, sysctl, zone, XML, no NAT) always applies.
    if gate_ok is None:
        gate_ok = run(list(profile.gate), check=False, timeout=60).returncode == 0
    c.check(
        gate_ok,
        f"{profile.bridge} isolation gate ({' '.join(Path(profile.gate[0]).name.split()[:1])} {' '.join(profile.gate[1:])})",
    )
    if mode == "isolated":
        return c
    c.check(not killed(), "kill switch is not engaged")
    c.check(bool(image_id(NETGW_IMAGE)), f"image {NETGW_IMAGE} is present")
    if mode in ("fakenet", "mitm") or profile.legacy_container:
        c.check(bool(image_id(INETSIM_IMAGE)), f"image {INETSIM_IMAGE} is present")
    if mode == "mitm" or mode == "guarded":
        ca = CA_DIR / "ca.pem"
        key = CA_DIR / "mitmproxy-ca.pem"
        ok = (
            ca.exists()
            and key.exists()
            and (key.stat().st_mode & 0o777) == 0o640
            and key.stat().st_uid == 0
            and key.stat().st_gid == UID_MITM
        )
        c.check(
            ok or mode == "guarded",
            "interception CA exists and its key is readable only by root and the mitm uid (0640)",
        )
    if mode in REAL_NET_MODES:
        check_egress_layer(c, cfg)
    if mode == "proxy":
        provider = provider_summary()
        c.check(provider["configured"], provider["reason"] or "provider configured")
    if mode == "tor":
        c.check((STATE_DIR / "tor-data").is_dir(), "tor data directory exists")
    if not allow_unproven:
        want_hash = config_fingerprint(profile, mode, cfg)
        proof = {}
        try:
            proof = json.loads(proof_path(profile.name, mode).read_text())
        except (OSError, ValueError):
            pass
        c.check(
            proof.get("config_sha256") == want_hash
            and proof.get("fail", 1) == 0
            and proof.get("pass", 0) > 0,
            f"benign probe passed for this exact configuration ({profile.name}/{mode})",
        )
    return c


def ruleset_matches_live(pid: int, plan: GwPlan) -> bool:
    live = netns(pid, ["nft", "list", "table", "inet", GW_TABLE], check=False)
    if live.returncode != 0:
        return False
    want = canonical_in_scratch_netns(render_gateway(plan), GW_TABLE)
    return strip_set_elements(strip_counters(live.stdout)) == strip_set_elements(want)


def listeners(pid: int) -> list[str]:
    out = netns(pid, ["ss", "-Hlntu"], check=False).stdout
    return sorted(
        {
            f"{line.split()[0]}:{line.split()[4]}"
            for line in out.splitlines()
            if len(line.split()) >= 5
        }
    )


def verify_live(profile: Profile, mode: str, cfg: dict[str, str]) -> Checks:
    c = Checks()
    state = read_state(profile.name)
    if not state or state.get("mode") != mode:
        c.check(False, f"gateway for {profile.name}/{mode} is up")
        return c
    holder = state["holder"]
    c.check(container_running(holder), f"{holder} is running")
    pid = container_pid(holder)
    plan = plan_from_state(profile, state, cfg)
    c.check(ruleset_matches_live(pid, plan), "gateway namespace ruleset matches the repository")
    fwd = netns(pid, ["sysctl", "-n", "net.ipv4.ip_forward"], check=False).stdout.strip()
    c.check(
        fwd == ("1" if plan.mode in ("guarded", "proxy") else "0"),
        f"gateway ip_forward is {'on' if plan.mode in ('guarded', 'proxy') else 'off'}",
    )
    ifaces = namespace_ifaces(pid, profile)
    c.check(ifaces.get("guest") == plan.guest_if, f"guest interface is {plan.guest_if}")
    c.check(
        ("egress" in ifaces) == plan.real_net,
        "egress interface present exactly when the mode is a real-network mode",
    )
    for role in state.get("roles", []):
        c.check(container_running(role), f"{role} is running")
    seen = listeners(pid)
    allowed = allowed_listener_ports(plan)
    stray = [
        s
        for s in seen
        if s.split(":")[-1] not in allowed and not s.split(":")[1].startswith("127.")
    ]
    c.check(
        not stray,
        f"gateway listens only on expected ports ({', '.join(sorted(allowed))}){'; stray ' + ', '.join(stray) if stray else ''}",
    )
    return c


def allowed_listener_ports(plan: GwPlan) -> set[str]:
    ports: set[str] = set()
    if plan.mode in ("fakenet", "mitm"):
        ports |= {"53", "80", "443", "25", "21", "6667", "514"}
        if plan.mode == "fakenet":
            ports |= {str(x) for x in INETSIM_TCP + INETSIM_UDP} | {"1", "990", "995", "465"}
    if plan.mode == "mitm" or plan.intercept:
        ports.add(str(MITM_PORT))
    if plan.mode == "tor":
        ports |= {str(TOR_TRANS_PORT), str(DNS_PORT), "9050"}
    if plan.mode in ("guarded", "proxy"):
        ports.add(str(DNS_PORT))
    return ports


# --- state files ------------------------------------------------------------------------


def state_path(profile: str) -> Path:
    return STATE_DIR / "run" / f"{profile}.json"


def read_state(profile: str) -> dict:
    try:
        return json.loads(state_path(profile).read_text())
    except (OSError, ValueError):
        return {}


def write_state(profile: str, state: dict) -> None:
    ensure_dirs()
    path = state_path(profile)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=1))
    tmp.chmod(0o600)
    tmp.replace(path)


def plan_from_state(profile: Profile, state: dict, cfg: dict[str, str]) -> GwPlan:
    return make_plan(
        profile,
        state["mode"],
        cfg,
        tls_intercept=state.get("tls_intercept", False),
        tor_country=state.get("tor_country", "any"),
        guest_if=state.get("guest_if", "eth0"),
        egress_if=state.get("egress_if", "eth1"),
        ours=state.get("ours", []),
    )


def make_plan(
    profile: Profile,
    mode: str,
    cfg: dict[str, str],
    *,
    tls_intercept=False,
    tor_country="any",
    guest_if="eth0",
    egress_if="eth1",
    ours=None,
) -> GwPlan:
    if mode not in MODES or mode == "isolated":
        raise NetgwError(f"mode {mode} has no gateway")
    if tor_country not in TOR_COUNTRIES:
        raise NetgwError(f"tor exit country {tor_country!r} is not allowed")
    if tls_intercept and mode != "guarded":
        raise NetgwError(
            "tls_intercept applies to guarded mode only (mitm mode intercepts by definition; Tor and provider modes are not intercepted)"
        )
    dns = cfg["SBX_DNS_UPSTREAMS"].split()
    for server in dns:
        ipaddress.ip_address(server)
    return GwPlan(
        profile=profile,
        mode=mode,
        guest_if=guest_if,
        egress_if=egress_if,
        tls_intercept=tls_intercept,
        tor_country=tor_country,
        pps=cfg_int(cfg, "SBX_GUARD_PPS", 100, 20000),
        mbps=cfg_int(cfg, "SBX_GUARD_MBPS", 1, 100),
        conn_rate=cfg_int(cfg, "SBX_GUARD_NEW_CONN_PER_SEC", 1, 500),
        conn_burst=cfg_int(cfg, "SBX_GUARD_NEW_CONN_BURST", 1, 1000),
        abuse=abuse_tcp_ports(cfg),
        ours=list(ours or []),
        dns_upstreams=dns,
    )


# --- guard (host side) --------------------------------------------------------------------


def guard_apply(cfg: dict[str, str]) -> None:
    try:
        ours = ours_addresses(cfg)
    except NetgwError as error:
        # The guard itself must load whatever happens (it is what keeps the egress
        # bridge shut). With the WireGuard endpoints unknown the own-address check
        # cannot pass, so the real-network modes stay refused until `guard refresh`
        # (or a run start, or the readiness probe) computes the full set.
        log(
            f"warning: {error}; own-address deny set loaded from SBX_DENY_EXTRA only, real-network modes stay refused until it can be refreshed"
        )
        ours = sorted(set(parse_cidrs(cfg.get("SBX_DENY_EXTRA", ""))))
    rules = render_host_guard(cfg, ours)
    run(["nft", "-c", "-f", "-"], input_text=rules)
    run(["nft", "delete", "table", "inet", GUARD_TABLE], check=False)
    run(["nft", "-f", "-"], input_text=rules)
    log(
        f"applied: inet {GUARD_TABLE} (uplink {cfg['SBX_EGRESS_UPLINK']}, {len(ours)} own addresses denied, armed set empty)"
    )


def guard_teardown() -> None:
    run(["nft", "delete", "table", "inet", GUARD_TABLE], check=False)
    log(f"removed: inet {GUARD_TABLE}")


def refresh_ours(cfg: dict[str, str]) -> list[str]:
    """Replaces the loaded own-address deny set with the freshly computed one
    (#4394: at boot the guard can load before the WireGuard tunnels are up).

    Fails closed. The new set is computed first, so an error there changes
    nothing; the flush and the add go to nft as one transaction, so the set is
    never empty in between and a failed add leaves the old set in place; the
    loaded set is read back and an error is raised unless it covers every
    address. It only ever writes the computed own addresses: never an
    allow-list, never the armed set."""
    ours = ours_addresses(cfg)
    batch = [f"flush set inet {GUARD_TABLE} ours4"]
    if ours:
        batch.append(f"add element inet {GUARD_TABLE} ours4 {{ {nft_set(ours)} }}")
    run(["nft", "-f", "-"], input_text="\n".join(batch) + "\n")
    if not ours_covered(ours, loaded_ours()):
        raise NetgwError(
            f"own-address deny set reload did not take: inet {GUARD_TABLE} ours4 does not hold the {len(ours)} addresses"
        )
    return ours


def loaded_ours() -> list[str]:
    """The elements of the loaded ours4 set, as networks or a-b ranges."""
    proc = run(["nft", "-j", "list", "set", "inet", GUARD_TABLE, "ours4"])
    out: list[str] = []
    for item in json.loads(proc.stdout).get("nftables", []):
        for elem in (item.get("set") or {}).get("elem", []) or []:
            if isinstance(elem, dict) and "elem" in elem:
                elem = elem["elem"].get("val", elem["elem"])
            if isinstance(elem, str):
                out.append(f"{elem}/32" if "/" not in elem else elem)
            elif isinstance(elem, dict) and "prefix" in elem:
                out.append(f"{elem['prefix']['addr']}/{elem['prefix']['len']}")
            elif isinstance(elem, dict) and "range" in elem:
                out.append(f"{elem['range'][0]}-{elem['range'][1]}")
    return out


def ours_covered(wanted: list[str], loaded: list[str]) -> bool:
    """True when every wanted network lies inside one loaded element."""
    spans = []
    for item in loaded:
        if "-" in item:
            low, high = (ipaddress.ip_address(x) for x in item.split("-", 1))
        else:
            net = ipaddress.ip_network(item, strict=False)
            low, high = net.network_address, net.broadcast_address
        spans.append((low, high))
    for item in wanted:
        net = ipaddress.ip_network(item, strict=False)
        if not any(
            low <= net.network_address and net.broadcast_address <= high for low, high in spans
        ):
            return False
    return True


def arm(seconds: int) -> None:
    run(["nft", "flush", "set", "inet", GUARD_TABLE, "armed"], check=False)
    run(
        [
            "nft",
            "add",
            "element",
            "inet",
            GUARD_TABLE,
            "armed",
            f"{{ {EGRESS_GW_IP} timeout {seconds}s }}",
        ]
    )


def disarm() -> None:
    run(["nft", "flush", "set", "inet", GUARD_TABLE, "armed"], check=False)


def armed_left() -> int:
    proc = run(["nft", "-j", "list", "set", "inet", GUARD_TABLE, "armed"], check=False)
    if proc.returncode != 0:
        return -1
    for item in json.loads(proc.stdout).get("nftables", []):
        for element in item.get("set", {}).get("elem", []):
            if isinstance(element, dict) and "elem" in element:
                return int(element["elem"].get("expires", 0))
    return 0


def ensure_egress_network() -> None:
    if docker("network", "inspect", EGRESS_NET, check=False).returncode == 0:
        return
    docker(
        "network",
        "create",
        "-d",
        "bridge",
        "--subnet",
        EGRESS_SUBNET,
        "--gateway",
        EGRESS_HOST_IP,
        "-o",
        f"com.docker.network.bridge.name={EGRESS_BRIDGE}",
        "-o",
        "com.docker.network.bridge.enable_icc=true",
        "--label",
        "org.apiary.sandbox=egress",
        EGRESS_NET,
    )
    log(f"created docker network {EGRESS_NET} ({EGRESS_BRIDGE}, {EGRESS_SUBNET})")


# --- up / down -------------------------------------------------------------------------------

TOR_CHECK = r"""
import json, socket, ssl, struct, sys
def socks(host, port, isolation):
    # A distinct SOCKS username per attempt: Tor isolates streams by SOCKS auth
    # (IsolateSOCKSAuth, on by default), so every attempt gets a fresh circuit
    # and so, usually, another exit.
    s = socket.create_connection(("127.0.0.1", 9050), timeout=40)
    s.sendall(b"\x05\x01\x02"); assert s.recv(2) == b"\x05\x02"
    u = isolation.encode(); s.sendall(b"\x01" + bytes([len(u)]) + u + b"\x01x"); assert s.recv(2) == b"\x01\x00"
    h = host.encode(); s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + struct.pack(">H", port))
    reply = s.recv(10)
    assert reply[1:2] == b"\x00", reply
    return s
def fetch(host, isolation):
    t = ssl.create_default_context().wrap_socket(socks(host, 443, isolation), server_hostname=host)
    t.sendall(("GET /api/ip HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % host).encode())
    data = b""
    while True:
        chunk = t.recv(4096)
        if not chunk: break
        data += chunk
    return data
host = "check.torproject.org"
# #4394: one stream through one exit can stall or be cut mid-handshake while Tor
# itself works; a connection that failed is retried on a new circuit. An answer
# is final: a retry never replaces an answer that says "not Tor".
for attempt in range(1, 4):
    try:
        data = fetch(host, "netgw-selftest-%d" % attempt)
        break
    except (OSError, AssertionError) as error:
        print("attempt %d: %r" % (attempt, error), file=sys.stderr)
        if attempt == 3:
            raise
body = json.loads(data.split(b"\r\n\r\n", 1)[1].decode().strip().split("\n")[-1] if b"{" in data else "{}")
ip = body.get("IP", "")
cc = ""
try:
    n = struct.unpack(">I", socket.inet_aton(ip))[0]
    for line in open("/usr/share/tor/geoip"):
        if line.startswith("#"): continue
        a, b, c = line.strip().split(",")
        if int(a) <= n <= int(b):
            cc = c.lower(); break
except Exception:
    pass
print(json.dumps({"IsTor": bool(body.get("IsTor")), "IP": ip, "country": cc}))
"""


def chown_tree(path: Path, uid: int, gid: int) -> None:
    os.chown(path, uid, gid)


def make_out_dirs(out: Path, plan: GwPlan) -> dict[str, Path]:
    out.mkdir(parents=True, exist_ok=True)
    out.chmod(0o700)
    dirs = {}
    for name, uid, gid in (
        ("inetsim", 0, 0),
        ("mitm", UID_MITM, UID_MITM),
        ("tor", 100, 101),
        ("dns", UID_DNS, UID_DNS),
    ):
        d = out / name
        d.mkdir(exist_ok=True)
        d.chmod(0o700)
        os.chown(d, uid, gid)
        dirs[name] = d
    return dirs


def wait_for(predicate, seconds: int, what: str) -> None:
    deadline = time.time() + seconds
    while time.time() < deadline:
        if predicate():
            return
        time.sleep(1)
    raise NetgwError(f"timed out waiting for {what}")


def create_network(profile: Profile) -> None:
    if profile.net_managed:
        docker("network", "rm", profile.docker_net, check=False)
        docker(
            "network",
            "create",
            "-d",
            "macvlan",
            "--internal",
            "-o",
            f"parent={profile.bridge}",
            "--subnet",
            profile.subnet,
            "--gateway",
            profile.ipam_gateway,
            "--label",
            "org.apiary.sandbox=gateway",
            profile.docker_net,
        )
    elif docker("network", "inspect", profile.docker_net, check=False).returncode != 0:
        raise NetgwError(
            f"docker network {profile.docker_net} does not exist (is {profile.legacy_container or 'the bridge DHCP service'} up?)"
        )


def stop_legacy(profile: Profile) -> None:
    if profile.name == "linux":
        # run-linux-sample.sh's own INetSim project and its network: they hold the same
        # address and subnet and are never up while a gateway is.
        run(
            [
                "docker",
                "compose",
                "-p",
                "honeypot-linux-inetsim",
                "-f",
                str(LIBEXEC / "linux-inetsim.compose.yml"),
                "down",
                "--timeout",
                "5",
            ],
            check=False,
            timeout=60,
        ) if (LIBEXEC / "linux-inetsim.compose.yml").exists() else None
        remove_container("sbx-linux-inetsim")
    if profile.legacy_container and container_exists(profile.legacy_container):
        stop_container(profile.legacy_container)


def container_running(name: str) -> bool:
    proc = docker("inspect", "-f", "{{.State.Running}}", name, check=False, timeout=30)
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def stop_container(name: str, *, wait: int = 90) -> None:
    """Stop a container and return once it is not running. `docker stop` has been seen to
    outlive the 30 s the callers allowed although dockerd had killed the container after the
    5 s grace (APIARY#4363: gateway-up failed with TimeoutExpired on `docker stop -t 5
    sbx-windows-inetsim`, twice, and the whole gate failed closed on an infrastructure race).
    The CLI timing out is therefore not the answer: the container's state is."""
    try:
        docker("stop", "-t", "5", name, check=False, timeout=wait)
    except subprocess.TimeoutExpired:
        pass
    deadline = time.time() + wait
    while container_running(name):
        if time.time() > deadline:
            raise NetgwError(f"{name} is still running {wait} s after docker stop and docker kill")
        docker("kill", name, check=False, timeout=30)
        time.sleep(1)


def start_holder(profile: Profile, plan: GwPlan, dirs: dict[str, Path], out: Path) -> str:
    name = profile.gw_container
    fake = plan.mode in ("fakenet", "mitm")
    sysctls = [
        "--sysctl",
        f"net.ipv4.ip_forward={'1' if plan.mode in ('guarded', 'proxy') else '0'}",
        "--sysctl",
        "net.ipv6.conf.all.disable_ipv6=1",
        "--sysctl",
        "net.ipv4.conf.all.rp_filter=1",
        "--sysctl",
        "net.ipv4.conf.all.accept_redirects=0",
        "--sysctl",
        "net.ipv4.conf.all.send_redirects=0",
        "--sysctl",
        "net.ipv4.conf.all.accept_source_route=0",
    ]
    net = ["--network", profile.docker_net, "--ip", profile.gw_ip]
    if fake:
        conf = out / "inetsim.conf"
        conf.write_text(render_inetsim(plan))
        conf.chmod(0o644)
        args = [
            "create",
            "--name",
            name,
            "--init",
            *net,
            *sysctls,
            "--cap-drop",
            "ALL",
            "--cap-add",
            "NET_BIND_SERVICE",
            "--cap-add",
            "SETUID",
            "--cap-add",
            "SETGID",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            "256",
            "--memory",
            "512m",
            "--cpus",
            "1.0",
            "--restart",
            "no",
            "--log-driver",
            "json-file",
            "--log-opt",
            "max-size=10m",
            "--log-opt",
            "max-file=2",
            "-v",
            f"{conf}:/etc/inetsim/inetsim.conf:ro",
            "-v",
            f"{dirs['inetsim']}:/var/log/inetsim",
            INETSIM_IMAGE,
        ]
    else:
        args = [
            "create",
            "--init",
            *net,
            *sysctls,
            *common_flags(name, user="65534:65534", mem="128m", pids=32),
            "--entrypoint",
            "sleep",
            NETGW_IMAGE,
            "infinity",
        ]
        # `create` must not repeat --name given by common_flags.
    docker(*args)
    if plan.real_net:
        docker("network", "connect", "--ip", EGRESS_GW_IP, EGRESS_NET, name)
    docker("start", name)
    return name


def start_role(
    holder: str,
    role: str,
    plan: GwPlan,
    dirs: dict[str, Path],
    image_args: list[str],
    extra: list[str],
    user: str,
) -> str:
    name = f"{holder}-{role}"
    remove_container(name)
    args = [
        "run",
        "-d",
        "--network",
        f"container:{holder}",
        *common_flags(name, user=user),
        *extra,
        *image_args,
    ]
    docker(*args)
    return name


def start_collectors(
    profile: Profile,
    plan: GwPlan,
    out: Path,
    cfg: dict[str, str],
    state: dict | None = None,
) -> dict[str, str]:
    """The run's capture of the egress bridge and its conntrack events, as transient units.

    A unit of their own, not child processes: when `up` itself runs as a transient unit (the CAPE
    worker does that) its cgroup is cleaned up the moment it exits, and a child tcpdump would die
    with it a few seconds after the gateway came up. `down` stops the units, which lets tcpdump
    flush its file."""
    units: dict[str, str] = {}
    if not plan.real_net:
        return units
    # tcpdump and conntrack run in their own SELinux domains, which may write /tmp but not the
    # run's directory (container_var_lib_t): a file created there by the shell stayed at 0 bytes.
    # They write here; down copies the files into the run's directory.
    # #4462: a private directory with a random name (mkdtemp makes it 0700, owned by this
    # root process, and never reuses an existing path), recorded in the run state so `down`,
    # a separate process, finds it. A predictable /tmp name could be pre-created or
    # symlinked by a local user.
    capdir = Path(tempfile.mkdtemp(prefix=f"sbx-capture-{profile.name}-", dir=CAPTURE_PARENT))
    if state is not None:
        state["capture_dir"] = str(capdir)
        write_state(profile.name, state)
    packets = cfg["SBX_COLLECT_PCAP_PACKETS"]
    specs = {
        # -w - and the shell's redirect: tcpdump chowns a savefile it opens itself, which SELinux
        # refuses to a transient unit (initrc_t).
        "tcpdump": [
            "tcpdump",
            "-Z",
            "root",
            "--immediate-mode",
            "-i",
            EGRESS_BRIDGE,
            "-n",
            "-s",
            "0",
            "-U",
            "-c",
            packets,
            "-w",
            "-",
        ],
        "conntrack": [
            "conntrack",
            "-E",
            "-o",
            "timestamp",
            "-e",
            "NEW,DESTROY",
            "--orig-src",
            EGRESS_GW_IP,
        ],
    }
    redirect = {
        "tcpdump": f'>"{capdir / "egress-bridge.pcap"}" 2>"{capdir / "tcpdump-egress.log"}"',
        "conntrack": f'>"{capdir / "conntrack-events.log"}" 2>"{capdir / "conntrack-events.err"}"',
    }
    for name, argv in specs.items():
        unit = f"sbx-collect-{profile.name}-{name}"
        run(["systemctl", "stop", f"{unit}.service"], check=False)
        run(["systemctl", "reset-failed", f"{unit}.service"], check=False)
        # The redirect is the shell's: systemd's own file: output could not open files in the run's directory.
        run(
            [
                "systemd-run",
                "--quiet",
                "--collect",
                f"--unit={unit}",
                "--property=KillSignal=SIGINT",
                "/bin/sh",
                "-c",
                f"exec {' '.join(shlex.quote(a) for a in argv)} {redirect[name]}",
            ]
        )
        units[name] = f"{unit}.service"
    return units


# The collector units are SELinux-confined to write /tmp, not the run's directory.
CAPTURE_PARENT = "/tmp"  # noqa: S108 - the parent only; every run gets a private mkdtemp directory (#4462)


def capture_dir(profile: Profile, state: dict | None = None) -> Path | None:
    """The run's private capture directory from its state, or None when it has none.

    Only a real directory directly under CAPTURE_PARENT with this profile's prefix, owned by
    the current user, counts: the state file is root's, but a path is never trusted blindly.
    A state from before #4462 has no capture_dir; its old fixed name is used only when it is
    a real root-owned directory, not a symlink or another user's."""
    recorded = (state or {}).get("capture_dir")
    candidates = []
    if recorded:
        candidates.append(Path(recorded))
    candidates.append(Path(CAPTURE_PARENT) / f"sbx-capture-{profile.name}")
    for path in candidates:
        if path.parent != Path(CAPTURE_PARENT) or not path.name.startswith(
            f"sbx-capture-{profile.name}"
        ):
            continue
        try:
            info = path.lstat()
        except OSError:
            continue
        if stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid():
            return path
    return None


def read_role_text(path: Path) -> str:
    """Text a gateway role wrote in its own folder; "" when there is no regular
    file. The role owns the folder, so the name can be a link or a pipe."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return ""
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        return ""
    with os.fdopen(fd, "rb") as handle:
        return handle.read().decode("utf-8", "replace")


def reclaim(out: Path) -> list[str]:
    """Gives everything below `out` back to root and returns what was removed.
    The roles owned their folders, so only plain files and folders are kept and
    each is changed through its own descriptor, folders before their content;
    links, pipes and the like go, so no later reader follows them."""
    removed = []
    pending = [out]
    while pending:
        for path in sorted(pending.pop().iterdir()):
            try:
                mode = path.lstat().st_mode
                if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                    path.unlink()
                    removed.append(str(path.relative_to(out)))
                    continue
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                try:
                    folder = stat.S_ISDIR(os.fstat(fd).st_mode)
                    top = path.parent == out
                    os.fchmod(fd, (0o755 if top else 0o700) if folder else 0o644)
                    if folder:
                        pending.append(path)
                    os.fchown(fd, 0, 0)
                finally:
                    os.close(fd)
            except OSError as error:
                log(f"warning: {path.name}: not taken over: {error}")
    return removed


def bring_back_captures(profile: Profile, out: Path | None, state: dict | None = None) -> None:
    """Copies what the collector units wrote into the run's directory, then removes the scratch."""
    capdir = capture_dir(profile, state)
    if capdir is None:
        return
    if out is not None and out.exists():
        for item in capdir.iterdir():
            if item.is_file() and not item.is_symlink():
                shutil.copyfile(item, out / item.name)
    shutil.rmtree(capdir, ignore_errors=True)


def stop_unit(unit: str) -> None:
    run(["systemctl", "stop", unit], check=False, timeout=60)


def stop_pid(pid: int) -> None:
    import signal

    try:
        os.kill(pid, signal.SIGINT)
    except ProcessLookupError:
        return
    for _ in range(20):
        time.sleep(0.25)
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def egress_holder(own: str) -> str:
    """The other profile whose gateway is attached to the egress network, or ""."""
    done = docker(
        "network",
        "inspect",
        EGRESS_NET,
        "--format",
        "{{range .Containers}}{{.Name}} {{end}}",
        check=False,
    )
    for name in done.stdout.split():
        for pname, prof in PROFILES.items():
            if pname != own and name == prof.gw_container:
                return pname
    return ""


# One real-network run at a time across the routes (#4641): the check that no
# other route holds the egress gateway and the start of this one's are one step
# under this lock, so two routes starting together cannot both pass the check.
EGRESS_LOCK = Path(os.environ.get("NETGW_EGRESS_LOCK", "/run/lock/honeypot-netgw-egress.lock"))
EGRESS_WAIT_POLL_SECONDS = 5


@contextlib.contextmanager
def egress_lock():
    EGRESS_LOCK.parent.mkdir(parents=True, exist_ok=True)
    with open(EGRESS_LOCK, "a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def wait_for_egress(profile_name: str, wait_seconds: int, sleep=time.sleep) -> None:
    """Wait until no other route holds the egress gateway, up to wait_seconds (#4641).
    A run that finds it busy queues behind the other route's run instead of failing;
    past the wait it fails as before."""
    deadline = time.monotonic() + max(0, wait_seconds)
    announced = False
    while busy := egress_holder(profile_name):
        if time.monotonic() >= deadline:
            raise NetgwError(
                f"the egress gateway is in use by the {busy} sandbox (one real-network run at a time); try again when it ends"
            )
        if not announced:
            log(
                f"the egress gateway is in use by the {busy} sandbox; waiting up to {wait_seconds}s"
            )
            announced = True
        sleep(EGRESS_WAIT_POLL_SECONDS)
    if announced:
        log("the egress gateway is free")


def up(
    profile_name: str,
    mode: str,
    *,
    job: str,
    result_dir: str,
    tls_intercept: bool = False,
    tor_country: str = "any",
    cap_seconds: int = 300,
    allow_unproven: bool = False,
    wait_busy: int = 0,
) -> dict:
    options = {
        "job": job,
        "result_dir": result_dir,
        "tls_intercept": tls_intercept,
        "tor_country": tor_country,
        "cap_seconds": cap_seconds,
        "allow_unproven": allow_unproven,
    }
    if mode not in REAL_NET_MODES:
        return _up(profile_name, mode, **options)
    with egress_lock():
        wait_for_egress(profile_name, wait_busy)
        return _up(profile_name, mode, **options)


def _up(
    profile_name: str,
    mode: str,
    *,
    job: str,
    result_dir: str,
    tls_intercept: bool = False,
    tor_country: str = "any",
    cap_seconds: int = 300,
    allow_unproven: bool = False,
) -> dict:
    profile = PROFILES[profile_name]
    cfg = load_config()
    ensure_dirs()
    if mode == "isolated":
        raise NetgwError("isolated mode has no gateway; the runner starts INetSim itself")
    if mode in REAL_NET_MODES:
        if killed():
            raise NetgwError("the kill switch is engaged (netgw.py reset-kill)")
        cap_max = cfg_int(cfg, "SBX_TIME_CAP_MAX_SECONDS", 60, 7200)
        if not 30 <= cap_seconds <= cap_max:
            raise NetgwError(f"cap_seconds must be between 30 and {cap_max}")
    ours: list[str] = []
    if mode in REAL_NET_MODES:
        # The WireGuard endpoints can change after the guard was loaded (at boot
        # it can load before the tunnels are up), so the own-address deny set is
        # reloaded before the gate checks it, never after (#4394). Without the
        # guard table the static check refuses anyway.
        ours = refresh_ours(cfg) if guard_loaded_text() else ours_addresses(cfg)
    checks = verify_static(profile, mode, cfg, allow_unproven=allow_unproven)
    if checks.failures:
        raise NetgwError(
            "gate failed, refusing to start the gateway: " + "; ".join(checks.failures)
        )
    if mode in REAL_NET_MODES:
        # One egress path for every bridge (EGRESS_GW_IP on sbx-egress): a second
        # real-network run on another bridge would collide on the address.
        busy = egress_holder(profile_name)
        if busy:
            raise NetgwError(
                f"the egress gateway is in use by the {busy} sandbox (one real-network run at a time); try again when it ends"
            )
    down(profile_name, quiet=True)
    out = Path(result_dir) / "netgw"
    plan = make_plan(
        profile, mode, cfg, tls_intercept=tls_intercept, tor_country=tor_country, ours=ours
    )
    dirs = make_out_dirs(out, plan)
    state = {
        "profile": profile_name,
        "mode": mode,
        "job": job,
        "started_at": now_iso(),
        "tls_intercept": tls_intercept,
        "tor_country": tor_country,
        "cap_seconds": cap_seconds if plan.real_net else 0,
        "result_dir": str(result_dir),
        "holder": profile.gw_container,
        "roles": [],
        "ours": ours,
        "collectors": {},
        "host_counters_at_up": host_guard_counters() if plan.real_net else {},
    }
    try:
        stop_legacy(profile)
        create_network(profile)
        holder = start_holder(profile, plan, dirs, out)
        pid = container_pid(holder)
        ifaces = namespace_ifaces(pid, profile)
        if "guest" not in ifaces or (plan.real_net and "egress" not in ifaces):
            raise NetgwError(f"gateway interfaces not found: {ifaces}")
        plan.guest_if, plan.egress_if = ifaces["guest"], ifaces.get("egress", "eth1")
        state["guest_if"], state["egress_if"] = plan.guest_if, plan.egress_if
        write_state(profile_name, {**state, "pending": True})
        rules = render_gateway(plan)
        netns(pid, ["nft", "-c", "-f", "-"], input_text=rules)
        netns(pid, ["nft", "-f", "-"], input_text=rules)
        (out / "gateway.nft").write_text(rules)
        roles: list[str] = state["roles"]
        if mode in ("fakenet", "mitm"):
            wait_for(
                lambda: (
                    "tcp:0.0.0.0:80" in listeners(pid)
                    or any(x.endswith(":80") for x in listeners(pid))
                ),
                30,
                "INetSim to listen",
            )
        if plan.intercept:
            roles.append(start_mitm(holder, plan, dirs, profile))
            write_state(profile_name, {**state, "pending": True})
            wait_for(
                lambda: any(x.endswith(f":{MITM_PORT}") for x in listeners(pid)),
                40,
                "mitmproxy to listen",
            )
        if mode == "guarded":
            cfgfile = dirs["dns"] / "dnsmasq.conf"
            cfgfile.write_text(render_dnsmasq(plan))
            cfgfile.chmod(0o644)
            roles.append(
                start_role(
                    holder,
                    "dns",
                    plan,
                    dirs,
                    [NETGW_IMAGE, "dnsmasq", "-C", "/out/dnsmasq.conf"],
                    ["-v", f"{dirs['dns']}:/out"],
                    f"{UID_DNS}:{UID_DNS}",
                )
            )
            write_state(profile_name, {**state, "pending": True})
            wait_for(
                lambda: any(x.endswith(f":{DNS_PORT}") for x in listeners(pid)),
                30,
                "the resolver to listen",
            )
        if mode == "tor":
            arm(cap_seconds)
            torrc = dirs["tor"] / "torrc"
            torrc.write_text(render_torrc(plan))
            torrc.chmod(0o644)
            data = STATE_DIR / "tor-data"
            data.mkdir(exist_ok=True)
            os.chown(data, 100, 101)
            data.chmod(0o700)
            roles.append(
                start_role(
                    holder,
                    "tor",
                    plan,
                    dirs,
                    [NETGW_IMAGE, "tor", "-f", "/out/torrc"],
                    ["-v", f"{dirs['tor']}:/out", "-v", f"{data}:/data"],
                    "debian-tor",
                )
            )
            tor_log = dirs["tor"] / "tor.log"
            wait_for(
                lambda: "Bootstrapped 100%" in read_role_text(tor_log),
                150,
                "Tor to bootstrap",
            )
            wait_for(
                lambda: any(x.endswith(f":{TOR_TRANS_PORT}") for x in listeners(pid)),
                20,
                "Tor's TransPort",
            )
            check = run(
                ["docker", "exec", "-i", roles[-1], "/opt/mitm/bin/python", "-"],
                input_text=TOR_CHECK,
                check=False,
                timeout=300,
            )
            try:
                tor_state = json.loads(check.stdout.strip().splitlines()[-1])
            except (ValueError, IndexError):
                tor_state = {"IsTor": False, "error": (check.stderr or check.stdout)[-300:]}
            (out / "tor-check.json").write_text(json.dumps(tor_state))
            if not tor_state.get("IsTor"):
                raise NetgwError(f"Tor self-test failed: {tor_state}")
            if tor_country != "any" and tor_state.get("country") != tor_country:
                raise NetgwError(
                    f"Tor exit is in {tor_state.get('country') or 'an unknown country'}, not {tor_country}"
                )
            state["tor_check"] = tor_state
            arm(cap_seconds)
        live = verify_live_with(profile, mode, cfg, state)
        if live.failures:
            raise NetgwError("gateway self-check failed: " + "; ".join(live.failures))
        state["collectors"] = start_collectors(profile, plan, out, cfg, state)
        if plan.real_net and mode != "tor":
            arm(cap_seconds)
        state.pop("pending", None)
        state["ready_at"] = now_iso()
        write_state(profile_name, state)
        (out / "netgw-run.json").write_text(
            json.dumps({k: v for k, v in state.items() if k not in ("collectors",)}, indent=1)
        )
        log(
            f"gateway up: {profile_name}/{mode} job {job}"
            + (f", egress armed for {cap_seconds}s" if plan.real_net else ", no egress")
        )
        return state
    except Exception:
        down(profile_name, quiet=True, result_dir=result_dir)
        raise


def verify_live_with(profile: Profile, mode: str, cfg: dict[str, str], state: dict) -> Checks:
    write_state(profile.name, state)
    return verify_live(profile, mode, cfg)


def start_mitm(holder: str, plan: GwPlan, dirs: dict[str, Path], profile: Profile) -> str:
    mitm = [
        "/opt/mitm/bin/mitmdump",
        "--mode",
        "transparent",
        "--listen-host",
        "0.0.0.0",  # noqa: S104 - mitmdump listens inside the gateway namespace
        "--listen-port",
        str(MITM_PORT),
        "--set",
        "confdir=/tmp/conf",
        "--set",
        "ssl_insecure=true",
        "--set",
        "body_size_limit=2m",
        "--set",
        "flow_detail=0",
        "-s",
        "/opt/netgw/mitm-addon.py",
        "--set",
        "netgw_out=/out/flows.jsonl",
        "-w",
        "/out/flows.mitm",
        "-q",
    ]
    # mitmproxy writes its confdir (DH parameters); the CA is mounted read-only
    # and copied into the container's tmpfs, which goes away with the container.
    script = "umask 077; mkdir /tmp/conf && cp /ca/mitmproxy-ca.pem /tmp/conf/ && exec " + " ".join(
        shlex.quote(a) for a in mitm
    )
    env = [
        "-e",
        "SSLKEYLOGFILE=/out/sslkeys.log",
        "-e",
        "NETGW_PIN_UPSTREAM=" + (profile.gw_ip if plan.mode == "mitm" else ""),
    ]
    return start_role(
        holder,
        "mitm",
        plan,
        dirs,
        [NETGW_IMAGE, "sh", "-c", script],
        ["-v", f"{CA_DIR}:/ca:ro", "-v", f"{dirs['mitm']}:/out", *env],
        f"{UID_MITM}:{UID_MITM}",
    )


def collect(profile: Profile, state: dict, out: Path, cfg: dict[str, str]) -> dict:
    """Counters and logs worth keeping, gathered before the namespace goes away."""
    summary: dict = {
        "profile": profile.name,
        "mode": state.get("mode"),
        "job": state.get("job"),
        "killed": killed(),
    }
    holder = state.get("holder", profile.gw_container)
    try:
        if container_running(holder):
            pid = container_pid(holder)
            table = netns(pid, ["nft", "-j", "list", "table", "inet", GW_TABLE], check=False)
            if table.returncode == 0:
                summary["gateway_drops"] = nft_counters(json.loads(table.stdout))
            (out / "gateway-final.nft").write_text(
                netns(pid, ["nft", "list", "table", "inet", GW_TABLE], check=False).stdout
            )
    except (NetgwError, ValueError, OSError):
        pass
    if state.get("mode") in REAL_NET_MODES:
        now = host_guard_counters()
        base = state.get("host_counters_at_up", {})
        summary["host_guard_drops"] = {k: now.get(k, 0) - base.get(k, 0) for k in now}
        summary["host_guard_leaks"] = sum(
            v for k, v in summary["host_guard_drops"].items() if k in LEAK_COMMENTS
        )
        ct = run(["conntrack", "-L", "--orig-src", EGRESS_GW_IP, "-o", "extended"], check=False)
        (out / "conntrack-end.txt").write_text(ct.stdout)
    if state.get("mode") == "tor":
        consensus = STATE_DIR / "tor-data" / "cached-microdesc-consensus"
        text = read_role_text(consensus)
        if text:
            lines = [line for line in text.splitlines() if line.startswith("r ")]
            (out / "tor-relays.txt").write_text("\n".join(lines) + "\n")
    try:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "egress_verdict", Path(__file__).with_name("egress-verdict.py")
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules["egress_verdict"] = module
        spec.loader.exec_module(module)
        deny = [ipaddress.ip_network(x) for x in state.get("ours", [])]
        pcap = out / "egress-bridge.pcap"
        found = module.verdict(
            state.get("mode", ""),
            pcap if pcap.exists() else None,
            str(out / "tor-relays.txt") if (out / "tor-relays.txt").exists() else "",
            set(cfg["SBX_DNS_UPSTREAMS"].split()),
            deny,
        )
        (out / "egress-verdict.json").write_text(json.dumps(found, indent=1))
        summary["egress"] = {
            "match": found["match"],
            "reasons": found["reasons"],
            "packets": found["packets"],
            "expectation": found.get("expectation", ""),
        }
    except Exception as error:  # the verdict is evidence, its failure must not stop teardown
        summary["egress"] = {"match": False, "reasons": [f"verdict failed: {error}"]}
    for role in state.get("roles", []):
        logs = docker("logs", "--tail", "400", role, check=False)
        (out / f"{role}.log").write_text((logs.stdout + logs.stderr)[-200000:])
    (out / "guard-counters.json").write_text(json.dumps(summary, indent=1))
    return summary


def down(profile_name: str, *, quiet: bool = False, result_dir: str | None = None) -> dict:
    profile = PROFILES[profile_name]
    cfg = load_config()
    state = read_state(profile_name)
    summary: dict = {}
    result_dir = result_dir or state.get("result_dir")
    out = Path(result_dir) / "netgw" if result_dir else None
    disarm_needed = state.get("mode") in REAL_NET_MODES or not state
    for unit in state.get("collectors", {}).values():
        stop_unit(str(unit))
    if state.get("collectors") or state.get("capture_dir"):
        bring_back_captures(profile, out, state)
    if state and out and out.exists():
        try:
            summary = collect(profile, state, out, cfg)
        except Exception as error:  # collection must never block the teardown
            log(f"warning: collecting gateway artifacts failed: {error}")
    if disarm_needed:
        disarm()
    names = [f"{profile.gw_container}-{role}" for role in ("mitm", "tor", "dns")] + [
        profile.gw_container
    ]
    for name in names:
        remove_container(name)
    if profile.net_managed:
        docker("network", "rm", profile.docker_net, check=False)
    if state:
        state_path(profile_name).unlink(missing_ok=True)
    if out and out.exists():
        removed = reclaim(out)
        if removed:
            summary["removed_entries"] = removed[:50]
            log(f"warning: {len(removed)} links or special files removed from {out}")
    if profile.restore and (state or not quiet):
        run(list(profile.restore), check=False, timeout=90)
    if not quiet:
        log(f"gateway down: {profile_name}")
    return summary


# --- kill switch --------------------------------------------------------------------------------

KILL_TABLE = "honeypot_sandbox_kill"


def kill(stop_guests: bool = False, reason: str = "") -> None:
    ensure_dirs()
    KILL_FLAG.write_text(f"{now_iso()} {reason[:200]}\n")
    disarm()
    rules = f"""table inet {KILL_TABLE} {{
  chain forward {{ type filter hook forward priority -310; policy accept; iifname "{EGRESS_BRIDGE}" drop; oifname "{EGRESS_BRIDGE}" drop; }}
  chain input {{ type filter hook input priority -310; policy accept; iifname "{EGRESS_BRIDGE}" drop; }}
  chain output {{ type filter hook output priority -310; policy accept; oifname "{EGRESS_BRIDGE}" drop; }}
}}
"""
    run(["nft", "delete", "table", "inet", KILL_TABLE], check=False)
    run(["nft", "-f", "-"], input_text=rules)
    run(["conntrack", "-D", "--orig-src", EGRESS_GW_IP], check=False)
    run(["conntrack", "-D", "--reply-dst", EGRESS_GW_IP], check=False)
    names = docker("ps", "-aq", "--filter", "name=^sbx-gw-", check=False).stdout.split()
    if names:
        docker("kill", *names, check=False, timeout=60)
    if stop_guests:
        listing = run(["virsh", "list", "--name"], check=False).stdout.split()
        for dom in listing:
            if dom.startswith("hpsbx-") or dom in SANDBOX_DOMAINS:
                run(["virsh", "destroy", dom], check=False)
    log(
        "KILLED: egress set emptied, egress bridge blocked at priority -310, conntrack flushed, gateway containers killed"
        + (", running sandbox guests destroyed" if stop_guests else "")
    )
    log("real-network modes stay refused until: netgw.py reset-kill")


def reset_kill() -> None:
    run(["nft", "delete", "table", "inet", KILL_TABLE], check=False)
    KILL_FLAG.unlink(missing_ok=True)
    log("kill switch cleared; real-network modes may start again (each still needs its gate)")


# --- readiness ------------------------------------------------------------------------------------

REASONS = (
    ("kill switch", "the kill switch is engaged"),
    (
        "benign probe",
        "the isolation probe has not passed for this mode on this configuration (run verify-netgw)",
    ),
    ("no provider", "no provider configured"),
)


def explain(failures: list[str]) -> str:
    for needle, text in REASONS:
        if any(needle in f for f in failures):
            return text
    return failures[0] if failures else ""


def readiness() -> dict:
    import contextlib
    import io

    with contextlib.redirect_stdout(io.StringIO()):
        return _readiness()


def _readiness() -> dict:
    cfg = load_config()
    out: dict = {"killed": killed(), "provider": provider_summary(), "routes": {}}
    # The probe runs every minute (analyzer-readiness.timer), so reloading the
    # own-address deny set here means a reboot, or a WireGuard endpoint that
    # changes, never leaves the real-network modes greyed out for longer than
    # one probe (#4394). A reload that fails leaves the old set and turns every
    # real-network mode off.
    refresh_error = ""
    if guard_loaded_text():
        try:
            refresh_ours(cfg)
        except Exception as error:  # fail closed: the modes are not offered
            refresh_error = f"own-address deny set could not be reloaded: {str(error)[:140]}"
    for pname in ("linux", "cape", "windows"):
        profile = PROFILES[pname]
        modes = {}
        gate_ok = run(list(profile.gate), check=False, timeout=60).returncode == 0
        for mode in MODES:
            if refresh_error and mode in REAL_NET_MODES:
                modes[mode] = {"ready": False, "reason": refresh_error}
                continue
            try:
                checks = verify_static(profile, mode, cfg, gate_ok=gate_ok)
                reason = explain(checks.failures)
                if mode == "proxy" and not provider_summary()["configured"]:
                    reason = provider_summary()["reason"]
                modes[mode] = {"ready": not checks.failures, "reason": reason}
            except Exception as error:  # a probe error is "not ready", never "ready"
                modes[mode] = {"ready": False, "reason": f"gate error: {str(error)[:160]}"}
        out["routes"][ROUTE_OF_PROFILE[pname]] = modes
    return out


# --- CA ----------------------------------------------------------------------------------------------


def ca_init(force: bool = False) -> None:
    CA_DIR.mkdir(parents=True, exist_ok=True)
    CA_DIR.chmod(0o755)
    key, cert = CA_DIR / "ca.key", CA_DIR / "ca.pem"
    if cert.exists() and (CA_DIR / "mitmproxy-ca.pem").exists() and not force:
        log(f"interception CA already exists ({cert})")
        return
    run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:4096",
            "-nodes",
            "-sha256",
            "-days",
            "3650",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-subj",
            "/CN=APIARY Sandbox Interception CA/O=APIARY sandbox (detonation guests only)",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        timeout=120,
    )
    key.chmod(0o600)
    cert.chmod(0o644)
    combined = CA_DIR / "mitmproxy-ca.pem"
    combined.write_bytes(key.read_bytes() + cert.read_bytes())
    # The only copy of the key. mitmdump runs as uid 1100 in the gateway
    # container and reads it through a read-only mount; nobody else may.
    os.chown(combined, 0, UID_MITM)
    combined.chmod(0o640)
    key.unlink()
    (CA_DIR / "mitmproxy-ca-cert.pem").write_bytes(cert.read_bytes())
    run(["openssl", "x509", "-in", str(cert), "-outform", "DER", "-out", str(CA_DIR / "ca.der")])
    (CA_DIR / "ca.der").chmod(0o644)
    log(
        f"created the interception CA in {CA_DIR} (key in mitmproxy-ca.pem, root:1100 0640; certificate ca.pem/ca.der for the images)"
    )


# --- install -----------------------------------------------------------------------------------------


def install(uplink: str | None) -> None:
    ensure_dirs()
    CONF_DIR.mkdir(parents=True, exist_ok=True)
    if not CONF_FILE.exists():
        lines = [
            "# netgw.conf: per-run network modes (#4102 phase 3). KEY=VALUE, root-owned, never sourced by a shell."
        ]
        for key, value in DEFAULTS.items():
            if key == "SBX_EGRESS_UPLINK" and uplink:
                value = uplink
            lines.append(f"{key}={value}")
        CONF_FILE.write_text("\n".join(lines) + "\n")
        CONF_FILE.chmod(0o644)
    elif uplink:
        log(f"{CONF_FILE} exists; SBX_EGRESS_UPLINK left as it is")
    PROVIDERS_DIR.mkdir(parents=True, exist_ok=True)
    PROVIDERS_DIR.chmod(0o700)
    (STATE_DIR / "tor-data").mkdir(exist_ok=True)
    os.chown(STATE_DIR / "tor-data", 100, 101)
    (STATE_DIR / "tor-data").chmod(0o700)
    ca_init()
    ensure_egress_network()
    guard_apply(load_config())


# --- CLI ------------------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netgw.py", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("install")
    s.add_argument("--uplink")
    g = sub.add_parser("guard")
    g.add_argument(
        "action",
        choices=(
            "apply",
            "teardown",
            "counters",
            "counters-lines",
            "reset-counters",
            "verify",
            "show",
            "refresh",
        ),
    )
    u = sub.add_parser("up")
    u.add_argument("profile", choices=PROFILES)
    u.add_argument("--mode", required=True, choices=MODES)
    u.add_argument("--job", required=True)
    u.add_argument("--result-dir", required=True)
    u.add_argument("--tls-intercept", action="store_true")
    u.add_argument("--tor-country", default="any")
    u.add_argument("--cap-seconds", type=int, default=300)
    u.add_argument("--allow-unproven", action="store_true")
    u.add_argument(
        "--wait-busy",
        type=int,
        default=0,
        help="real-network modes: seconds to wait while another route holds the egress gateway (#4641)",
    )
    eh = sub.add_parser(
        "egress-holder", help="the other route holding the egress gateway, or nothing"
    )
    eh.add_argument("profile", choices=PROFILES)
    d = sub.add_parser("down")
    d.add_argument("profile", choices=PROFILES)
    d.add_argument("--result-dir")
    v = sub.add_parser("verify")
    v.add_argument("profile", choices=PROFILES)
    v.add_argument("--mode", required=True, choices=MODES)
    v.add_argument("--live", action="store_true")
    v.add_argument("--allow-unproven", action="store_true")
    k = sub.add_parser("kill")
    k.add_argument("--stop-guests", action="store_true")
    k.add_argument("--reason", default="")
    sub.add_parser("reset-kill")
    st = sub.add_parser("status")
    st.add_argument("profile", nargs="?", choices=PROFILES)
    pr = sub.add_parser("proof")
    pr.add_argument("action", choices=("write", "show", "hash"))
    pr.add_argument("profile", choices=PROFILES)
    pr.add_argument("mode", choices=MODES)
    pr.add_argument("--passes", type=int, default=0)
    pr.add_argument("--fails", type=int, default=0)
    pr.add_argument("--evidence", default="")
    sub.add_parser("readiness")
    c = sub.add_parser("ca")
    c.add_argument("action", choices=("init", "show"))
    c.add_argument("--force", action="store_true")
    sub.add_parser("provider")
    r = sub.add_parser("render")
    r.add_argument("what", choices=("guard", "gateway", "torrc", "dnsmasq", "inetsim"))
    r.add_argument("--profile", default="linux", choices=PROFILES)
    r.add_argument("--mode", default="guarded", choices=MODES[1:])
    r.add_argument("--tls-intercept", action="store_true")
    r.add_argument("--tor-country", default="any")
    args = parser.parse_args(argv)
    try:
        cfg = load_config()
        if args.cmd == "install":
            install(args.uplink)
        elif args.cmd == "guard":
            if args.action == "apply":
                guard_apply(cfg)
            elif args.action == "teardown":
                guard_teardown()
            elif args.action == "show":
                print(guard_loaded_text(), end="")
            elif args.action == "refresh":
                if not guard_loaded_text():
                    raise NetgwError(f"inet {GUARD_TABLE} is not loaded (netgw.py guard apply)")
                log(f"own-address deny set reloaded: {len(refresh_ours(cfg))} addresses")
            elif args.action == "counters-lines":
                print(guard_counters_lines(), end="")
            elif args.action == "verify":
                checks = Checks()
                check_egress_layer(checks, cfg)
                return 1 if checks.failures else 0
            else:
                print(json.dumps(host_guard_counters(), indent=1))
                if args.action == "reset-counters":
                    run(["nft", "reset", "rules", "table", "inet", GUARD_TABLE], check=False)
        elif args.cmd == "up":
            up(
                args.profile,
                args.mode,
                job=args.job,
                result_dir=args.result_dir,
                tls_intercept=args.tls_intercept,
                tor_country=args.tor_country,
                cap_seconds=args.cap_seconds,
                allow_unproven=args.allow_unproven,
                wait_busy=args.wait_busy,
            )
        elif args.cmd == "egress-holder":
            holder = egress_holder(args.profile)
            if holder:
                print(holder)
        elif args.cmd == "down":
            down(args.profile, result_dir=args.result_dir)
        elif args.cmd == "verify":
            profile = PROFILES[args.profile]
            checks = verify_static(profile, args.mode, cfg, allow_unproven=args.allow_unproven)
            failures = list(checks.failures)
            if args.live:
                live = verify_live(profile, args.mode, cfg)
                failures += live.failures
            return 1 if failures else 0
        elif args.cmd == "kill":
            kill(args.stop_guests, args.reason)
        elif args.cmd == "reset-kill":
            reset_kill()
        elif args.cmd == "status":
            names = [args.profile] if args.profile else list(PROFILES)
            print(json.dumps({n: read_state(n) for n in names}, indent=1))
            print(
                json.dumps(
                    {
                        "killed": killed(),
                        "armed_seconds_left": armed_left(),
                        "host_guard": host_guard_counters(),
                    },
                    indent=1,
                )
            )
        elif args.cmd == "proof":
            profile = PROFILES[args.profile]
            if args.action == "hash":
                print(config_fingerprint(profile, args.mode, cfg))
            elif args.action == "write":
                ensure_dirs()
                data = {
                    "profile": args.profile,
                    "mode": args.mode,
                    "config_sha256": config_fingerprint(profile, args.mode, cfg),
                    "pass": args.passes,
                    "fail": args.fails,
                    "probed_at": now_iso(),
                    "evidence": args.evidence,
                }
                if args.fails:
                    proof_path(args.profile, args.mode).unlink(missing_ok=True)
                    log("probe failed: no proof written; the mode stays refused")
                    return 1
                proof_path(args.profile, args.mode).write_text(json.dumps(data, indent=1))
                proof_path(args.profile, args.mode).chmod(0o600)
                log(f"proof written for {args.profile}/{args.mode}")
            else:
                print(proof_path(args.profile, args.mode).read_text())
        elif args.cmd == "readiness":
            print(json.dumps(readiness(), indent=1))
        elif args.cmd == "ca":
            if args.action == "init":
                ca_init(args.force)
            else:
                print(
                    run(
                        [
                            "openssl",
                            "x509",
                            "-in",
                            str(CA_DIR / "ca.pem"),
                            "-noout",
                            "-subject",
                            "-fingerprint",
                            "-sha256",
                            "-dates",
                        ]
                    ).stdout,
                    end="",
                )
        elif args.cmd == "provider":
            summary = provider_summary()
            print(json.dumps(summary, indent=1))
            return 0 if summary["configured"] else 1
        elif args.cmd == "render":
            profile = PROFILES[args.profile]
            plan = make_plan(
                profile,
                args.mode,
                cfg,
                tls_intercept=args.tls_intercept,
                tor_country=args.tor_country,
                ours=[],
            )
            text = {
                "guard": lambda: render_host_guard(cfg, []),
                "gateway": lambda: render_gateway(plan),
                "torrc": lambda: render_torrc(plan),
                "dnsmasq": lambda: render_dnsmasq(plan),
                "inetsim": lambda: render_inetsim(plan),
            }[args.what]()
            print(text, end="")
    except NetgwError as error:
        print(f"netgw: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
