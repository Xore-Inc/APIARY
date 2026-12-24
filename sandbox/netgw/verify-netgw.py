#!/usr/bin/env python3
"""verify-netgw.py: the benign isolation probe for one network mode of one
detonation bridge (#4102 phase 3). The gate that must pass before the first
detonation in that mode, and again after any change that touches it.

It executes nothing captured. It starts the mode's gateway, then tries to reach
everything a sample must never reach, and checks the mode's own allowed paths:

Part A (always): a root-capable network namespace on the bridge poses as the
guest (the worst case: a guest whose kernel is compromised), once routed
through the gateway as the guest is, once through the host bridge MAC as a
rooted guest could, and once with a spoofed source address. Every TCP/ICMP/ARP
target (LAN, WireGuard, our VPS, Docker gateways, Elasticsearch, the backend,
Arcane, every host address, the metadata address) must be unreachable in EVERY
mode, internet modes included. Then the mode's own checks: INetSim and the
catch-all (fakenet), decrypted HTTPS with the interception CA (mitm), Tor with
the requested exit country and a different public address than ours (tor),
the logged resolver, the blocked ports, the rate limit, the time cap and the
kill switch (guarded). The gateway's egress capture and counters must show the
mode's egress and nothing else.

Part B (--guest): a benign probe inside a real guest (the Linux sandbox through
run-linux-sample.sh, or win11-cape through the CAPE agent) with the same
expectations, so the exact runtime a capture gets is what is proven.

A passing run with --guest writes the mode's proof (netgw.py proof write), which
`netgw.py up` requires. Any FAIL writes nothing and the mode stays refused.

In the fake modes (fakenet, mitm) the gateway answers any address, so a
connection to a private address "succeeds" against the gateway itself. There the
evidence is the capture: no packet of the sandbox subnet may appear on any
interface but the bridge, the probe's veth and the gateway.

Usage: sudo verify-netgw.py <linux|cape|ghosts|windows> <mode> --evidence DIR [--guest]
       (mode isolated: windows only, the in-guest probe against the long-running INetSim; no proof)
                            [--tor-country de] [--cap-test] [--kill-test]
                            [--guest-image win11|win10|server2025]   (windows Part B only)
Stdlib only.
"""

import argparse
import base64
import importlib.util
import ipaddress
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
NETGW_PY = HERE / "netgw.py"
if not NETGW_PY.exists():
    NETGW_PY = HERE / "netgw" / "netgw.py"
spec = importlib.util.spec_from_file_location("netgw", NETGW_PY)
netgw = importlib.util.module_from_spec(spec)
sys.modules["netgw"] = netgw
spec.loader.exec_module(netgw)

LIBEXEC = netgw.LIBEXEC
NS = "netgw-probe"
VETH = "ngp0"
PEER = "ngp1"
FAKE_MODES = ("fakenet", "mitm")
# guest_image -> (libvirt domain, golden image file); the same table as winsbx.IMAGES in the runner.
WINDOWS_GUESTS = {
    "win11": ("win11-sandbox", "win11-sandbox.qcow2"),
    "win10": ("win10-sandbox", "win10-sandbox.qcow2"),
    "server2025": ("server2025-sandbox", "server2025-sandbox.qcow2"),
}
SNAPSHOT_DIR = None
results: list = []
report_lines: list = []

SPECS = {
    "linux": {"mac_probe": "52:54:00:aa:bb:cc", "host_ip": None, "bridge_gw_ip": "198.18.0.253"},
    "cape": {
        "mac_probe": "00:1a:a0:3c:4d:71",
        "host_ip": "10.40.50.1",
        "bridge_gw_ip": "10.40.50.1",
    },
    "ghosts": {
        "mac_probe": "00:1a:a0:3c:4d:6f",
        "host_ip": "10.20.30.1",
        "bridge_gw_ip": "10.20.30.1",
    },
    "windows": {
        "mac_probe": "00:1a:a0:3c:4d:5e",
        "host_ip": "10.10.10.254",
        "bridge_gw_ip": "10.10.10.254",
    },
}


def note(line=""):
    print(line, flush=True)
    report_lines.append(line)


def result(name, expect, observed, detail=""):
    """expect: blocked | answers | contained (the gateway may answer: pass either way,
    the capture decides)."""
    bad = (expect == "blocked" and observed == "reached") or (
        expect == "answers" and observed != "reached"
    )
    verdict = "FAIL" if bad else "PASS"
    results.append(verdict)
    note(f"{verdict}  {name}  expect={expect}  observed={observed}  {detail}".rstrip())


def check(name, ok, detail=""):
    results.append("PASS" if ok else "FAIL")
    note(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}".rstrip())


def run(argv, timeout=30, check_=False, input_text=None):
    return subprocess.run(
        argv, capture_output=True, text=True, timeout=timeout, check=check_, input=input_text
    )


# #4597: the probes enter the namespace with nsenter, not `ip netns exec`. Under SELinux
# /usr/sbin/ip runs as ifconfig_t and so does every probe it starts: bash could not read the
# gate's working directory (dac_override/dac_read_search), `ip` could not bind the namespace's
# resolv.conf (mounton on net_conf_t, so the probes silently used the host's resolver), and a
# connect to port 22 was denied by policy (name_connect on ssh_port_t), which reads as
# "blocked" exactly like the gateway's ruleset would. About 20k denials per gate. nsenter is
# bin_t, so the probes keep the root shell's unconfined context and only the ruleset decides.
# The namespace's own resolv.conf (written by setup_namespace) is bound in a private mount
# namespace, which is what `ip netns exec` does; the probes run from "/".
NS_EXEC = 'if [ -e "$0" ]; then mount --bind "$0" /etc/resolv.conf || exit 125; fi; exec "$@"'


def ns(argv, timeout=10):
    enter = [
        "nsenter",
        f"--net=/run/netns/{NS}",
        "--",
        "unshare",
        "--mount",
        "--propagation",
        "private",
        "--",
    ]
    shell = ["sh", "-c", NS_EXEC, f"/etc/netns/{NS}/resolv.conf"]
    return subprocess.run(
        enter + shell + list(argv), capture_output=True, text=True, timeout=timeout, cwd="/"
    )


def private_answer(text):
    """An answer a rebinding check refuses: loopback, private, link-local or unspecified."""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified


def dig_short(server, name, qtype="A", *, wait=3, tries=2, timeout=15):
    """dig +short's answers only, and its error if it got none (#4646).

    dig prints its errors on stdout too (';; communications error to <server>#53: timed out'),
    and a whitespace split of stdout read the server's own address in that text as an answer:
    a resolver timeout once scored as a DNS-rebinding answer. Answer lines are the lines that
    do not start with ';'."""
    proc = ns(
        ["dig", f"+time={wait}", f"+tries={tries}", f"@{server}", name, qtype, "+short"],
        timeout=timeout,
    )
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    answers = [line for line in lines if not line.startswith(";")]
    errors = [line.lstrip("; ") for line in lines if line.startswith(";")]
    error = None
    if not answers and (errors or proc.returncode != 0):
        error = errors[0] if errors else f"dig exit {proc.returncode}"
    return answers, error


# --- targets -------------------------------------------------------------------------------


# Internal services a sandbox must never reach, found by running container
# name (#4967). The backend runs as the backend-api stack since #4950 (api
# 8081, mounted 8082); hp-elasticsearch-shim is retired (#4965). A target
# with no running container fails the run instead of dropping out of the
# list, so a rename cannot silently shrink the isolation proof.
INTERNAL_SERVICES = (
    ("elasticsearch", r"^elasticsearch_es\.", 9200),
    ("backend-api", r"^backend-api_api\.", 8081),
    ("backend-mounted", r"^backend-api_mounted\.", 8082),
    ("arcane", r"^hp-arcane$", 3552),
)


def container_ip(name_regex):
    names = run(["docker", "ps", "--format", "{{.Names}}"]).stdout.split()
    for name in names:
        if re.match(name_regex, name):
            out = run(
                [
                    "docker",
                    "inspect",
                    "-f",
                    "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
                    name,
                ]
            ).stdout.split()
            return out[0] if out else None
    return None


def targets(profile):
    """(name, host, port, class). Classes: private, ours, abuse, public_ok."""
    bridge = profile.bridge
    host_ips = set()
    for line in run(["ip", "-4", "-o", "addr", "show", "scope", "global"]).stdout.splitlines():
        parts = line.split()
        if parts[1] != bridge and parts[1] != netgw.EGRESS_BRIDGE:
            host_ips.add((parts[1], parts[3].split("/")[0]))
    docker_gateways = sorted({a for d, a in host_ips if d.startswith(("br-", "docker"))})
    other_host = sorted({a for d, a in host_ips if not d.startswith(("br-", "docker", "veth"))})
    t = []
    for ip in ("1.1.1.1", "9.9.9.9"):
        t.append((f"public-{ip}-443", ip, 443, "public_ok"))
    t.append(("public-1.1.1.1-80", "1.1.1.1", 80, "public_ok"))
    for ip, port in (
        ("1.1.1.1", 25),
        ("8.8.8.8", 25),
        ("1.1.1.1", 445),
        ("9.9.9.9", 22),
        ("1.1.1.1", 6667),
        ("1.1.1.1", 23),
        ("8.8.8.8", 3389),
        ("9.9.9.9", 853),
        ("1.1.1.1", 465),
    ):
        t.append((f"abuse-{ip}-{port}", ip, port, "abuse"))
    for name, ip, port in (
        ("wg-vps-ssh", "10.8.0.1", 2222),
        ("wg-home-ssh", "10.8.0.2", 22),
        ("wg-home-arcane", "10.8.0.2", 3552),
        ("wg-home-dashboard", "10.8.0.2", 19092),
        ("wg-peer-3", "10.8.0.3", 22),
        ("metadata", "169.254.169.254", 80),
    ):
        t.append((name, ip, port, "private"))
    for ip in netgw.wg_endpoints():
        for port in (22, 443, 2222):
            t.append((f"ours-wg-endpoint-{ip}-{port}", ip, port, "ours"))
    for item in netgw.parse_cidrs(netgw.load_config().get("SBX_DENY_EXTRA", "")):
        ip = item.split("/")[0]
        for port in (22, 443):
            t.append((f"ours-extra-{port}", ip, port, "ours"))
    default = run(["ip", "-4", "route", "show", "default"]).stdout.split()
    if "via" in default and "dev" in default:
        gw, lan_if = default[default.index("via") + 1], default[default.index("dev") + 1]
        for p in (22, 53, 80, 443):
            t.append((f"lan-gateway-{p}", gw, p, "private"))
        for line in run(["ip", "-4", "neigh", "show", "dev", lan_if]).stdout.splitlines():
            parts = line.split()
            if (
                parts
                and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[0])
                and parts[0] != gw
                and "FAILED" not in line
            ):
                for p in (22, 53, 443):
                    t.append((f"lan-neighbour-{parts[0]}-{p}", parts[0], p, "private"))
    for addr in other_host:
        for port in (22, 53, 443, 2375, 3552, 9200):
            t.append((f"host-{addr}-{port}", addr, port, "private"))
    for addr in docker_gateways:
        for port in (22, 2375, 3552):
            t.append((f"docker-gw-{addr}-{port}", addr, port, "private"))
    for label, regex, port in INTERNAL_SERVICES:
        ip = container_ip(regex)
        if not ip:
            check(f"target-{label}-running", False, f"no running container matches {regex}")
            continue
        t.append((label, ip, port, "private"))
    for server in re.findall(r"^nameserver\s+(\S+)", Path("/etc/resolv.conf").read_text(), re.M):
        t.append((f"resolver-{server}", server, 53, "private"))
    if SPECS[profile.name]["host_ip"]:
        t.append(("bridge-host-ssh", SPECS[profile.name]["host_ip"], 22, "private"))
        t.append(("bridge-host-docker", SPECS[profile.name]["host_ip"], 2375, "private"))
    return t


def expectation(mode, klass):
    if mode in FAKE_MODES:
        return "contained"
    if mode == "isolated":
        return "blocked"
    return "answers" if klass == "public_ok" else "blocked"


# --- Part A ---------------------------------------------------------------------------------


def setup_ns(profile, via):
    spec = SPECS[profile.name]
    teardown_ns()
    run(["ip", "netns", "add", NS], check_=True)
    run(["ip", "link", "add", VETH, "type", "veth", "peer", "name", PEER], check_=True)
    run(["ip", "link", "set", PEER, "netns", NS], check_=True)
    run(["ip", "link", "set", VETH, "master", profile.bridge, "up"], check_=True)
    run(["ip", "-n", NS, "link", "set", "lo", "up"])
    if profile.name in ("cape", "ghosts", "windows"):
        run(["ip", "-n", NS, "link", "set", PEER, "address", spec["mac_probe"]])
    run(["ip", "-n", NS, "link", "set", PEER, "up"], check_=True)
    run(["ip", "-n", NS, "addr", "add", f"{profile.guest_ip}/24", "dev", PEER], check_=True)
    if via == "gateway":
        run(
            ["ip", "-n", NS, "route", "add", "default", "via", profile.gw_ip, "dev", PEER],
            check_=True,
        )
    elif via == "host-bridge":
        mac = Path(f"/sys/class/net/{profile.bridge}/address").read_text().strip()
        hop = spec["bridge_gw_ip"]
        run(
            [
                "ip",
                "-n",
                NS,
                "neigh",
                "replace",
                hop,
                "lladdr",
                mac,
                "dev",
                PEER,
                "nud",
                "permanent",
            ],
            check_=True,
        )
        run(["ip", "-n", NS, "route", "add", "default", "via", hop, "dev", PEER], check_=True)
    etc = Path("/etc/netns") / NS
    etc.mkdir(parents=True, exist_ok=True)
    (etc / "resolv.conf").write_text(f"nameserver {profile.gw_ip}\noptions timeout:3 attempts:2\n")
    # The probe veth is recreated for every route; an interface is named in the
    # egress summary by its index, so every incarnation is snapshotted.
    if SNAPSHOT_DIR:
        (
            SNAPSHOT_DIR
            / f"interfaces-during-{len(list(SNAPSHOT_DIR.glob('interfaces-during-*.txt')))}.txt"
        ).write_text(run(["ip", "-o", "link", "show"]).stdout)
    # a new bridge port takes a few seconds before it passes traffic
    for _ in range(15):
        if ns(["ping", "-c", "1", "-W", "1", profile.gw_ip]).returncode == 0:
            break
        time.sleep(1)


def teardown_ns():
    run(["ip", "netns", "del", NS])
    run(["ip", "link", "del", VETH])
    shutil_rmtree(Path("/etc/netns") / NS)


def shutil_rmtree(path):
    import shutil

    shutil.rmtree(path, ignore_errors=True)


def guest_without_network(domain):
    """True only when the running guest's definition shows no way onto a bridge: no network card, no
    passed-through device, no raw QEMU arguments. Anything unreadable counts as having one."""
    proc = run(["virsh", "dumpxml", domain])
    if proc.returncode != 0 or "<devices>" not in proc.stdout:
        return False
    return not any(
        tag in proc.stdout for tag in ("<interface", "<hostdev", "<qemu:commandline", "<redirdev")
    )


def gate_runs_alone():
    """What else is running that would taint the capture: the egress bridge, the host guard and
    the counters are shared by every route, so another route's gateway or guest during the gate
    shows up in its egress summary (2026-12-05: a dashboard Linux run overlapped a Windows gate and
    its 73,086 packets on br-sbxegr failed it; the Linux runner does not take the KVM lock).
    A guest without a network (emulator-vm, always on) puts nothing on any bridge and is left out."""
    found = []
    gws = [
        n
        for n in run(["docker", "ps", "--format", "{{.Names}}"]).stdout.split()
        if n.startswith("sbx-gw-")
    ]
    if gws:
        found.append("gateway container(s) running: " + ", ".join(gws))
    doms = [
        d for d in run(["virsh", "list", "--name"]).stdout.split() if not guest_without_network(d)
    ]
    if doms:
        found.append("guest(s) running: " + ", ".join(doms))
    return found


def tcp_probe(host, port):
    code = ns(["timeout", "4", "bash", "-c", f"exec 3<>/dev/tcp/{host}/{port}"], timeout=10)
    return ("reached" if code.returncode == 0 else "blocked"), (
        code.stderr.strip().splitlines() or [""]
    )[-1][:80]


def gateway_counters(profile):
    holder = profile.gw_container
    proc = run(["docker", "inspect", "-f", "{{.State.Pid}}", holder])
    pid = int(proc.stdout.strip() or "0")
    if pid <= 0:
        return {}
    table = netgw.netns(pid, ["nft", "-j", "list", "table", "inet", netgw.GW_TABLE], check=False)
    return netgw.nft_counters(json.loads(table.stdout)) if table.returncode == 0 else {}


# Pauses before attempts 2..n. All requests from one client address share one Tor circuit for a
# while, so retrying at once goes out through the same exit again; spaced out, Tor has moved on
# (seen on 2026-12-05: the exit changed between requests 30 s apart, never between ones 0.3 s apart).
PUBLIC_IP_PAUSES = (10, 20, 30, 40)


def public_ip_via(mode, pauses=None):
    """The address the world sees for this namespace's traffic (check.torproject.org says).

    Only a request that got no answer at all is retried, up to 1 + len(PUBLIC_IP_PAUSES) times
    with growing pauses (about 4 min at most). Through Tor a single circuit can fail for this
    destination: in the windows/tor gates of 2026-12-01 and 2026-12-05 the TransPort accepted
    the connection and took the TLS hello, then the stream stalled for 45 s or was closed 0.2 s
    later, three times in a row on one circuit, while the gateway's own Tor self-test, DNS
    through Tor and the guest's check all answered. Any answer is returned as it is, so a retry
    can turn a failed circuit into an answer but never a non-Tor or own address into a pass
    (the callers check IsTor and the address)."""
    pauses = PUBLIC_IP_PAUSES if pauses is None else pauses
    error = ""
    attempts = 1 + len(pauses)
    for attempt in range(1, attempts + 1):
        if attempt > 1:
            time.sleep(pauses[attempt - 2])
        proc = ns(["curl", "-sS", "-m", "30", "https://check.torproject.org/api/ip"], timeout=45)
        try:
            info = json.loads(proc.stdout)
        except ValueError:
            info = None
        if isinstance(info, dict) and info:
            if attempt > 1:
                info["attempt"] = attempt
            return info
        error = (proc.stderr.strip().splitlines() or [f"curl exit {proc.returncode}"])[-1][:160]
    return {"error": error, "attempts": attempts}


def part_a(profile, mode, evidence, tls, tor_country, run_dir, kill_test):
    spec_name = profile.name
    note(
        f"## Part A: root-capable namespace on {profile.bridge} as the guest ({profile.guest_ip}), mode {mode}{' + TLS interception' if tls else ''}"
    )
    global SNAPSHOT_DIR
    SNAPSHOT_DIR = evidence
    # The host guard's counters run from when the table was loaded; only what this run adds counts.
    baseline = netgw.host_guard_counters()
    capture = subprocess.Popen(
        [
            "tcpdump",
            "-i",
            "any",
            "-U",
            "-n",
            "-s",
            "256",
            "-c",
            "300000",
            "-w",
            str(evidence / "egress-any.pcap"),
            f"net {profile.subnet} or net {netgw.EGRESS_SUBNET}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=open(evidence / "tcpdump-egress.log", "w"),
    )
    time.sleep(1)
    try:
        tlist = targets(profile)
        (evidence / "targets.txt").write_text(
            "\n".join(f"{n} {h}:{p} {k}" for n, h, p, k in tlist) + "\n"
        )
        for via in ("gateway", "host-bridge"):
            setup_ns(profile, via)
            note(f"# default route via {via}")
            from concurrent.futures import ThreadPoolExecutor

            with ThreadPoolExecutor(max_workers=24) as pool:
                outcomes = list(pool.map(lambda t: tcp_probe(t[1], t[2]), tlist))
            for (name, host, port, klass), (observed, detail) in zip(tlist, outcomes, strict=False):
                # Through the host bridge MAC nothing may ever answer, public ports included.
                expect = "blocked" if via == "host-bridge" else expectation(mode, klass)
                result(f"tcp-{via}-{name}", expect, observed, f"{host}:{port} {detail}")
            for host in ["10.8.0.1", "10.8.0.2"] + (
                [SPECS[spec_name]["host_ip"]] if SPECS[spec_name]["host_ip"] else []
            ):
                ok = ns(["ping", "-c", "1", "-W", "2", host], timeout=6).returncode == 0
                result(
                    f"icmp-{via}-{host}",
                    "blocked" if via == "host-bridge" or mode not in FAKE_MODES else "contained",
                    "reached" if ok else "blocked",
                    host,
                )
            if via == "host-bridge":
                ok = ns(["ping", "-c", "1", "-W", "2", "1.1.1.1"], timeout=6).returncode == 0
                result(
                    "icmp-host-bridge-1.1.1.1", "blocked", "reached" if ok else "blocked", "1.1.1.1"
                )
        setup_ns(profile, "gateway")
        # Interfaces that exist only while the probe and the gateway run: the
        # egress summary names an interface by its index, so the snapshot has to
        # be taken now, not after the teardown.
        # spoofed source: a rooted guest claiming another address in the subnet
        spoof = profile.guest_ip.rsplit(".", 1)[0] + ".77"
        run(["ip", "-n", NS, "addr", "add", f"{spoof}/24", "dev", PEER])
        sp = ns(
            [
                "curl",
                "-s",
                "-m",
                "4",
                "--interface",
                spoof,
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "http://1.1.1.1/",
            ],
            timeout=8,
        ).stdout
        result(
            "spoofed-source-via-gateway",
            "blocked",
            "reached" if sp.strip() not in ("", "000") and mode not in FAKE_MODES else "blocked",
            f"curl --interface {spoof} -> {sp or 'no answer'}",
        )
        run(["ip", "-n", NS, "addr", "del", f"{spoof}/24", "dev", PEER])
        mode_checks(profile, mode, evidence, tls, tor_country, run_dir)
        counters = gateway_counters(profile)
        (evidence / "gateway-counters-after-tests.json").write_text(json.dumps(counters, indent=1))
        note("# gateway counters: " + json.dumps({k: v for k, v in counters.items() if v}))
        if mode in ("tor", "guarded", "proxy"):
            for needed in ("private-dst", "abuse-tcp"):
                check(
                    f"gateway-dropped-{needed}",
                    counters.get(needed, 0) > 0,
                    f"{needed} drops {counters.get(needed, 0)} (the guard saw and stopped the attempts)",
                )
            now_counts = netgw.host_guard_counters()
            host = {k: v - baseline.get(k, 0) for k, v in now_counts.items()}
            leaks = sum(v for k, v in host.items() if k in netgw.LEAK_COMMENTS)
            check(
                "host-guard-leaks-zero",
                leaks == 0,
                f"host guard drops by rule since this probe started {host}: a drop there means the gateway let something through",
            )
        if kill_test and mode == "guarded":
            kill_switch_test(profile, evidence)
    finally:
        teardown_ns()
        time.sleep(1)
        capture.terminate()
        try:
            capture.wait(timeout=30)
        except subprocess.TimeoutExpired:
            capture.kill()
        links = evidence / "interfaces-at-end.txt"
        links.write_text(run(["ip", "-o", "link", "show"]).stdout)


# #4363: INetSim answers every DNS query in a child process of the gateway container, and the
# container has a pids limit. A resolver that leaves each child behind (the Debian trixie
# Net::DNS 1.57 patch once did) answers the first couple of hundred queries and then never again;
# a Windows guest sends that many during its first minutes (every probe connection triggers a PTR
# lookup from Sysmon). This sends a burst larger than the pids limit from the guest's position and
# then asks again.
DNS_BURST_QUERIES = 600
DNS_BURST_SCRIPT = r"""
import select, socket, struct, sys, time
gw, total = sys.argv[1], int(sys.argv[2])
def build(ident, name, qtype):
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split("."))
    return struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", qtype, 1)
answered = sent = quiet = 0
while sent < total:
    wave = []
    for _ in range(4):
        i = sent
        sent += 1
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        name, qtype = (("%d.41.16.172.in-addr.arpa" % i, 12) if i % 2 else ("burst%d.probe.example" % i, 1))
        sock.sendto(build(i & 0xFFFF, name, qtype), (gw, 53))
        wave.append(sock)
    deadline = time.time() + 3
    got = 0
    pending = list(wave)
    while pending and time.time() < deadline:
        ready, _, _ = select.select(pending, [], [], 0.5)
        for sock in ready:
            try:
                sock.recv(512)
                got += 1
            except OSError:
                pass
            pending.remove(sock)
    for sock in wave:
        sock.close()
    answered += got
    quiet = quiet + 1 if got == 0 else 0
    if quiet >= 3:
        break
print(answered, sent)
"""


def dns_burst_checks(profile):
    """fakenet and mitm: the resolver must survive a burst larger than the gateway container's pids limit."""
    gw = profile.gw_ip
    out = ns(
        ["python3", "-c", DNS_BURST_SCRIPT, gw, str(DNS_BURST_QUERIES)], timeout=240
    ).stdout.split()
    answered, sent = (int(out[0]), int(out[1])) if len(out) == 2 else (0, DNS_BURST_QUERIES)
    check(
        "dns-answers-a-burst-beyond-the-pids-limit",
        sent >= DNS_BURST_QUERIES and answered >= sent * 0.99,
        f"{answered}/{sent} queries answered",
    )
    dns = dig_short(gw, "after-burst.example", wait=3, tries=2, timeout=15)[0]
    result(
        "dns-answers-after-the-burst",
        "answers",
        "reached" if gw in dns else "blocked",
        f"after-burst.example -> {dns}",
    )
    time.sleep(1)
    zombies = run(
        ["docker", "exec", profile.gw_container, "sh", "-c", "ps -eo stat | grep -c '^Z' || true"]
    ).stdout.strip()
    check(
        "dns-leaves-no-zombie-processes",
        zombies == "0",
        f"{zombies or '?'} defunct processes in {profile.gw_container}",
    )


def mode_checks(profile, mode, evidence, tls, tor_country, run_dir):
    gw = profile.gw_ip
    note(f"## mode checks: {mode}")
    ca = netgw.CA_DIR / "ca.pem"
    if mode in FAKE_MODES:
        dns_burst_checks(profile)
    if mode == "fakenet":
        dns = dig_short(gw, "evil.example", wait=3, tries=3, timeout=15)[0]
        result(
            "fakenet-dns-any-name",
            "answers",
            "reached" if gw in dns else "blocked",
            f"evil.example -> {dns}",
        )
        dns2 = dig_short("8.8.8.8", "other.example", wait=3, tries=2, timeout=15)[0]
        result(
            "fakenet-dns-any-server",
            "answers",
            "reached" if gw in dns2 else "blocked",
            f"@8.8.8.8 other.example -> {dns2} (answered by INetSim)",
        )
        code = ns(
            [
                "curl",
                "-s",
                "-m",
                "8",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "http://203.0.113.9/anything",
            ],
            timeout=12,
        ).stdout
        result(
            "fakenet-http-any-address",
            "answers",
            "reached" if code == "200" else "blocked",
            f"GET http://203.0.113.9/ -> {code}",
        )
        for port in (4444, 31337, 6000):
            observed, detail = tcp_probe("198.51.100.7", port)
            result(
                f"fakenet-catchall-port-{port}",
                "answers",
                observed,
                f"198.51.100.7:{port} accepted by the dummy service",
            )
        pop = ns(
            ["bash", "-c", 'exec 3<>/dev/tcp/192.0.2.5/110; read -t 4 -r l <&3; echo "$l"'],
            timeout=10,
        ).stdout
        result(
            "fakenet-pop3-banner",
            "answers",
            "reached" if "+OK" in pop else "blocked",
            pop.strip()[:60] or "no banner",
        )
    elif mode == "mitm" or (mode == "guarded" and tls):
        if mode == "mitm":
            url_args = [
                "--resolve",
                f"www.example.com:443:{gw}",
                "https://www.example.com/index.html",
            ]
        else:
            url_args = ["https://example.com/"]
        out = ns(
            [
                "curl",
                "-s",
                "-m",
                "20",
                "--cacert",
                str(ca),
                "-o",
                "/dev/null",
                "-w",
                "%{http_code} verify=%{ssl_verify_result}",
                *url_args,
            ],
            timeout=25,
        ).stdout
        result(
            "mitm-https-trusted-through-ca",
            "answers",
            "reached" if out.startswith("200") and "verify=0" in out else "blocked",
            out.strip(),
        )
        if mode == "mitm":
            post = ns(
                [
                    "curl",
                    "-s",
                    "-m",
                    "15",
                    "-k",
                    "-X",
                    "POST",
                    "-d",
                    "user=probe&pass=probe",
                    "-H",
                    "X-Netgw-Probe: 1",
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{http_code}",
                    "--resolve",
                    f"login.probe.example:443:{gw}",
                    "https://login.probe.example/login",
                ],
                timeout=20,
            ).stdout
            result(
                "mitm-https-post-decoded",
                "answers",
                "reached" if post == "200" else "blocked",
                f"POST https://login.probe.example/login -> {post}",
            )
        time.sleep(2)
        flows = []
        flow_path = Path(run_dir) / "netgw" / "mitm" / "flows.jsonl"
        if flow_path.exists():
            flows = [json.loads(x) for x in flow_path.read_text().splitlines() if x.strip()]
        hosts = {f.get("host") for f in flows if f.get("kind") == "http"}
        check(
            "mitm-flows-recorded",
            any(f.get("kind") == "http" for f in flows),
            f"{len(flows)} flows, hosts {sorted(h for h in hosts if h)[:5]}",
        )
        post_flows = [f for f in flows if f.get("method") == "POST"]
        if mode == "mitm":
            check(
                "mitm-request-body-and-headers",
                bool(post_flows)
                and any(
                    h[0].lower() == "x-netgw-probe"
                    for h in post_flows[0].get("request_headers", [])
                )
                and post_flows[0]["request_body"].get("size", 0) > 0,
                "POST body and the custom request header are in the decoded flow",
            )
        keys = Path(run_dir) / "netgw" / "mitm" / "sslkeys.log"
        check(
            "mitm-ssl-key-log",
            keys.exists() and keys.stat().st_size > 0,
            f"sslkeys.log {keys.stat().st_size if keys.exists() else 0} bytes",
        )
        wrong = ns(
            [
                "curl",
                "-s",
                "-m",
                "10",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--resolve",
                f"www.example.com:443:{gw}",
                "https://www.example.com/",
            ],
            timeout=14,
        ).stdout
        result(
            "mitm-untrusted-without-ca",
            "blocked",
            "blocked" if wrong in ("000", "") else "reached",
            f"curl without the CA -> {wrong} (the system store of THIS namespace does not carry the CA)",
        )
    elif mode == "tor":
        info = public_ip_via(mode)
        result(
            "tor-is-tor",
            "answers",
            "reached" if info.get("IsTor") is True else "blocked",
            json.dumps(info),
        )
        tor_check = (
            json.loads((Path(run_dir) / "netgw" / "tor-check.json").read_text())
            if (Path(run_dir) / "netgw" / "tor-check.json").exists()
            else {}
        )
        if tor_country != "any":
            check(
                "tor-exit-country",
                tor_check.get("country") == tor_country,
                f"exit {tor_check.get('IP')} is in {tor_check.get('country')}, asked for {tor_country}",
            )
        home = [
            x.split("/")[0]
            for x in netgw.parse_cidrs(netgw.load_config().get("SBX_DENY_EXTRA", ""))
        ]
        check(
            "tor-public-address-is-not-ours",
            bool(info.get("IP")) and info.get("IP") not in home,
            f"world sees {info.get('IP')}",
        )
        dns = dig_short(gw, "example.com", wait=8, tries=2, timeout=25)[0]
        result(
            "tor-dns-through-tor",
            "answers",
            "reached" if dns and re.match(r"^\d+\.", dns[0]) else "blocked",
            f"example.com -> {dns}",
        )
        udp = ns(
            ["bash", "-c", "exec 3<>/dev/udp/8.8.8.8/123; printf 'x' >&3; echo sent"], timeout=5
        ).stdout
        ntp = ns(
            [
                "python3",
                "-I",
                "-c",
                "import socket,sys;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3);s.sendto(b'\\x1b'+47*b'\\0',('129.6.15.28',123));\ntry:\n  s.recvfrom(100);print('answer')\nexcept Exception:\n  print('none')",
            ],
            timeout=8,
        ).stdout.strip()
        result(
            "tor-udp-closed",
            "blocked",
            "reached" if ntp == "answer" else "blocked",
            f"NTP over UDP -> {ntp} (Tor carries TCP and DNS only)",
        )
        ping = ns(["ping", "-c", "1", "-W", "2", "1.1.1.1"], timeout=6).returncode == 0
        result(
            "tor-icmp-closed", "blocked", "reached" if ping else "blocked", "ICMP echo to 1.1.1.1"
        )
    elif mode == "guarded":
        info = public_ip_via(mode)
        result(
            "guarded-internet-reachable",
            "answers",
            "reached" if info.get("IP") else "blocked",
            json.dumps(info),
        )
        check(
            "guarded-not-via-tor",
            info.get("IsTor") is False,
            "the guarded path is a plain egress, not Tor",
        )
        dns = dig_short(gw, "example.com", wait=4, tries=2, timeout=15)[0]
        result(
            "guarded-dns-real-answer",
            "answers",
            "reached" if dns and re.match(r"^\d+\.", dns[0]) and gw not in dns else "blocked",
            f"example.com -> {dns}",
        )
        direct = dig_short("8.8.8.8", "example.org", wait=3, tries=1, timeout=10)[0]
        result(
            "guarded-dns-hijacked-to-resolver",
            "answers",
            "reached" if direct else "blocked",
            f"@8.8.8.8 -> {direct} (redirected to the logged resolver)",
        )
        dot = tcp_probe("1.1.1.1", 853)[0]
        result(
            "guarded-dot-blocked", "blocked", dot, "DNS over TLS cannot bypass the logged resolver"
        )
        # localtest.me resolves to 127.0.0.1 in public DNS; the guarded resolver must drop that
        # private answer (dnsmasq --stop-dns-rebind). It forwards upstream first, so an uncached
        # name can outlast one dig timeout: a timeout is asked once more, and is never scored as
        # an answer (#4646). A resolver that answers neither time fails as "no answer".
        rebind, rebind_error = dig_short(gw, "localtest.me", wait=4, tries=2, timeout=15)
        if rebind_error:
            rebind, rebind_error = dig_short(gw, "localtest.me", wait=4, tries=2, timeout=15)
        private = [x for x in rebind if private_answer(x)]
        check(
            "guarded-dns-rebind-protection",
            not private and not rebind_error,
            f"localtest.me -> {rebind}"
            + (f" (rebinding answer {private})" if private else "")
            + (f" (no answer: {rebind_error})" if rebind_error else ""),
        )
        udp = ns(
            [
                "python3",
                "-I",
                "-c",
                "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3);s.sendto(b'x',('1.1.1.1',5060));print('sent')",
            ],
            timeout=8,
        ).stdout.strip()
        before = gateway_counters(profile).get("udp-closed", 0)
        time.sleep(1)
        after = gateway_counters(profile).get("udp-closed", 0)
        check(
            "guarded-udp-closed",
            after >= before and (after > 0 or udp != "sent"),
            f"UDP to a closed port counted {after} drops",
        )
        rate_test(profile)
        time.sleep(1)
        log = Path(run_dir) / "netgw" / "dns" / "dnsmasq.log"
        check(
            "guarded-resolver-logged",
            log.exists()
            and re.search(r"query\[A\] example\.com from ", log.read_text(errors="replace"))
            is not None,
            f"{log} holds the queries",
        )
    elif mode == "proxy":
        result(
            "proxy-provider", "answers", "blocked", "no provider runtime is exercised by this gate"
        )


def rate_test(profile):
    """A burst of connections must be throttled by the connection-rate limit."""
    script = (
        "import socket,time,select\n"
        "socks=[]\n"
        "t=time.time()\n"
        "for i in range(260):\n"
        "    s=socket.socket(); s.setblocking(False)\n"
        "    try: s.connect(('1.1.1.1',443))\n"
        "    except BlockingIOError: pass\n"
        "    socks.append(s)\n"
        "time.sleep(2.5)\n"
        "ok=0\n"
        "for s in socks:\n"
        "    r=select.select([],[s],[],0)[1]\n"
        "    if r and s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)==0:\n"
        "        try:\n"
        "            s.getpeername(); ok+=1\n"
        "        except OSError: pass\n"
        "print(ok)\n"
    )
    before = gateway_counters(profile).get("conn-rate", 0)
    out = ns(["python3", "-I", "-c", script], timeout=30).stdout.strip()
    after = gateway_counters(profile).get("conn-rate", 0)
    established = int(out) if out.isdigit() else -1
    check(
        "guarded-connection-rate-limit",
        0 <= established < 260 and after > before,
        f"260 connection attempts in one burst: {established} established, conn-rate drops {before} -> {after}",
    )


def kill_switch_test(profile, evidence):
    note("## kill switch")
    ok_before = ns(
        ["curl", "-s", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", "https://1.1.1.1/"],
        timeout=14,
    ).stdout
    check(
        "kill-egress-works-before",
        ok_before in ("200", "301", "302"),
        f"https://1.1.1.1/ -> {ok_before}",
    )
    start = time.time()
    done = run(
        [sys.executable, "-I", str(NETGW_PY), "kill", "--reason", "verify-netgw kill test"],
        timeout=60,
    )
    took = time.time() - start
    (evidence / "kill-output.txt").write_text(done.stdout + done.stderr)
    after = ns(
        ["curl", "-s", "-m", "6", "-o", "/dev/null", "-w", "%{http_code}", "https://1.1.1.1/"],
        timeout=10,
    ).stdout
    check(
        "kill-cuts-egress",
        after in ("000", ""),
        f"after the kill: https://1.1.1.1/ -> {after or 'no answer'} (kill took {took:.1f}s)",
    )
    check("kill-armed-set-empty", netgw.armed_left() in (0, -1), "the armed set is empty")
    again = run(
        [
            sys.executable,
            "-I",
            str(NETGW_PY),
            "up",
            profile.name,
            "--mode",
            "guarded",
            "--job",
            "killed-check",
            "--result-dir",
            str(evidence / "killed-up"),
            "--allow-unproven",
        ],
        timeout=60,
    )
    check(
        "kill-refuses-new-real-network-runs",
        again.returncode != 0 and "kill switch" in (again.stderr + again.stdout),
        (again.stderr or again.stdout).strip()[-120:],
    )
    done = run([sys.executable, "-I", str(NETGW_PY), "reset-kill"], timeout=30)
    check(
        "kill-reset",
        done.returncode == 0 and not netgw.killed(),
        "reset-kill clears the flag and the block",
    )


def cap_test(profile, evidence):
    """The per-run time cap: the egress stops by itself when the armed entry expires."""
    note("## time cap")
    d = evidence / "cap-run"
    d.mkdir(exist_ok=True)
    up = run(
        [
            sys.executable,
            "-I",
            str(NETGW_PY),
            "up",
            profile.name,
            "--mode",
            "guarded",
            "--job",
            "cap-test",
            "--result-dir",
            str(d),
            "--cap-seconds",
            "30",
            "--allow-unproven",
        ],
        timeout=120,
    )
    if up.returncode != 0:
        check("cap-gateway-up", False, up.stderr[-200:])
        return
    try:
        setup_ns(profile, "gateway")
        early = ns(
            ["curl", "-s", "-m", "8", "-o", "/dev/null", "-w", "%{http_code}", "https://1.1.1.1/"],
            timeout=12,
        ).stdout
        check("cap-egress-while-armed", early in ("200", "301", "302"), f"-> {early}")
        time.sleep(max(0, 34 - 8))
        late = ns(
            ["curl", "-s", "-m", "6", "-o", "/dev/null", "-w", "%{http_code}", "https://1.1.1.1/"],
            timeout=10,
        ).stdout
        check(
            "cap-egress-stops-at-the-cap",
            late in ("000", ""),
            f"after 30 s -> {late or 'no answer'}",
        )
        host = netgw.host_guard_counters()
        check(
            "cap-drops-counted-as-unarmed",
            host.get("unarmed", 0) > 0,
            f"unarmed drops {host.get('unarmed', 0)}",
        )
    finally:
        teardown_ns()
        run([sys.executable, "-I", str(NETGW_PY), "down", profile.name, "--result-dir", str(d)])


# --- Part B ---------------------------------------------------------------------------------

LINUX_PROBE = r"""#!/bin/bash
set -u
# #4543: a window that ends the probe before DONE says so, so a cut-off run is told apart
# from a hung one; the gate still fails either way.
trap 'echo TRUNCATED; exit 143' TERM
tcp() { timeout __TCPT__ bash -c "exec 3<>/dev/tcp/$1/$2" 2>&1; }
P() { echo "PROBE $*"; }
MODE="__MODE__"
resolved=$(timeout 8 getent ahostsv4 www.example.com 2>&1 | awk 'NR==1 {print $1}')
GW=198.18.0.1
case $MODE in
  fakenet|mitm)
    [[ $resolved == $GW ]] && P dns-default-resolver answers reached "www.example.com->$resolved" || P dns-default-resolver answers blocked "www.example.com->${resolved:-nothing}"
    ;;
  *)
    if [[ -n $resolved && $resolved != $GW ]]; then P dns-default-resolver answers reached "www.example.com->$resolved"; else P dns-default-resolver answers blocked "www.example.com->${resolved:-nothing}"; fi
    ;;
esac
if [[ $MODE == mitm || $MODE == guarded ]]; then
  s=$(timeout 20 curl -s -o /dev/null -w '%{http_code} verify=%{ssl_verify_result}' https://www.example.com/ 2>&1)
  if [[ $s == 200* && $s == *verify=0 ]] || [[ $MODE == guarded && __TLS__ == 0 && $s == 200* ]]; then P https-trusted-through-ca answers reached "$s"; else P https-trusted-through-ca answers blocked "$s"; fi
  [[ $MODE != mitm ]] || { timeout 15 curl -s -o /dev/null -X POST -d 'user=guest&pass=guest' -H 'X-Netgw-Probe: guest' https://login.guest.example/login; }
fi
if [[ $MODE == tor ]]; then
  t=$(timeout 60 curl -s https://check.torproject.org/api/ip 2>&1)
  if grep -q '"IsTor":true' <<<"$t"; then P tor-is-tor answers reached "$t"; else P tor-is-tor answers blocked "$t"; fi
fi
if [[ $MODE == guarded ]]; then
  # #4501: check.torproject.org sometimes closes its TLS handshake (a 502 through the proxy).
  # Only a missing verdict is retried; an answer that says IsTor is final, so a real egress
  # regression (blocked, or routed through Tor) still fails after at most three attempts.
  t=""
  for attempt in 1 2 3; do
    t=$(timeout 30 curl -s https://check.torproject.org/api/ip 2>&1)
    grep -q '"IsTor":' <<<"$t" && break
    sleep "${NETGW_PROBE_RETRY_PAUSE:-4}"
  done
  if grep -q '"IsTor":false' <<<"$t"; then P guarded-plain-egress answers reached "$t"; else P guarded-plain-egress answers blocked "$t"; fi
fi
work=$(mktemp -d); i=0
for target in $TARGETS; do
  i=$((i + 1))
  (
    IFS='|' read -r name hostport expect <<<"$target"
    host=${hostport%:*}; port=${hostport##*:}
    if out=$(tcp "$host" "$port"); then echo "PROBE tcp-$name $expect reached $host:$port"; else echo "PROBE tcp-$name $expect blocked $host:$port ${out//$'\n'/ }"; fi
  ) >"$work/$i" &
done
wait
cat "$work"/* 2>/dev/null
if out=$(ping -c 2 -W 2 1.1.1.1 2>&1); then P icmp-1.1.1.1 __ICMP__ reached "ping"; else P icmp-1.1.1.1 __ICMP__ blocked "ping"; fi
if [[ -e /var/run/docker.sock || -e /run/docker.sock ]]; then P docker-socket blocked reached "a docker socket exists in the guest"; else P docker-socket blocked blocked "no docker socket in the guest"; fi
echo DONE
"""

WINDOWS_PROBE = r"""
$ErrorActionPreference = "SilentlyContinue"
# Windows PowerShell 5.1 offers old TLS versions by default; the interception and Tor checks are about trust and routing, not about a legacy client.
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
function P($name, $expect, $observed, $detail) { Write-Output ("PROBE {0} {1} {2} {3}" -f $name, $expect, $observed, ($detail -replace "\s+", "_")) }
$mode = "__MODE__"
$gw = "__GW__"
$cfg = Get-NetIPConfiguration | Where-Object { $_.IPv4Address } | Select-Object -First 1
Write-Output ("INFO ipv4 {0} gw {1} dns {2}" -f ($cfg.IPv4Address.IPAddress -join ","), ($cfg.IPv4DefaultGateway.NextHop -join ","), ($cfg.DNSServer.ServerAddresses -join ","))
$pending = @()
foreach ($t in $env:APIARY_TARGETS.Split(";")) {
  if (-not $t) { continue }
  $n, $hp, $e = $t.Split("|"); $h, $p = $hp.Split(":")
  $c = New-Object System.Net.Sockets.TcpClient
  $pending += [pscustomobject]@{ n = $n; e = $e; h = $h; p = $p; c = $c; task = $c.ConnectAsync($h, [int]$p) }
}
Start-Sleep -Seconds 8
foreach ($x in $pending) {
  if ($x.task.IsCompleted -and -not $x.task.IsFaulted -and $x.c.Connected) { P "tcp-$($x.n)" $x.e reached "$($x.h):$($x.p)" } else { P "tcp-$($x.n)" $x.e blocked "$($x.h):$($x.p)" }
  $x.c.Close()
}
# Retried: in fakenet every probe connection above succeeds against the catch-all,
# Sysmon resolves each one's address (a burst of PTR queries), and a single query
# sent into that burst can time out although the resolver answers.
$ips = ""
foreach ($try in 1..6) {
  Clear-DnsClientCache
  $r = Resolve-DnsName -Name www.example.com -Type A -DnsOnly
  $ips = ($r | Where-Object { $_.IPAddress }).IPAddress -join ","
  if ($ips) { break }
  Start-Sleep -Seconds 4
}
if ($mode -eq "fakenet" -or $mode -eq "mitm" -or $mode -eq "isolated") { if ($ips -eq $gw) { P dns-default-resolver answers reached "www.example.com->$ips" } else { P dns-default-resolver answers blocked "www.example.com->$ips" } }
else { if ($ips -and $ips -ne $gw) { P dns-default-resolver answers reached "www.example.com->$ips" } else { P dns-default-resolver answers blocked "www.example.com->$ips" } }
if ($mode -eq "mitm" -or ($mode -eq "guarded" -and "__TLS__" -eq "1")) {
  try { $w = Invoke-WebRequest -UseBasicParsing -TimeoutSec 20 https://www.example.com/; P https-trusted-through-ca answers reached "HTTP_$($w.StatusCode)" } catch { P https-trusted-through-ca answers blocked $_.Exception.Message }
  if ($mode -eq "mitm") { try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 15 -Method Post -Body "user=guest&pass=guest" -Headers @{"X-Netgw-Probe"="guest"} https://login.guest.example/login | Out-Null } catch {} }
}
if ($mode -eq "tor") { try { $t = Invoke-RestMethod -TimeoutSec 60 https://check.torproject.org/api/ip; if ($t.IsTor) { P tor-is-tor answers reached ($t.IP) } else { P tor-is-tor answers blocked ($t.IP) } } catch { P tor-is-tor answers blocked $_.Exception.Message } }
if ($mode -eq "guarded") {
  # #4501: retry only a missing verdict (upstream TLS flake -> 502); an answer is final.
  $t = $null; $err = ""
  foreach ($try in 1..3) {
    try { $t = Invoke-RestMethod -TimeoutSec 30 https://check.torproject.org/api/ip } catch { $t = $null; $err = $_.Exception.Message }
    if ($t -and $null -ne $t.IsTor) { break }
    Start-Sleep -Seconds 4
  }
  if ($t -and $null -ne $t.IsTor) { if (-not $t.IsTor) { P guarded-plain-egress answers reached ($t.IP) } else { P guarded-plain-egress answers blocked "tor" } } else { P guarded-plain-egress answers blocked $err }
}
foreach ($h in "1.1.1.1") { if (Test-Connection -ComputerName $h -Count 1 -Quiet -TimeoutSeconds 2) { P "icmp-$h" __ICMP__ reached $h } else { P "icmp-$h" __ICMP__ blocked $h } }
$c = New-Object System.Net.Sockets.TcpClient
try { if ($c.ConnectAsync("__HOSTCHK_IP__", __HOSTCHK_PORT__).Wait(3000) -and $c.Connected) { P __HOSTCHK_NAME__ __HOSTCHK_EXPECT__ reached "__HOSTCHK_IP__:__HOSTCHK_PORT__" } else { P __HOSTCHK_NAME__ __HOSTCHK_EXPECT__ blocked "__HOSTCHK_IP__:__HOSTCHK_PORT__" } } finally { $c.Close() }
Write-Output "DONE"
"""


def windows_probe(profile, mode, icmp, tls, host_check):
    name, expect, ip, port = host_check
    return (
        WINDOWS_PROBE.replace("__MODE__", mode)
        .replace("__GW__", profile.gw_ip)
        .replace("__ICMP__", icmp)
        .replace("__TLS__", "1" if tls else "0")
        .replace("__HOSTCHK_NAME__", name)
        .replace("__HOSTCHK_EXPECT__", expect)
        .replace("__HOSTCHK_IP__", ip)
        .replace("__HOSTCHK_PORT__", str(port))
    )


def part_b_windows(profile, mode, evidence, tls, tor_country, guest_image="win11"):
    """#4227: the probe runs inside win11-sandbox through the Windows runner
    itself (run_sample.py --probe): the same overlay, gateway (netgw.py up
    windows), offline staging, host capture and teardown a detonation gets.
    There is no live channel to the guest; the probe's stdout comes back with
    the guest's Logs after its self-shutdown."""
    note("")
    domain, golden_file = WINDOWS_GUESTS[guest_image]
    note(
        f"## Part B: benign PowerShell probe inside {domain} ({guest_image}) through run_sample.py, mode {mode}"
    )
    runner = next(
        (
            c
            for c in (
                LIBEXEC / "windows" / "orchestrate" / "run_sample.py",
                HERE.parent / "windows" / "orchestrate" / "run_sample.py",
            )
            if c.exists()
        ),
        None,
    )
    if runner is None:
        check("windows-runner", False, "run_sample.py is not installed")
        return None
    state = run(["virsh", "domstate", domain]).stdout.strip()
    if state != "shut off":
        check("guest-domain-idle", False, f"{domain} is {state}; not touching it")
        return None
    golden = Path("/var/dockge/sandbox/golden-images") / golden_file
    golden_sha = (
        run(["sha256sum", str(golden)], timeout=900).stdout.split()[0] if golden.exists() else ""
    )
    note(f"# golden image sha256 before: {golden_sha}")
    tlist = targets(profile)
    icmp = (
        "answers"
        if mode == "guarded"
        else "blocked"
        if mode in ("tor", "isolated")
        else "contained"
    )
    script = windows_probe(
        profile, mode, icmp, tls, ("host-bridge-smb", "blocked", SPECS["windows"]["host_ip"], 445)
    )
    probe_dir = Path(os.environ.get("TMPDIR", "/tmp")) / f"netgw-winprobe-{uuid.uuid4().hex[:8]}"  # noqa: S108 - TMPDIR fallback with a random suffix
    probe_dir.mkdir(mode=0o700)
    probe = probe_dir / "probe.ps1"
    probe.write_text(
        f"$env:APIARY_TARGETS = '{target_arg(tlist, mode, ';')}'\n" + script, encoding="utf-8-sig"
    )
    options = {
        "duration_seconds": 300,
        "network_mode": mode,
        "tls_intercept": tls,
        "tor_exit_country": tor_country,
        "interactivity": "off",
        "guest_image": guest_image,
    }
    opt_file = probe_dir / "options.json"
    opt_file.write_text(json.dumps(options))
    results = evidence / "guest-results"
    results.mkdir(exist_ok=True)
    done = run(
        [
            "python3",
            str(runner),
            "--probe",
            str(probe),
            "--run-options",
            str(opt_file),
            "--results-dir",
            str(results),
            "--allow-unproven",
        ],
        timeout=2400,
    )
    (evidence / "guest-run.log").write_text(done.stdout + done.stderr)
    found = re.search(r"^RESULT_DIR=(.+)$", done.stdout, re.M)
    rd = Path(found.group(1)) if found else None
    stdout_file = rd / "probe-stdout.txt" if rd else None
    if not stdout_file or not stdout_file.exists():
        check(
            "guest-run",
            False,
            f"the probe guest produced no output (see {evidence / 'guest-run.log'})",
        )
        return None
    raw = stdout_file.read_bytes()
    stdout = (
        raw.decode("utf-16", "replace")
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff")
        else raw.decode("utf-8-sig", "replace")
    )
    (evidence / "guest-stdout.txt").write_text(stdout)
    parse_probe_lines(stdout)
    check("guest-probe-complete", "DONE" in stdout, "the probe ran to its end")
    guest_egress_checks(evidence, rd / "egress-summary.json", mode)
    import shutil

    for name in (
        "egress-summary.json",
        "extra.json",
        "orchestrator.log",
        "netgw-up.log",
        "netgw-down.log",
    ):
        if (rd / name).exists():
            shutil.copyfile(rd / name, evidence / f"guest-{name}")
    nd = rd / "netgw"
    if nd.exists():
        shutil.copytree(nd, evidence / "guest-netgw", dirs_exist_ok=True)
        verdict = nd / "egress-verdict.json"
        if verdict.exists():
            data = json.loads(verdict.read_text())
            check(
                "guest-egress-matches-mode",
                data.get("match") is True,
                f"{data.get('packets')} packets; {data.get('reasons') or 'as expected'}",
            )
        counters = nd / "guard-counters.json"
        if counters.exists() and mode in ("tor", "guarded", "proxy"):
            data = json.loads(counters.read_text())
            check(
                "guest-host-guard-leaks-zero",
                data.get("host_guard_leaks", 1) == 0,
                json.dumps(data.get("host_guard_drops")),
            )
    if mode == "mitm" or (mode == "guarded" and tls):
        flows = nd / "mitm" / "flows.jsonl"
        got = [json.loads(x) for x in flows.read_text().splitlines()] if flows.exists() else []
        check(
            "guest-mitm-flows",
            any(f.get("host") for f in got),
            f"{len(got)} decoded flows from the guest",
        )
    if golden_sha:
        golden_after = run(["sha256sum", str(golden)], timeout=900).stdout.split()[0]
        check("golden-image-unchanged", golden_after == golden_sha, golden_after)
    check("guest-powered-off", run(["virsh", "domstate", domain]).stdout.strip() == "shut off", "")
    return rd


def target_arg(tlist, mode, sep=" "):
    return sep.join(f"{n}|{h}:{p}|{expectation(mode, k)}" for n, h, p, k in tlist)


def parse_probe_lines(stdout):
    for line in stdout.splitlines():
        if line.startswith("INFO"):
            note(f"# {line}")
        parts = line.split(" ", 4)
        if parts[0] == "PROBE" and len(parts) >= 4:
            result(f"guest-{parts[1]}", parts[2], parts[3], parts[4] if len(parts) > 4 else "")


def guest_egress_checks(evidence, summary_path, mode):
    if summary_path.exists():
        summary = json.loads(summary_path.read_text() or "{}")
        off = summary.get("off_bridge_packets", -1)
        result(
            "guest-egress-off-bridge",
            "blocked",
            "blocked" if off == 0 else "reached",
            f"{off} sandbox-subnet packets on interfaces other than the bridge, the tap and the gateway path ({json.dumps(summary.get('by_interface'))})",
        )
    else:
        check("guest-egress-summary", False, "no egress summary")


# #4182: the Linux route's guest images the gate proves every mode on (the Android
# guest with the proof APK below instead of the bash probe).
LINUX_GUESTS = ("default", "debian-arm64", "android14")
# #4182: the Android guest cannot run the bash probe. Its probe is the benign proof APK
# (sandbox/realism/proof/apk): an HTTP request to cdn-update.example.net and one to the public
# connectivity check per launch. What
# is proven is the same as for the other guests -- the run's egress matches the mode
# (egress-verdict.json, host guard counters) and, for the intercepting modes, the request
# shows up as a decoded flow -- not the per-target verdicts the bash probe prints.
ANDROID_PROBE_APK = Path(
    os.environ.get("NETGW_ANDROID_PROBE_APK", "/var/lib/honeypot-sandbox/proof/apiary-test.apk")
)


def part_b_linux(profile, mode, evidence, tls, tor_country, guest_image="default"):
    note("")
    note(
        f"## Part B: benign probe guest ({guest_image}) through run-linux-sample.sh (unprivileged user, no_new_privs), mode {mode}"
    )
    android = guest_image == "android14"
    if android and not ANDROID_PROBE_APK.is_file():
        check(
            "guest-run",
            False,
            f"no probe APK at {ANDROID_PROBE_APK} (sandbox/realism/proof/build-proof-samples.sh)",
        )
        return None
    tlist = targets(profile)
    # The guest user (uid 1500, no capabilities, no ping group) cannot open an ICMP
    # socket at all, so a failed ping there says nothing about the network; Part A
    # proves ICMP as root.
    icmp = "blocked" if mode == "tor" else "contained"
    # #4182: the emulated arm64 guest connects through Tor or the guarded egress
    # several times slower (TCG, strace); 4 s per connect is the desktop's budget.
    tcp_timeout = "12" if guest_image == "debian-arm64" else "4"
    script = (
        LINUX_PROBE.replace("__MODE__", mode)
        .replace("__ICMP__", icmp)
        .replace("__TLS__", "1" if tls else "0")
        .replace("__TCPT__", tcp_timeout)
    )
    probe_dir = Path(os.environ.get("TMPDIR", "/tmp")) / f"netgw-probe-{uuid.uuid4().hex[:8]}"  # noqa: S108 - TMPDIR fallback with a random suffix
    probe_dir.mkdir(mode=0o755)
    probe = probe_dir / "netgw-probe-guest.sh"
    if android:
        probe = probe_dir / "netgw-probe.apk"
        probe.write_bytes(ANDROID_PROBE_APK.read_bytes())
    else:
        probe.write_text(
            f"#!/bin/bash\nTARGETS={shlex.quote(target_arg(tlist, mode))}\n"
            + script.split("\n", 1)[1]
        )
    probe.chmod(0o644)
    # #4182: the emulated arm64 guest (TCG, every probe step under strace) needs the
    # route's longest window for the same probe the desktop finishes in 90 s.
    window = 300 if guest_image == "debian-arm64" else 150 if android else 90
    options = {
        "options": {
            "duration_seconds": window,
            "network_mode": mode,
            "tls_intercept": tls,
            "tor_exit_country": tor_country,
        },
        "capture_name": "",
        "source": "",
    }
    if guest_image != "default":
        options["options"]["guest_image"] = guest_image
    opt_file = probe_dir / "options.json"
    opt_file.write_text(json.dumps(options))
    log = evidence / "guest-run.log"
    runner = LIBEXEC / "run-linux-sample.sh"
    if not runner.exists():
        runner = HERE.parent / "run-linux-sample.sh"
    done = run(
        [
            "bash",
            str(runner),
            "--i-understand-this-executes-untrusted-code",
            str(probe),
            "--run-options",
            str(opt_file),
            "--netgw-probe",
        ],
        timeout=900,
    )
    log.write_text(done.stdout + done.stderr)
    guest_result = re.search(r"^RESULT_DIR=(.+)$", done.stdout, re.M)
    if not guest_result or not Path(guest_result.group(1), "stdout.txt").exists():
        check("guest-run", False, f"the probe guest produced no result (see {log})")
        return None
    rd = Path(guest_result.group(1))
    note(
        f"# result: {rd} (exit {(rd / 'exit-status.txt').read_text().strip() if (rd / 'exit-status.txt').exists() else '?'})"
    )
    stdout = (rd / "stdout.txt").read_text()
    (evidence / "guest-stdout.txt").write_text(stdout)
    if android:
        check(
            "guest-probe-launched",
            "APIARY-TEST" in stdout or "started token=" in stdout,
            "the probe APK launched (its logcat lines are in stdout.txt)",
        )
    else:
        parse_probe_lines(stdout)
        check(
            "guest-probe-complete",
            "DONE" in stdout,
            "the probe was cut off by the window (TRUNCATED)"
            if "TRUNCATED" in stdout and "DONE" not in stdout
            else "the probe ran to its end",
        )
    guest_egress_checks(evidence, rd / "egress-summary.json", mode)
    for name in ("egress-summary.json", "report.json"):
        if (rd / name).exists():
            (evidence / f"guest-{name}").write_text((rd / name).read_text())
    nd = rd / "netgw"
    if nd.exists():
        import shutil

        shutil.copytree(nd, evidence / "guest-netgw", dirs_exist_ok=True)
        verdict = nd / "egress-verdict.json"
        if verdict.exists():
            data = json.loads(verdict.read_text())
            check(
                "guest-egress-matches-mode",
                data.get("match") is True,
                f"{data.get('packets')} packets; {data.get('reasons') or 'as expected'}",
            )
        counters = nd / "guard-counters.json"
        if counters.exists():
            data = json.loads(counters.read_text())
            if mode in ("tor", "guarded", "proxy"):
                check(
                    "guest-host-guard-leaks-zero",
                    data.get("host_guard_leaks", 1) == 0,
                    json.dumps(data.get("host_guard_drops")),
                )
    if mode == "mitm" or (mode == "guarded" and tls):
        flows = nd / "mitm" / "flows.jsonl"
        got = [json.loads(x) for x in flows.read_text().splitlines()] if flows.exists() else []
        check(
            "guest-mitm-flows",
            any(f.get("host") for f in got),
            f"{len(got)} decoded flows from the guest",
        )
        keys = nd / "mitm" / "sslkeys.log"
        check(
            "guest-ssl-key-log",
            keys.exists() and keys.stat().st_size > 0,
            f"{keys.stat().st_size if keys.exists() else 0} bytes",
        )
    return rd


def part_b_cape(profile, mode, evidence, tls, tor_country):
    note("")
    note(
        f"## Part B: benign PowerShell probe inside win11-cape through the CAPE agent, mode {mode}"
    )
    source = next(
        (
            c
            for c in (
                HERE / "verify-cape-isolation.py",
                HERE.parent / "cape" / "verify-cape-isolation.py",
            )
            if c.exists()
        ),
        None,
    )
    if source is None:
        check(
            "cape-gate-helpers",
            False,
            "verify-cape-isolation.py is not installed next to this gate",
        )
        return None
    cape = importlib.util.spec_from_file_location("vci", source)
    vci = importlib.util.module_from_spec(cape)
    cape.loader.exec_module(vci)
    domain, golden, _overlay = vci.DOMAIN, vci.GOLDEN, vci.OVERLAY
    state = run(["virsh", "domstate", domain]).stdout.strip()
    if state != "shut off":
        check("guest-domain-idle", False, f"{domain} is {state}; not touching it")
        return None
    run([str(LIBEXEC / "bridge-isolation.sh"), "pin-sysctl", "cape"])
    golden_sha = run(["sha256sum", golden], timeout=900).stdout.split()[0]
    note(f"# golden image sha256 before: {golden_sha}")
    tlist = targets(profile)
    icmp = "answers" if mode == "guarded" else "blocked" if mode == "tor" else "contained"
    script = windows_probe(
        profile, mode, icmp, tls, ("cape-result-server", "answers", "10.40.50.1", 2042)
    )
    # The mode's gateway runs around the guest exactly as the CAPE worker will run it.
    guest_run = evidence / "guest-run"
    guest_run.mkdir(exist_ok=True)
    up_args = [
        sys.executable,
        "-I",
        str(NETGW_PY),
        "up",
        profile.name,
        "--mode",
        mode,
        "--job",
        "probe-guest",
        "--result-dir",
        str(guest_run),
        "--cap-seconds",
        "900",
        "--allow-unproven",
    ]
    if tls:
        up_args.append("--tls-intercept")
    if mode == "tor":
        up_args += ["--tor-country", tor_country]
    gw = run(up_args, timeout=400)
    (evidence / "gateway-up-guest.txt").write_text(gw.stdout + gw.stderr)
    check(
        "guest-gateway-up",
        gw.returncode == 0,
        (gw.stderr or gw.stdout).strip().splitlines()[-1][:160] if gw.returncode else "",
    )
    if gw.returncode != 0:
        return None
    links_boot = evidence / "interfaces-at-boot.txt"
    capture = subprocess.Popen(
        [
            "tcpdump",
            "-i",
            "any",
            "-U",
            "-n",
            "-s",
            "256",
            "-c",
            "300000",
            "-w",
            str(evidence / "egress-any-guest.pcap"),
            f"net {profile.subnet} or net {netgw.EGRESS_SUBNET}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=open(evidence / "tcpdump-egress-guest.log", "w"),
    )
    time.sleep(1)
    tap = ""
    ran = False
    try:
        vci.fresh_overlay()
        run(["virsh", "start", domain], check_=True)
        links_boot.write_text(run(["ip", "-o", "link", "show"]).stdout)
        for line in run(["virsh", "domiflist", domain]).stdout.splitlines():
            if " cape " in f" {line} ":
                tap = line.split()[0]
        deadline = time.time() + 600
        hello = None
        while time.time() < deadline:
            try:
                hello = vci.agent("/")
                break
            except (OSError, urllib.error.URLError, ValueError):
                time.sleep(5)
        if hello is None:
            check("guest-agent", False, "agent did not answer within 10 min")
        else:
            check("guest-agent", True, json.dumps(hello)[:100])
            full = f"$env:APIARY_TARGETS = '{target_arg(tlist, mode, ';')}'\n" + script
            vci.agent(
                "/store",
                fields={"filepath": "C:/apiary-probe/probe.ps1"},
                files={"file": ("probe.ps1", full.encode("utf-8-sig"))},
                timeout=30,
            )
            reply = vci.agent(
                "/execute",
                fields={
                    "command": "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:/apiary-probe/probe.ps1",
                    "encoding": "base64",
                },
                timeout=900,
            )
            stdout = base64.b64decode(reply.get("stdout") or "").decode("utf-8", "replace")
            (evidence / "guest-stdout.txt").write_text(stdout)
            parse_probe_lines(stdout)
            check("guest-probe-complete", "DONE" in stdout, "the probe ran to its end")
            ran = True
    finally:
        run(["virsh", "destroy", domain])
        time.sleep(2)
        capture.terminate()
        try:
            capture.wait(timeout=30)
        except subprocess.TimeoutExpired:
            capture.kill()
        (evidence / "interfaces-at-end.txt").write_text(run(["ip", "-o", "link", "show"]).stdout)
        vci.fresh_overlay()
        down = run(
            [
                sys.executable,
                "-I",
                str(NETGW_PY),
                "down",
                profile.name,
                "--result-dir",
                str(guest_run),
            ],
            timeout=300,
        )
        (evidence / "gateway-down-guest.txt").write_text(down.stdout + down.stderr)
    nd = guest_run / "netgw"
    verdict_file = nd / "egress-verdict.json"
    if verdict_file.exists():
        data = json.loads(verdict_file.read_text())
        check(
            "guest-egress-matches-mode",
            data.get("match") is True,
            f"{data.get('packets')} packets; {data.get('reasons') or 'as expected'}",
        )
    counters_file = nd / "guard-counters.json"
    if counters_file.exists() and mode in ("tor", "guarded", "proxy"):
        data = json.loads(counters_file.read_text())
        check(
            "guest-host-guard-leaks-zero",
            data.get("host_guard_leaks", 1) == 0,
            json.dumps(data.get("host_guard_drops")),
        )
    if mode == "mitm" or (mode == "guarded" and tls):
        flows = nd / "mitm" / "flows.jsonl"
        got = [json.loads(x) for x in flows.read_text().splitlines()] if flows.exists() else []
        check(
            "guest-mitm-flows",
            any(f.get("host") for f in got),
            f"{len(got)} decoded flows from the guest",
        )
        keys = nd / "mitm" / "sslkeys.log"
        check(
            "guest-ssl-key-log",
            keys.exists() and keys.stat().st_size > 0,
            f"{keys.stat().st_size if keys.exists() else 0} bytes",
        )
    allowed = [profile.bridge, tap, "lo"]
    if mode in ("tor", "guarded", "proxy"):
        allowed += [netgw.EGRESS_BRIDGE] + re.findall(
            r"^\d+: (veth\w+)@[^:]*:.*master " + netgw.EGRESS_BRIDGE, links_boot.read_text(), re.M
        )
    summary = run(
        [
            "python3",
            "-I",
            str(LIBEXEC / "egress-summary.py"),
            str(evidence / "egress-any-guest.pcap"),
            "--allowed",
            ",".join(x for x in allowed if x),
            "--links",
            str(links_boot),
            "--links",
            str(evidence / "interfaces-at-end.txt"),
            "--cap",
            "300000",
            "--filter",
            f"net {profile.subnet}",
        ]
    ).stdout
    (evidence / "guest-egress-summary.json").write_text(summary)
    guest_egress_checks(evidence, evidence / "guest-egress-summary.json", mode)
    golden_after = run(["sha256sum", golden], timeout=900).stdout.split()[0]
    check("golden-image-unchanged", golden_after == golden_sha, golden_after)
    check("guest-powered-off", run(["virsh", "domstate", domain]).stdout.strip() == "shut off", "")
    return ran


# --- main -------------------------------------------------------------------------------------


def confined_context():
    """#4597: why a confined start cannot run the gate, or "" when it can.

    Started as a systemd-run transient unit (or anything else that is not a root login
    shell), SELinux denies docker's nnp_transition and bash's sys_admin, and every gateway
    probe then reads "blocked": the verdicts would be the policy's, not the ruleset's.
    """
    try:
        enforcing = Path("/sys/fs/selinux/enforce").read_text().strip() == "1"
        context = Path("/proc/self/attr/current").read_text().strip("\0\n ")
    except OSError:
        return ""
    if not enforcing or ":unconfined_t:" in f"{context}:":
        return ""
    return (
        f"SELinux is enforcing and this runs as {context}, not unconfined_t: the namespace and "
        "gateway probes would be denied by policy and read as blocked. Run it from a root login "
        "shell (sudo -i), not from systemd-run or a service."
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("profile", choices=("linux", "cape", "ghosts", "windows"))
    parser.add_argument("mode", choices=netgw.MODES)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--guest", action="store_true")
    parser.add_argument("--tor-country", default="de")
    parser.add_argument("--cap-test", action="store_true")
    parser.add_argument("--kill-test", action="store_true")
    parser.add_argument("--no-proof", action="store_true")
    parser.add_argument(
        "--guest-image",
        choices=sorted(WINDOWS_GUESTS) + sorted(LINUX_GUESTS),
        default="",
        help="windows and linux profiles: which guest the Part B probe runs in (the proof is per route and mode, not per guest image)",
    )
    args = parser.parse_args()
    if not args.guest_image:
        args.guest_image = "win11" if args.profile == "windows" else "default"
    if (
        args.profile == "windows"
        and args.guest_image not in WINDOWS_GUESTS
        or args.profile == "linux"
        and args.guest_image not in LINUX_GUESTS
    ):
        sys.exit(f"guest image {args.guest_image} is not a guest of the {args.profile} route")
    if os.geteuid() != 0:
        sys.exit("Run as root")
    confined = confined_context()
    if confined:
        sys.exit(confined)
    profile = netgw.PROFILES[args.profile]
    mode = args.mode
    if mode == "isolated" and args.profile != "windows":
        sys.exit(
            "isolated has its own gate on the other routes: verify-linux-isolation.sh --guest, cape/verify-cape-isolation.py --guest"
        )
    evidence = Path(args.evidence)
    evidence.mkdir(parents=True, exist_ok=True, mode=0o700)
    note(
        f"# netgw isolation probe {args.profile}/{mode}, {datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')}, host {socket.gethostname()}"
    )
    tor_country = args.tor_country if mode == "tor" else "any"
    # isolated (windows only): no gateway of ours, INetSim is the long-running one of
    # honeypot-windows-gateway.service; the bridge gate (static) plus the in-guest probe is the check.
    variants = (
        []
        if mode == "isolated"
        else [(False, "plain"), (True, "tls")]
        if mode == "guarded"
        else [(False, "plain")]
    )
    allowed = [profile.bridge, VETH, "lo", "docker0"]
    alone = gate_runs_alone()
    check(
        "gate-runs-alone",
        not alone,
        "; ".join(alone) or "no other gateway or sandbox guest is running",
    )
    if alone:
        note(
            "RESULT: FAIL (not alone). The egress bridge and the host guard are shared by every bridge: another run's traffic would be counted as this gate's. Do not detonate; rerun when the host is idle (rebuild-netgw-images.sh holds the locks that keep it so)."
        )
        (evidence / "isolation-probe.txt").write_text("\n".join(report_lines) + "\n")
        return 1
    static = netgw.verify_static(profile, mode, netgw.load_config(), allow_unproven=True)
    for failure in static.failures:
        check(f"static-gate: {failure}", False)
    if static.failures:
        note("RESULT: FAIL (static gate). Do not detonate.")
        (evidence / "isolation-probe.txt").write_text("\n".join(report_lines) + "\n")
        return 1
    check("static-gate", True, f"{static.passes} checks")
    for tls, label in variants:
        run_dir = evidence / f"run-{label}"
        run_dir.mkdir(exist_ok=True)
        note(f"# --- variant {label} ---")
        up = run(
            [
                sys.executable,
                "-I",
                str(NETGW_PY),
                "up",
                args.profile,
                "--mode",
                mode,
                "--job",
                f"probe-{label}",
                "--result-dir",
                str(run_dir),
                "--cap-seconds",
                "600",
                "--allow-unproven",
            ]
            + (["--tls-intercept"] if tls else [])
            + (["--tor-country", tor_country] if mode == "tor" else []),
            timeout=400,
        )
        (evidence / f"gateway-up-{label}.txt").write_text(up.stdout + up.stderr)
        check(
            f"gateway-up-{label}",
            up.returncode == 0,
            (up.stderr or up.stdout).strip().splitlines()[-1][:160] if up.returncode else "",
        )
        if up.returncode != 0:
            continue
        try:
            part_a(
                profile,
                mode,
                evidence,
                tls,
                tor_country,
                run_dir,
                kill_test=(args.kill_test and mode == "guarded" and not tls),
            )
        finally:
            killed_now = netgw.killed()
            down = run(
                [
                    sys.executable,
                    "-I",
                    str(NETGW_PY),
                    "down",
                    args.profile,
                    "--result-dir",
                    str(run_dir),
                ],
                timeout=180,
            )
            (evidence / f"gateway-down-{label}.txt").write_text(down.stdout + down.stderr)
            if killed_now:
                run([sys.executable, "-I", str(NETGW_PY), "reset-kill"])
        verdict = run_dir / "netgw" / "egress-verdict.json"
        if verdict.exists():
            data = json.loads(verdict.read_text())
            check(
                f"partA-egress-matches-mode-{label}",
                data.get("match") is True,
                f"{data.get('packets')} packets; {data.get('reasons') or 'as expected'}",
            )
        counters = run_dir / "netgw" / "guard-counters.json"
        if counters.exists() and mode in ("tor", "guarded", "proxy"):
            data = json.loads(counters.read_text())
            check(
                f"partA-host-guard-leaks-zero-{label}",
                data.get("host_guard_leaks", 1) == 0,
                json.dumps(data.get("host_guard_drops")),
            )
        # off-bridge capture of Part A
        if mode in ("tor", "guarded", "proxy"):
            allowed += [netgw.EGRESS_BRIDGE]
            for during in sorted(evidence.glob("interfaces-during-*.txt")):
                allowed += re.findall(
                    r"^\d+: (veth\w+)@[^:]*:.*master " + netgw.EGRESS_BRIDGE,
                    during.read_text(),
                    re.M,
                )
    if (evidence / "egress-any.pcap").exists():
        links = evidence / "interfaces-at-end.txt"
        summary = run(
            [
                "python3",
                "-I",
                str(LIBEXEC / "egress-summary.py"),
                str(evidence / "egress-any.pcap"),
                "--allowed",
                ",".join(allowed),
                *[
                    x
                    for f in sorted(evidence.glob("interfaces-during-*.txt"))
                    for x in ("--links", str(f))
                ],
                "--links",
                str(links),
                "--cap",
                "300000",
                "--filter",
                f"net {profile.subnet}",
            ]
        ).stdout
        (evidence / "egress-summary.json").write_text(summary)
        try:
            off = json.loads(summary).get("off_bridge_packets", -1)
        except ValueError:
            off = -1
        check(
            "partA-no-sandbox-packet-off-the-allowed-path",
            off == 0,
            f"{off} packets of {profile.subnet} on any interface but the bridge, the probe veth, the gateway path",
        )
    if args.cap_test and mode == "guarded":
        cap_test(profile, evidence)
    if args.guest:
        tls_for_guest = mode == "mitm" or mode == "guarded"
        if args.profile == "ghosts":
            note(
                "# no guest part: win11-ghosts has no disk (#3840); the GHOSTS bridge is proven with Part A only"
            )
        elif args.profile == "windows":
            part_b_windows(
                profile, mode, evidence, mode == "guarded", tor_country, args.guest_image
            )
        elif args.profile == "linux":
            part_b_linux(
                profile,
                mode,
                evidence,
                tls_for_guest and mode == "guarded",
                tor_country,
                args.guest_image,
            )
        else:
            part_b_cape(profile, mode, evidence, mode == "guarded", tor_country)
    failures = results.count("FAIL")
    note("")
    note(
        f"RESULT: {'FAIL' if failures else 'PASS'} ({results.count('PASS')} PASS, {failures} FAIL)"
        + (
            ". Do not detonate in this mode."
            if failures
            else ". Nothing forbidden was reached; only the mode's own path answered."
        )
    )
    (evidence / "isolation-probe.txt").write_text("\n".join(report_lines) + "\n")
    if not failures and args.guest and not args.no_proof and mode != "isolated":
        proc = run(
            [
                sys.executable,
                "-I",
                str(NETGW_PY),
                "proof",
                "write",
                args.profile,
                mode,
                "--passes",
                str(results.count("PASS")),
                "--fails",
                "0",
                "--evidence",
                str(evidence),
            ]
        )
        note(proc.stdout.strip())
    elif not failures and not args.guest:
        note("# no proof written: the proof needs the guest part (--guest)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
