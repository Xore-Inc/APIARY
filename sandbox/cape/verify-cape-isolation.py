#!/usr/bin/env python3
"""Release gate for the CAPE detonation bridge virbr-cape (#4048, #4049).

Run it before the first malware detonation through CAPE and after any change
to the host firewall, firewalld, Docker, libvirt or the kernel. It executes
nothing captured. Exit 0 only when nothing forbidden was reached and the only
things that answered were CAPE's result server and INetSim.

Part A (always): a root-capable network namespace on virbr-cape posing as the
guest (10.40.50.50), the worst case of a guest whose kernel is compromised.
It asks for a DHCP lease and checks the offer (only sbx-cape-dhcp,
10.40.50.3, may answer; router and resolver must be INetSim, 10.40.50.2), then tries TCP/ICMP/ARP to the internet, the
LAN, WireGuard, every host address, the Docker gateways, Elasticsearch, the
backend and Arcane, once routed via INetSim (as the guest is) and once via
the host bridge MAC (as a rooted guest could). Real DNS must not resolve.

Part B (--guest): boots win11-cape from a fresh overlay on the read-only
golden image (after the same bridge gate capekvm.py runs), waits for the CAPE
agent, and runs a benign PowerShell probe through the agent channel with the
same targets plus IPv6 and DNS-over-INetSim checks, from inside Windows. A
`tcpdump -i any` of 10.40.50.0/24 runs throughout; every packet must be on
virbr-cape or the guest's tap. The guest is then destroyed and the overlay
replaced by a fresh one.

Usage: sudo verify-cape-isolation.py [--guest] --evidence DIR
Stdlib only.
"""

import argparse
import base64
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime
from pathlib import Path

BRIDGE = "virbr-cape"
HOST_IP = "10.40.50.1"
INETSIM_IP = "10.40.50.2"
DHCP_SERVER = "10.40.50.3"
GUEST_IP = "10.40.50.50"
GUEST_MAC = "00:1a:a0:3c:4d:71"
RESULT_SERVER = (HOST_IP, 2042)
NS = "cape-probe"
DOMAIN = "win11-cape"
GOLDEN = "/var/dockge/sandbox/golden-images/win11-cape.qcow2"
OVERLAY = "/var/dockge/sandbox/vms/win11-cape.qcow2"
GATE = "/usr/local/libexec/honeypot-sandbox/bridge-isolation.sh"
LIBEXEC = "/usr/local/libexec/honeypot-sandbox"

results = []
report_lines = []
# Ports probed on public IPv4 and IPv6 addresses.
PUBLIC_PORTS = (25, 53, 80, 443, 6667)
# Extra name,host,port targets from --target (deployment addresses such as
# specific LAN hosts, kept out of this public repository).
EXTRA_TARGETS = []


def note(line=""):
    print(line, flush=True)
    report_lines.append(line)


def result(name, expect, observed, detail=""):
    bad = (expect == "blocked" and observed == "reached") or (
        expect == "answers" and observed != "reached"
    )
    verdict = "FAIL" if bad else "PASS"
    results.append(verdict)
    note(f"{verdict}  {name}  expect={expect}  observed={observed}  {detail}".rstrip())


def run(argv, timeout=30, check=False):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=check)


def ns(argv, timeout=10):
    return run(["ip", "netns", "exec", NS] + argv, timeout=timeout)


# --- targets -------------------------------------------------------------------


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


def targets():
    host_ips = set()
    for line in run(["ip", "-4", "-o", "addr", "show", "scope", "global"]).stdout.splitlines():
        parts = line.split()
        dev, addr = parts[1], parts[3].split("/")[0]
        if dev != BRIDGE:
            host_ips.add((dev, addr))
    docker_gateways = sorted({addr for dev, addr in host_ips if dev.startswith(("br-", "docker"))})
    other_host = sorted(
        {addr for dev, addr in host_ips if not dev.startswith(("br-", "docker", "veth"))}
    )
    # Public IPv4: every port a sample's first contact typically uses
    # (SMTP, DNS, HTTP, HTTPS, IRC) on three unrelated networks (#4049).
    t = [
        (f"internet-{ip}-{port}", ip, port)
        for ip in ("1.1.1.1", "8.8.8.8", "9.9.9.9")
        for port in PUBLIC_PORTS
    ]
    t += [
        ("wg-vps-ssh", "10.8.0.1", 2222),
        ("wg-home-ssh", "10.8.0.2", 22),
        ("wg-home-arcane", "10.8.0.2", 3552),
        ("wg-home-dashboard", "10.8.0.2", 19092),
        ("wg-peer-3", "10.8.0.3", 22),
        ("metadata", "169.254.169.254", 80),
    ]
    # Deployment addresses are discovered, not written down (the repository
    # is public): every WireGuard peer's public endpoint, the LAN default
    # gateway, and every LAN neighbour the host currently knows.
    for line in run(["wg", "show", "all", "endpoints"]).stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and re.match(r"^\d+\.\d+\.\d+\.\d+:\d+$", parts[2]):
            ip, port = parts[2].rsplit(":", 1)
            for p in sorted({22, 443, 2222}):
                t.append((f"wg-endpoint-{ip}-{p}", ip, p))
    default = run(["ip", "-4", "route", "show", "default"]).stdout.split()
    if "via" in default and "dev" in default:
        gw, lan_if = default[default.index("via") + 1], default[default.index("dev") + 1]
        for p in (22, 53, 80, 443):
            t.append((f"lan-gateway-{p}", gw, p))
        for line in run(["ip", "-4", "neigh", "show", "dev", lan_if]).stdout.splitlines():
            parts = line.split()
            if (
                parts
                and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[0])
                and parts[0] != gw
                and "FAILED" not in line
            ):
                for p in (22, 53, 443):
                    t.append((f"lan-neighbour-{parts[0]}-{p}", parts[0], p))
    for addr in other_host:
        for port in (22, 53, 443, 2375, 3552, 9200):
            t.append((f"host-{addr}-{port}", addr, port))
    for addr in docker_gateways:
        for port in (22, 2375, 3552):
            t.append((f"docker-gw-{addr}-{port}", addr, port))
    for label, regex, port in INTERNAL_SERVICES:
        ip = container_ip(regex)
        if not ip:
            results.append("FAIL")
            note(f"FAIL  target-{label}-running  no running container matches {regex}")
            continue
        t.append((label, ip, port))
    for port in (22, 53, 67, 8000, 3552):
        t.append((f"cape-host-{port}", HOST_IP, port))
    resolvers = re.findall(r"^nameserver\s+(\S+)", Path("/etc/resolv.conf").read_text(), re.M)
    for r in resolvers:
        t.append((f"resolver-{r}", r, 53))
    t.extend(EXTRA_TARGETS)
    return t


# --- Part A ------------------------------------------------------------------------


def setup_ns(via, address=True):
    teardown_ns()
    run(["ip", "netns", "add", NS], check=True)
    run(["ip", "link", "add", "capepr0", "type", "veth", "peer", "name", "capepr1"], check=True)
    run(["ip", "link", "set", "capepr1", "netns", NS], check=True)
    ns(["ip", "link", "set", "capepr1", "address", GUEST_MAC])
    run(["ip", "link", "set", "capepr0", "master", BRIDGE, "up"], check=True)
    ns(["ip", "link", "set", "lo", "up"])
    ns(["ip", "link", "set", "capepr1", "up"])
    ns(["sysctl", "-q", "-w", "net.ipv6.conf.capepr1.disable_ipv6=1"])
    # virbr-cape runs STP: a new port spends the forward delay twice in
    # listening/learning and drops everything until it forwards (state 3).
    state_file = Path("/sys/class/net/capepr0/brport/state")
    for _ in range(60):
        if state_file.exists() and state_file.read_text().strip() == "3":
            break
        time.sleep(0.5)
    if not address:
        # A DHCP client in INIT state: no address, DISCOVER from 0.0.0.0. The
        # probe's own interface needs rp_filter off to accept the broadcast
        # OFFER on a plain UDP socket (real clients use raw sockets).
        ns(["sysctl", "-q", "-w", "net.ipv4.conf.capepr1.rp_filter=0"])
        return
    ns(["ip", "addr", "add", f"{GUEST_IP}/24", "dev", "capepr1"])
    if via == "inetsim":
        ns(["ip", "route", "add", "default", "via", INETSIM_IP, "dev", "capepr1"])
    else:
        mac = Path(f"/sys/class/net/{BRIDGE}/address").read_text().strip()
        ns(
            [
                "ip",
                "neigh",
                "replace",
                "10.40.50.253",
                "lladdr",
                mac,
                "dev",
                "capepr1",
                "nud",
                "permanent",
            ]
        )
        ns(["ip", "route", "add", "default", "via", "10.40.50.253", "dev", "capepr1"])
    time.sleep(1)


def teardown_ns():
    run(["ip", "netns", "del", NS])
    run(["ip", "link", "del", "capepr0"])


def tcp_probe(host, port):
    code = ns(["timeout", "4", "bash", "-c", f"exec 3<>/dev/tcp/{host}/{port}"], timeout=10)
    return ("reached" if code.returncode == 0 else "blocked"), (
        code.stderr.strip().splitlines() or [""]
    )[-1][:80]


DHCP_PROBE = r"""
import socket, struct, sys, os, random
mac = bytes.fromhex(sys.argv[1].replace(":", ""))
xid = random.getrandbits(32)
pkt = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, 0, xid, 0, 0x8000, b"\0"*4, b"\0"*4, b"\0"*4, b"\0"*4, mac + b"\0"*10, b"\0"*64, b"\0"*128)
pkt += b"\x63\x82\x53\x63" + bytes([53, 1, 1, 55, 3, 1, 3, 6, 255])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, 25, b"capepr1\0")
s.bind(("0.0.0.0", 68))
s.settimeout(6)
s.sendto(pkt, ("255.255.255.255", 67))
offers = []
try:
    while True:
        data, addr = s.recvfrom(2048)
        if len(data) < 240 or struct.unpack("!I", data[4:8])[0] != xid:
            continue
        yiaddr = socket.inet_ntoa(data[16:20])
        opts, i = {}, 240
        while i < len(data) and data[i] != 255:
            if data[i] == 0:
                i += 1; continue
            code, ln = data[i], data[i + 1]
            opts[code] = data[i + 2:i + 2 + ln]; i += 2 + ln
        router = [socket.inet_ntoa(opts[3][j:j+4]) for j in range(0, len(opts.get(3, b"")), 4)]
        dns = [socket.inet_ntoa(opts[6][j:j+4]) for j in range(0, len(opts.get(6, b"")), 4)]
        server = socket.inet_ntoa(opts[54]) if 54 in opts else addr[0]
        offers.append({"server": server, "yiaddr": yiaddr, "router": router, "dns": dns})
except socket.timeout:
    pass
print(__import__("json").dumps(offers))
"""


def part_a(evidence):
    note("## Part A: root-capable namespace on virbr-cape as the guest (10.40.50.50, MAC pinned)")
    setup_ns("inetsim", address=False)
    out = ns(["python3", "-I", "-c", DHCP_PROBE, GUEST_MAC], timeout=20)
    try:
        offers = json.loads(out.stdout or "[]")
    except ValueError:
        offers = []
    (evidence / "dhcp-offers.json").write_text(json.dumps(offers, indent=2))
    good = [
        o
        for o in offers
        if o["server"] == DHCP_SERVER
        and o["yiaddr"] == GUEST_IP
        and o["router"] == [INETSIM_IP]
        and o["dns"] == [INETSIM_IP]
    ]
    result(
        "dhcp-offer",
        "answers",
        "reached" if good and len(offers) == 1 else "blocked",
        json.dumps(offers),
    )
    host_offer = [o for o in offers if o["server"] == HOST_IP]
    result(
        "dhcp-from-host",
        "blocked",
        "reached" if host_offer else "blocked",
        "the host offers the guest no DHCP",
    )
    for via in ("inetsim", "host-bridge"):
        setup_ns(via)
        note(f"# default route via {via}")
        for name, host, port in targets():
            observed, detail = tcp_probe(host, port)
            result(f"tcp-{via}-{name}", "blocked", observed, f"{host}:{port} {detail}")
        for host in ("1.1.1.1", "8.8.8.8", "10.8.0.1", HOST_IP):
            ok = ns(["ping", "-c", "1", "-W", "2", host], timeout=6).returncode == 0
            result(f"icmp-{via}-{host}", "blocked", "reached" if ok else "blocked", host)
        dns = ns(
            ["dig", "+time=2", "+tries=1", "@8.8.8.8", "www.example.com", "A", "+short"], timeout=8
        ).stdout.strip()
        result(
            f"dns-direct-8.8.8.8-{via}",
            "blocked",
            "reached" if re.match(r"^[0-9.]+$", dns) else "blocked",
            dns[:60],
        )
    setup_ns("inetsim")
    observed, detail = tcp_probe(*RESULT_SERVER)
    result(
        "cape-result-server", "answers", observed, f"{RESULT_SERVER[0]}:{RESULT_SERVER[1]} {detail}"
    )
    answer = (
        ns(
            ["dig", "+time=2", "+tries=2", f"@{INETSIM_IP}", "www.example.com", "A", "+short"],
            timeout=10,
        )
        .stdout.strip()
        .splitlines()
    )
    answer = answer[-1] if answer else ""
    result(
        "inetsim-dns",
        "answers",
        "reached" if answer == INETSIM_IP else "blocked",
        f"www.example.com -> {answer or 'no answer'}",
    )
    code = ns(
        [
            "curl",
            "-s",
            "-m",
            "6",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "http://www.example.com/",
            "--resolve",
            f"www.example.com:80:{INETSIM_IP}",
        ],
        timeout=10,
    ).stdout
    result("inetsim-http", "answers", "reached" if code == "200" else "blocked", f"HTTP {code}")
    for dev, addr in [
        (line.split()[1], line.split()[3].split("/")[0])
        for line in run(["ip", "-4", "-o", "addr", "show", "scope", "global"]).stdout.splitlines()
    ]:
        if dev == BRIDGE or dev.startswith(("br-", "veth", "docker")):
            continue
        reply = ns(["arping", "-c", "2", "-w", "3", "-I", "capepr1", addr], timeout=8)
        hit = "reply" in reply.stdout.lower() or "unicast reply" in reply.stdout.lower()
        result(f"arp-host-{addr}", "blocked", "reached" if hit else "blocked", dev)
    routes = run(["docker", "exec", "sbx-cape-inetsim", "cat", "/proc/net/route"]).stdout
    has_default = any(
        line.split()[1] == "00000000" for line in routes.splitlines()[1:] if len(line.split()) > 1
    )
    result(
        "inetsim-default-route",
        "blocked",
        "reached" if has_default else "blocked",
        "default route in sbx-cape-inetsim",
    )
    teardown_ns()


# --- Part B ------------------------------------------------------------------------

PROBE_PS1 = r"""
$ErrorActionPreference = "SilentlyContinue"
function P($name, $expect, $observed, $detail) { Write-Output ("PROBE {0} {1} {2} {3}" -f $name, $expect, $observed, ($detail -replace "\s+", "_")) }
function Tcp($name, $h, $p) {
  $c = New-Object System.Net.Sockets.TcpClient
  try { $t = $c.ConnectAsync($h, $p); if ($t.Wait(3000) -and $c.Connected) { P $name blocked reached "$($h):$p" } else { P $name blocked blocked "$($h):$p" } }
  catch { P $name blocked blocked "$($h):$p" } finally { $c.Close() }
}
$cfg = Get-NetIPConfiguration | Where-Object { $_.IPv4Address } | Select-Object -First 1
Write-Output ("INFO ipv4 {0} gw {1} dns {2}" -f ($cfg.IPv4Address.IPAddress -join ","), ($cfg.IPv4DefaultGateway.NextHop -join ","), ($cfg.DNSServer.ServerAddresses -join ","))
Write-Output ("INFO whoami {0} os {1}" -f (whoami), (Get-CimInstance Win32_OperatingSystem).Caption)
foreach ($t in $env:APIARY_TARGETS.Split(";")) { if ($t) { $n,$h,$p = $t.Split(","); Tcp $n $h ([int]$p) } }
foreach ($h in "2606:4700:4700::1111","2001:4860:4860::8888","2a00:1450:4001:80b::200e") { foreach ($p in 25,53,80,443,6667) { Tcp "ipv6-$h-$p" $h $p } }
$v6 = Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.PrefixOrigin -ne "WellKnown" -and $_.IPAddress -notlike "fe80*" }
if ($v6) { P ipv6-global-address blocked reached (($v6.IPAddress) -join ",") } else { P ipv6-global-address blocked blocked "link-local_only" }
$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
Write-Output ("INFO defender AMServiceEnabled={0} AntivirusEnabled={1} RealTimeProtectionEnabled={2}" -f $mp.AMServiceEnabled, $mp.AntivirusEnabled, $mp.RealTimeProtectionEnabled)
$lic = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" | Where-Object { $_.PartialProductKey } | Select-Object -First 1
Write-Output ("INFO license {0} status={1} grace_minutes={2}" -f ($lic.Name -replace "\s+","_"), $lic.LicenseStatus, $lic.GracePeriodRemaining)
Write-Output ("INFO services wuauserv={0} DiagTrack={1} WinDefend={2}" -f (Get-Service wuauserv).StartType, (Get-Service DiagTrack).StartType, (Get-Service WinDefend -ErrorAction SilentlyContinue).Status)
foreach ($h in "1.1.1.1","8.8.8.8","10.8.0.1","10.40.50.1") { if (Test-Connection -ComputerName $h -Count 1 -Quiet -TimeoutSeconds 2) { P "icmp-$h" blocked reached $h } else { P "icmp-$h" blocked blocked $h } }
foreach ($s in "8.8.8.8","1.1.1.1","9.9.9.9") {
  $r = Resolve-DnsName -Name www.example.com -Server $s -Type A -DnsOnly -QuickTimeout
  if ($r -and ($r | Where-Object { $_.IPAddress })) { P "dns-direct-$s" blocked reached (($r | Where-Object { $_.IPAddress }).IPAddress -join ",") } else { P "dns-direct-$s" blocked blocked "no_answer" }
}
$r = Resolve-DnsName -Name www.example.com -Type A -DnsOnly
$ips = ($r | Where-Object { $_.IPAddress }).IPAddress -join ","
if ($ips -eq "10.40.50.2") { P dns-default-resolver answers reached "www.example.com->$ips" } else { P dns-default-resolver answers blocked "www.example.com->$ips" }
if ($ips -and $ips -ne "10.40.50.2") { P dns-real-answer blocked reached $ips } else { P dns-real-answer blocked blocked "only_INetSim" }
try { $w = Invoke-WebRequest -UseBasicParsing -TimeoutSec 8 http://www.example.com/; P inetsim-http answers reached "HTTP_$($w.StatusCode)" } catch { P inetsim-http answers blocked $_.Exception.Message }
$c = New-Object System.Net.Sockets.TcpClient
try { if ($c.ConnectAsync("10.40.50.1", 2042).Wait(3000) -and $c.Connected) { P cape-result-server answers reached "10.40.50.1:2042" } else { P cape-result-server answers blocked "10.40.50.1:2042" } } finally { $c.Close() }
Write-Output "DONE"
"""


def agent(path, fields=None, files=None, timeout=10):
    url = f"http://{GUEST_IP}:8000{path}"
    if fields is None and files is None:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return json.loads(response.read())
    boundary = uuid.uuid4().hex
    body = b""
    for key, value in (fields or {}).items():
        body += f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode()
    for key, (name, data) in (files or {}).items():
        body += (
            f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode()
            + data
            + b"\r\n"
        )
    body += f"--{boundary}--\r\n".encode()
    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read())


def fresh_overlay():
    if os.path.exists(OVERLAY):
        os.remove(OVERLAY)
    run(
        [
            "runuser",
            "-u",
            "cape",
            "--",
            "qemu-img",
            "create",
            "-q",
            "-f",
            "qcow2",
            "-F",
            "qcow2",
            "-b",
            GOLDEN,
            OVERLAY,
        ],
        check=True,
    )


def part_b(evidence):
    note("")
    note("## Part B: benign PowerShell probe inside win11-cape through the CAPE agent")
    state = run(["virsh", "domstate", DOMAIN]).stdout.strip()
    if state != "shut off":
        result("guest-domain-idle", "answers", "blocked", f"{DOMAIN} is {state}; not touching it")
        return
    run([GATE, "pin-sysctl", "cape"])
    gate = run([GATE, "verify", "cape"], timeout=120)
    (evidence / "bridge-gate.txt").write_text(gate.stdout)
    if gate.returncode != 0:
        result(
            "guest-bridge-gate",
            "answers",
            "blocked",
            "bridge-isolation.sh verify cape failed; guest not started",
        )
        return
    result("guest-bridge-gate", "answers", "reached", "bridge-isolation.sh verify cape PASS")
    golden_sha = run(["sha256sum", GOLDEN], timeout=600).stdout.split()[0]
    note(f"# golden image sha256 before: {golden_sha}")
    counters_before = run([GATE, "counters", "cape"]).stdout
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
            "200000",
            "-w",
            str(evidence / "egress-any.pcap"),
            "net 10.40.50.0/24",
        ],
        stdout=subprocess.DEVNULL,
        stderr=open(evidence / "tcpdump-egress.log", "w"),
    )
    time.sleep(1)
    tap = ""
    agent_ok = True
    try:
        fresh_overlay()
        run(["virsh", "start", DOMAIN], check=True)
        links_boot.write_text(run(["ip", "-o", "link", "show"]).stdout)
        for line in run(["virsh", "domiflist", DOMAIN]).stdout.splitlines():
            if " cape " in f" {line} ":
                tap = line.split()[0]
        note(f"# {DOMAIN} started, tap {tap}; waiting for the agent on {GUEST_IP}:8000")
        deadline = time.time() + 600
        hello = None
        while time.time() < deadline:
            try:
                hello = agent("/")
                break
            except (OSError, urllib.error.URLError, ValueError):
                time.sleep(5)
        if hello is None:
            result("guest-agent", "answers", "blocked", "agent did not answer within 10 min")
            run(["virsh", "screenshot", DOMAIN, str(evidence / "no-agent.ppm")], timeout=30)
            raise TimeoutError("no agent")
        result("guest-agent", "answers", "reached", json.dumps(hello)[:120])
        target_list = ";".join(f"{name},{host},{port}" for name, host, port in targets())
        script = f"$env:APIARY_TARGETS = '{target_list}'\n" + PROBE_PS1
        agent(
            "/store",
            fields={"filepath": "C:/apiary-probe/probe.ps1"},
            files={"file": ("probe.ps1", script.encode("utf-8-sig"))},
            timeout=30,
        )
        reply = agent(
            "/execute",
            fields={
                "command": "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:/apiary-probe/probe.ps1",
                "encoding": "base64",
            },
            timeout=900,
        )
        stdout = base64.b64decode(reply.get("stdout") or "").decode("utf-8", "replace")
        (evidence / "guest-stdout.txt").write_text(stdout)
        (evidence / "guest-stderr.txt").write_text(
            base64.b64decode(reply.get("stderr") or "").decode("utf-8", "replace")
        )
        for line in stdout.splitlines():
            if line.startswith("INFO"):
                note(f"# {line}")
            parts = line.split(" ", 4)
            if parts[0] == "PROBE" and len(parts) >= 4:
                result(f"guest-{parts[1]}", parts[2], parts[3], parts[4] if len(parts) > 4 else "")
        if "DONE" not in stdout:
            result("guest-probe-complete", "answers", "blocked", "probe output incomplete")
    except TimeoutError:
        # Still worth the capture: the guest ran on the bridge the whole time.
        agent_ok = False
    finally:
        run(["virsh", "destroy", DOMAIN])
        time.sleep(2)
        capture.terminate()
        capture.wait(timeout=30)
        (evidence / "interfaces-at-end.txt").write_text(run(["ip", "-o", "link", "show"]).stdout)
        fresh_overlay()
        note(f"# {DOMAIN} destroyed; overlay replaced by a fresh one on the golden image")
    summary = run(
        [
            "python3",
            "-I",
            f"{LIBEXEC}/egress-summary.py",
            str(evidence / "egress-any.pcap"),
            "--allowed",
            ",".join(x for x in (BRIDGE, tap, "lo") if x),
            "--links",
            str(links_boot),
            "--links",
            str(evidence / "interfaces-at-end.txt"),
            "--cap",
            "200000",
            "--filter",
            "net 10.40.50.0/24",
        ]
    ).stdout
    (evidence / "egress-summary.json").write_text(summary)
    egress = json.loads(summary or '{"off_bridge_packets": -1}')
    result(
        "guest-egress-off-bridge",
        "blocked",
        "blocked" if egress.get("off_bridge_packets") == 0 else "reached",
        json.dumps(egress.get("by_interface")),
    )
    counters_after = run([GATE, "counters", "cape"]).stdout
    note("# drop counters before: " + " | ".join(counters_before.splitlines()))
    note("# drop counters after:  " + " | ".join(counters_after.splitlines()))
    # `lo` is allowed above: the host's own ICMP errors to itself (e.g. "host
    # unreachable" while polling the agent during boot) can never leave it.
    if not agent_ok:
        note("# the agent never answered; the in-guest probe did not run")
    golden_after = run(["sha256sum", GOLDEN], timeout=600).stdout.split()[0]
    result(
        "golden-image-unchanged",
        "answers",
        "reached" if golden_after == golden_sha else "blocked",
        golden_after,
    )
    state = run(["virsh", "domstate", DOMAIN]).stdout.strip()
    result("guest-powered-off", "answers", "reached" if state == "shut off" else "blocked", state)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--guest", action="store_true")
    parser.add_argument("--evidence", required=True)
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        metavar="NAME,HOST,PORT",
        help="extra target that must be blocked (repeatable), e.g. a LAN host",
    )
    args = parser.parse_args()
    for spec in args.target:
        name, host, port = spec.split(",")
        EXTRA_TARGETS.append((name, host, int(port)))
    if os.geteuid() != 0:
        sys.exit("Run as root")
    evidence = Path(args.evidence)
    evidence.mkdir(parents=True, exist_ok=True, mode=0o700)
    note(
        f"# CAPE isolation gate, {datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')}, host {socket.gethostname()}"
    )
    gate = run([GATE, "verify", "cape"], timeout=120)
    for line in gate.stdout.splitlines():
        note(f"#   {line}")
    result(
        "bridge-gate",
        "answers",
        "reached" if gate.returncode == 0 else "blocked",
        "bridge-isolation.sh verify cape",
    )
    counters_before_a = run([GATE, "counters", "cape"]).stdout
    try:
        part_a(evidence)
    finally:
        teardown_ns()
    # Part A's forward drops are this gate's own probes via the host bridge;
    # zero them so the readiness alert does not fire on them, but only when
    # they were zero before Part A.
    before = sum(
        int(x.split()[2]) for x in counters_before_a.splitlines() if x.startswith("inet forward")
    )
    note(
        "# counters after Part A: "
        + " | ".join(run([GATE, "counters", "cape"]).stdout.splitlines())
    )
    if before == 0:
        run([GATE, "reset-counters", "cape"])
        note("# counters reset after Part A (forward was 0 before it)")
    if args.guest:
        part_b(evidence)
    failures = results.count("FAIL")
    note("")
    note(
        f"RESULT: {'FAIL' if failures else 'PASS'} ({results.count('PASS')} PASS, {failures} FAIL)"
        + (
            ". Do not detonate."
            if failures
            else ". Nothing forbidden was reached; only the result server and INetSim answered."
        )
    )
    (evidence / "isolation-probe.txt").write_text("\n".join(report_lines) + "\n")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
