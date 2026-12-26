#!/usr/bin/env python3
"""Ask each decoy one ordinary question from outside and note the answer (#3478).

A decoy can pass its healthcheck and still be no use: a relay rule gone, a
listener that accepts and says nothing, a shipper that stopped reading one log.
This sends one small request per decoy to the public side, like any visitor,
and records whether the answer was right. sensor-freshness-watch.py reads that
record and looks up whether the event reached Elasticsearch.

No logins, uploads or exploit strings. The mail decoy is taken as far as a
sender address and never given a message, so nothing can leave it. Each decoy is
asked at random intervals
of 40 to 90 minutes, in random order. A decoy seen for the first time, and every
decoy after a hold, gets its first turn at a random time within 90 minutes. The
events are kept out of every statistic by the ingest pipeline (APIARY_PROBE_IPS).

The watch puts a `hold` file beside the record when answered checks leave no
event (the usual cause: our public address changed, so the pipeline no longer
knows these requests as ours). While it is there, nothing is sent.

Does nothing until /etc/apiary/decoy-check.conf exists:

    target = <the public address>
    enabled = ssh, modbus
"""

from __future__ import annotations

import binascii
import ipaddress
import json
import os
import random
import socket
import struct
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

CONF = os.environ.get("DECOY_CHECK_CONF", "/etc/apiary/decoy-check.conf")
STATE = os.environ.get("DECOY_CHECK_STATE", "/var/lib/apiary-decoy-check/state.json")
SPREAD_SECONDS = float(os.environ.get("DECOY_CHECK_SPREAD_SECONDS", "420"))
INTERVAL_MIN = (40, 90)
RETRY_MIN = (10, 20)
KEPT_SENDS = 6
TIMEOUT = 10
DEADLINE = 30  # for one whole exchange, however slowly it answers

AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/141.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/18.0 Safari/605.1.15",
    "curl/8.12.1",
)


@dataclass(frozen=True)
class Decoy:
    port: int  # public
    sensor: str  # event.sensor of the events it writes
    expected: str
    right: Callable[[bytes], bool]
    send: Callable[[], bytes] | None = None  # None: the server speaks first
    event_port: int | None = None  # destination.port in its events
    # destination.port once the sensor takes the public address from the relay
    proxy_event_port: int | None = None
    until: bytes = b""  # read on until the answer holds this
    udp: bool = False
    then: tuple[bytes, ...] = ()  # further lines, each sent after a reply


def starts(prefix: bytes) -> Callable[[bytes], bool]:
    return lambda answer: answer.startswith(prefix)


def http_get() -> bytes:
    path = random.choice(("/", "/", "/favicon.ico", "/robots.txt"))
    agent = random.choice(AGENTS)
    return (
        f"GET {path} HTTP/1.1\r\nHost: {{host}}\r\nUser-Agent: {agent}\r\n"
        "Accept: */*\r\nConnection: close\r\n\r\n"
    ).encode()


def modbus_read() -> bytes:
    """Read a few holding registers: what any Modbus scanner does first."""
    return struct.pack(
        ">HHHBBHH",
        random.randrange(1, 0xFFFF),
        0,
        6,
        random.choice((1, 2)),
        3,
        random.randrange(0, 8),
        random.randrange(1, 5),
    )


def modbus_answer(answer: bytes) -> bool:
    # Protocol id 0 and the function code, or the exception form of it.
    return len(answer) >= 9 and answer[2:4] == b"\0\0" and answer[7] in (3, 0x83)


def cotp_connect() -> bytes:
    """ISO-on-TCP connection request, as an S7 client opens one."""
    reference = random.randrange(1, 0xFF)
    return (
        bytes.fromhex("0300001611e00000")
        + struct.pack(">H", reference)
        + bytes.fromhex("00c1020100c2020102c0010a")
    )


def cotp_answer(answer: bytes) -> bool:
    return len(answer) >= 6 and answer[0] == 3 and answer[5] == 0xD0


def veeder_root() -> bytes:
    return b"\x01I20100\n"


def kamstrup_registers() -> bytes:
    """GetRegisters for one register, framed and CRC'd as a meter client does."""
    message = bytes((0x3F, 0x10, 1)) + struct.pack(">H", random.choice((13, 1001, 74)))
    message += struct.pack(">H", binascii.crc_hqx(message, 0))
    framed = bytearray((0x80,))
    for byte in message:
        if byte in (0x80, 0x40, 0x0D, 0x06, 0x1B):
            framed += bytes((0x1B, byte ^ 0xFF))
        else:
            framed.append(byte)
    return bytes(framed) + b"\r"


def enip_list_identity() -> bytes:
    context = os.urandom(8)
    return struct.pack("<HHII8sI", 0x63, 0, 0, 0, context, 0)


def dns_query() -> bytes:
    """An A query for a documentation name."""
    header = struct.pack(">HHHHHH", random.randrange(1, 0xFFFF), 0x0100, 1, 0, 0, 0)
    name = b"".join(bytes((len(part),)) + part for part in (b"www", b"example", b"com"))
    return header + name + b"\0" + struct.pack(">HH", 1, 1)


def dns_answer(answer: bytes) -> bool:
    return len(answer) >= 12 and bool(answer[2] & 0x80)  # the response bit


def snmp_get() -> bytes:
    """SNMPv2c GetRequest for sysDescr.0 with the default read community."""

    def tlv(tag: int, value: bytes) -> bytes:
        return bytes((tag, len(value))) + value

    request_id = tlv(2, struct.pack(">H", random.randrange(1, 0x7FFF)))
    binding = tlv(0x30, tlv(6, bytes.fromhex("2b06010201010100")) + tlv(5, b""))
    pdu = tlv(0xA0, request_id + tlv(2, b"\0") + tlv(2, b"\0") + tlv(0x30, binding))
    return tlv(0x30, tlv(2, b"\x01") + tlv(4, b"public") + pdu)


def printer_id() -> bytes:
    """Ask a printer what it is; no print job."""
    return b"\x1b%-12345X@PJL INFO ID\r\n\x1b%-12345X"


def rdp_connect() -> bytes:
    """X.224 connection request with the protocol negotiation, no user name."""
    return bytes.fromhex("030000130ee000000000000100080003000000")


DECOYS: dict[str, Decoy] = {
    "ssh": Decoy(
        22,
        "cowrie",
        "an SSH version line",
        starts(b"SSH-2.0-"),
        event_port=2222,
        proxy_event_port=22,
    ),
    "telnet": Decoy(
        23, "cowrie", "a telnet greeting", lambda a: bool(a), event_port=2223, proxy_event_port=23
    ),
    "redis": Decoy(
        6379,
        "multipot",
        "a RESP reply",
        lambda a: a[:1] in (b"+", b"-"),
        send=lambda: b"PING\r\n",
        event_port=6379,
    ),
    "postgres": Decoy(
        5432,
        "multipot",
        "a reply",
        lambda a: bool(a),
        send=lambda: struct.pack(">II", 8, 80877103),
        event_port=5432,
    ),
    "vnc": Decoy(5900, "multipot", "an RFB version line", starts(b"RFB "), event_port=5900),
    "socks": Decoy(
        1080,
        "multipot",
        "a SOCKS5 method choice",
        starts(b"\x05"),
        send=lambda: b"\x05\x01\x00",
        event_port=1080,
    ),
    "docker-api": Decoy(
        2375,
        "multipot",
        "an HTTP status line",
        starts(b"HTTP/1."),
        send=http_get,
        event_port=2375,
    ),
    "web": Decoy(
        8081,
        "http-honeypot",
        "an HTTP status line",
        starts(b"HTTP/1."),
        send=http_get,
        event_port=8080,
    ),
    "mail": Decoy(
        25,
        "mailoney",
        "an SMTP greeting",
        starts(b"220 "),
        event_port=25,
        then=(
            b"EHLO mail.example.org\r\n",
            b"MAIL FROM:<postmaster@example.org>\r\n",
            b"QUIT\r\n",
        ),
    ),
    "ftp": Decoy(21, "dionaea", "an FTP greeting", starts(b"220 "), event_port=21),
    "printer": Decoy(
        9100, "dionaea", "a printer reply", lambda a: bool(a), send=printer_id, event_port=9100
    ),
    "dns": Decoy(
        53, "dns-honeypot", "a DNS response", dns_answer, send=dns_query, event_port=53, udp=True
    ),
    "snmp": Decoy(
        161,
        "conpot",
        "an SNMP response",
        lambda a: a[:1] == b"\x30" and b"public" in a[:16],
        send=snmp_get,
        event_port=161,
        udp=True,
    ),
    "modbus": Decoy(
        502, "conpot", "a Modbus read reply", modbus_answer, send=modbus_read, event_port=502
    ),
    "modbus-s7-1200": Decoy(
        1502,
        "conpot-s7-1200",
        "a Modbus read reply",
        modbus_answer,
        send=modbus_read,
        event_port=1502,
    ),
    "modbus-s7-1500": Decoy(
        2502,
        "conpot-s7-1500",
        "a Modbus read reply",
        modbus_answer,
        send=modbus_read,
        event_port=2502,
    ),
    "s7": Decoy(
        102, "conpot", "a COTP connect confirm", cotp_answer, send=cotp_connect, event_port=102
    ),
    "s7-1200": Decoy(
        1102,
        "conpot-s7-1200",
        "a COTP connect confirm",
        cotp_answer,
        send=cotp_connect,
        event_port=1102,
    ),
    "s7-1500": Decoy(
        2102,
        "conpot-s7-1500",
        "a COTP connect confirm",
        cotp_answer,
        send=cotp_connect,
        event_port=2102,
    ),
    "iec104": Decoy(
        2404,
        "conpot-iec104",
        "a STARTDT confirm",
        starts(b"\x68\x04\x0b"),
        send=lambda: b"\x68\x04\x07\x00\x00\x00",
        event_port=2404,
    ),
    "tank-gauge": Decoy(
        10001,
        "conpot-guardian",
        "an in-tank inventory report",
        lambda a: b"I20100" in a,
        send=veeder_root,
        event_port=10001,
        until=b"\x03",
    ),
    "heat-meter": Decoy(
        1025,
        "conpot-kamstrup",
        "a register reply frame",
        starts(b"\x40"),
        send=kamstrup_registers,
        event_port=1025,
    ),
    "enip": Decoy(
        44818,
        "conpot",
        "a ListIdentity reply",
        starts(b"\x63\x00"),
        send=enip_list_identity,
        event_port=44818,
    ),
    "rdp": Decoy(
        3389,
        "rdp-honeypot",
        "an X.224 answer",
        starts(b"\x03\x00"),
        send=rdp_connect,
        event_port=3389,
    ),
}


def read_conf(path: str) -> tuple[str, list[str]]:
    values: dict[str, str] = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            key, eq, value = line.partition("#")[0].partition("=")
            if eq:
                values[key.strip()] = value.strip()
    target = values.get("target", "")
    enabled = values.get("enabled", "").replace(",", " ").split()
    unknown = sorted(set(enabled) - set(DECOYS))
    if not target or unknown:
        raise SystemExit(f"{path}: needs `target`, and knows no decoy named {unknown}")
    try:
        ipaddress.ip_address(target)
    except ValueError:
        raise SystemExit(f"{path}: `target` has to be an address, not a name") from None
    return target, enabled


def ask_udp(decoy: Decoy, target: str) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.connect((target, decoy.port))
        sock.send(decoy.send())
        return sock.recv(2048)


def ask(decoy: Decoy, target: str) -> bytes:
    """One exchange. Raises OSError when nothing comes."""
    if decoy.udp:
        return ask_udp(decoy, target)
    end = time.monotonic() + DEADLINE
    with socket.create_connection((target, decoy.port), timeout=TIMEOUT) as sock:

        def receive(size: int) -> bytes:
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError
            sock.settimeout(min(TIMEOUT, left))
            return sock.recv(size)

        if decoy.send:
            sock.sendall(decoy.send().replace(b"{host}", target.encode()))
        answer = receive(512)
        while decoy.until and decoy.until not in answer and len(answer) < 4096:
            more = receive(512)
            if not more:
                break
            answer += more
        for line in decoy.then:
            sock.sendall(line)
            receive(1024)
        return answer


def shown(answer: bytes) -> str:
    """The start of an answer, safe to print in a finding."""
    if not answer:
        return "the connection closed without a byte"
    head = answer[:24]
    if all(32 <= b < 127 or b in (10, 13) for b in head):
        return repr(head.decode("ascii"))
    return "bytes " + head.hex()


def one_check(name: str, target: str) -> dict:
    decoy = DECOYS[name]
    at = datetime.now(UTC)
    try:
        answer = ask(decoy, target)
        ok, got = decoy.right(answer), shown(answer)
    except OSError as error:  # refused, reset, timed out
        # The class only: the message of some carries the address.
        ok, got = False, f"nothing ({type(error).__name__})"
    return {"at": at.isoformat(timespec="seconds"), "ok": ok, "got": got}


def load_state(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_state(path: str, state: dict) -> None:
    with open(path + ".new", "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1)
    os.chmod(path + ".new", 0o600)  # root writes it, the watch reads it as root
    os.replace(path + ".new", path)


def main() -> int:
    hold = os.path.join(os.path.dirname(STATE), "hold")
    if not os.path.exists(CONF):
        # Switched off: drop the record too, so the watch stops asking about it.
        for path in (STATE, hold):
            if os.path.exists(path):
                os.remove(path)
        return 0
    target, enabled = read_conf(CONF)
    old = load_state(STATE).get("decoys", {})
    if os.path.exists(hold):
        # Forget what was sent: removing the file must start clean.
        for check in old.values():
            check.update(sends=[], next="")
        save_state(
            STATE, {"updated": datetime.now(UTC).isoformat(timespec="seconds"), "decoys": old}
        )
        print(f"decoy-check: on hold, nothing sent ({hold})")
        return 0
    checks = {}
    for name in enabled:
        decoy = DECOYS[name]
        checks[name] = {
            **old.get(name, {"sends": [], "next": ""}),
            "port": decoy.port,
            "sensor": decoy.sensor,
            "event_port": decoy.event_port,
            "proxy_event_port": decoy.proxy_event_port,
            "udp": decoy.udp,
            "expected": decoy.expected,
        }
    now = datetime.now(UTC)
    for check in checks.values():
        if not check["next"]:  # its first turn: never all of them at once
            first = now + timedelta(minutes=random.uniform(0, INTERVAL_MIN[1]))
            check["next"] = first.isoformat(timespec="seconds")
    due = [n for n, c in checks.items() if c["next"] <= now.isoformat(timespec="seconds")]
    random.shuffle(due)
    for name in due:
        time.sleep(random.uniform(0, SPREAD_SECONDS / len(due)))
        result = one_check(name, target)
        check = checks[name]
        check["sends"] = [*check["sends"], result][-KEPT_SENDS:]
        wait = random.uniform(*(INTERVAL_MIN if result["ok"] else RETRY_MIN))
        check["next"] = (datetime.now(UTC) + timedelta(minutes=wait)).isoformat(timespec="seconds")
        print(
            f"decoy-check: {name} port {check['port']}: {'ok' if result['ok'] else result['got']}"
        )
    save_state(
        STATE, {"updated": datetime.now(UTC).isoformat(timespec="seconds"), "decoys": checks}
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
