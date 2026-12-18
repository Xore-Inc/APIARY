#!/usr/bin/env python3
"""The live data feed of a running sandbox run (#4338): what the workspace's
panels show while the guest runs.

The live bridge (live_bridge.py) serves it on its unix socket after checking a
single-use feed token the backend minted for one run:

    client: "APIARY-FEED/1 <token>\\n"
    bridge: "OK feed <seconds left>\\n", then one JSON object per line until
            the run ends, the session window closes or the client goes

    client: "APIARY-STREAM/1 <token> <connection id>\\n"
    bridge: "OK stream\\n", then one JSON object (that connection's data, both
            directions, message by message) and the connection closes

Every source is a file the runner writes on this host while the guest runs,
named in the route's active state (live_common.publish_active, `feeds`), never
in a token and never chosen by the guest:

  pcap     the guest's full-frame capture (tcpdump -U): connections, DNS,
           plaintext HTTP/1.x requests and responses (TCP reassembled), TLS
           server names, and each connection's raw stream;
  mitm     the interception gateway's decoded flows (mitm mode, or guarded
           with TLS interception): HTTPS requests with every header;
  eve      Suricata's EVE log for the run, when a sensor watches the guest;
  console  the Linux guest monitor's lines on the serial console (processes,
           file writes), framed and checksummed, untrusted;
  telemetry the Windows guest's Sysmon events from its one-way serial line
           (#4370), checked and normalized by guest_telemetry.py's pump on this
           host (processes, files, registry, connections, DNS with the asking
           process, and the rest of Sysmon);
  cape_logs CAPE's per-process monitor logs of the running task
           (storage/analyses/<task>/logs/<pid>.bson, #4370), read by
           cape_monitor.py's bounded BSON reader: processes, files, registry,
           connections, DNS and other notable calls, each with its process;
  cape_files CAPE's files.json of the task: every file the monitor uploads
           (dropped files, process dumps, payloads) with its SHA-256;
  actions  the run's action log (live_control.py);
  plus the control state (live_control.py) and the domain's CPU and memory
  (virsh domstats).

Everything is bounded: per-connection stream buffers, connection and event
counts, line and body sizes. The feed writes with blocking sends, so a slow
reader slows the reading of the files (backpressure end to end); nothing
queues without limit. Large files are read incrementally, never whole.

A source that does not exist for a route is announced in the first line
("hello") with the reason, so the page says so instead of showing an empty tab.
Stdlib only.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import struct
import subprocess
import time
import zlib
from collections import OrderedDict
from pathlib import Path

VIRSH = os.environ.get("VIRSH_PATH", "/usr/bin/virsh")
LIBVIRT_URI = os.environ.get("LIBVIRT_URI", "qemu:///system")

MAX_FLOWS = 4000
FEED_STREAM_CAP = 512 * 1024  # per direction, enough to parse HTTP heads and bodies
DUMP_STREAM_CAP = 4 * 1024 * 1024  # per direction, for the stream viewer
PREVIEW = 16 * 1024  # body preview inside an http event
MAX_HEADERS = 128
MAX_HEADER_BYTES = 64 * 1024
MAX_PENDING_SEGMENTS = 64
MAX_LINE = 256 * 1024
MAX_EVENTS = 200_000  # per feed session, all kinds together
READ_CHUNK = 1 << 20
CONN_UPDATE_EVERY = 2.0
STATS_EVERY = 2.0
GUEST_LINE = re.compile(rb"APIARY1 ([0-9a-f]{8}) ([A-Za-z0-9+/=]{4,65536})")
REQUEST_LINE = re.compile(rb"^([A-Z]{3,12}) (\S{1,8192}) HTTP/(1\.[01])$")
STATUS_LINE = re.compile(rb"^HTTP/(1\.[01]) (\d{3})(?: (.{0,512}))?$")

ROUTE_REASONS = {
    "windows-sandbox": {
        "processes": "This run has no live telemetry channel from the guest (a domain without the telemetry port, or the collector did not start): its process tree comes from Sysmon, exported when the run ends.",
        "files": "This run has no live telemetry channel from the guest: dropped and modified files come from Sysmon and the disk, read when the run ends.",
        "registry": "This run has no live telemetry channel from the guest: registry changes come from Sysmon and the hive diff, read when the run ends.",
    },
    "cape": {
        "processes": "This CAPE task has no live behaviour feed (started without live video, or before CAPE's task directory existed): CAPE reports its processes when the analysis finishes.",
        "files": "This CAPE task has no live behaviour feed: CAPE lists dropped files when the analysis finishes.",
        "registry": "This CAPE task has no live behaviour feed: CAPE reports registry activity when the analysis finishes.",
        "network": "This CAPE task has no live capture feed: CAPE's PCAP is read when the analysis finishes.",
        "guest_network": "This CAPE task has no live behaviour feed: CAPE names the process behind a connection in its report.",
    },
}

CAPE_NOTES = {
    "processes": "From CAPE's monitor inside each process of the sample's tree (its per-process API log on this host), as CAPE's result server writes it. CAPE's report is the full record.",
    "files": "Files the sample's processes create, write, delete, move or copy (CAPE's monitor), and every file CAPE uploads (dropped files, process dumps, payloads) with its SHA-256.",
    "registry": "Registry keys and values the sample's processes create, set or delete (CAPE's monitor); reads are left out.",
    "guest_network": "Connections, HTTP connects and DNS lookups as the sample's processes made them (CAPE's monitor), each with its process.",
}


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def clean(text, limit: int = 2048) -> str:
    if not isinstance(text, str):
        text = str(text)
    return "".join(ch if ch.isprintable() or ch in "\t" else "�" for ch in text[:limit])


def ip4(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def ip6(raw: bytes) -> str:
    groups = [f"{int.from_bytes(raw[i : i + 2], 'big'):x}" for i in range(0, 16, 2)]
    return ":".join(groups)


def conn_id(proto: str, client: tuple, server: tuple, first: float) -> str:
    raw = f"{proto}|{client[0]}|{client[1]}|{server[0]}|{server[1]}|{int(first * 1_000_000)}"
    return f"{proto}-{hashlib.sha1(raw.encode(), usedforsecurity=False).hexdigest()[:14]}"


# --- pcap ------------------------------------------------------------------------------


class PcapFollower:
    """Reads a pcap file that tcpdump -U is still writing, record by record.
    A record cut by the writer is left for the next poll."""

    MAGICS = {
        b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
        b"\xa1\xb2\xc3\xd4": (">", 1e-6),
        b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
        b"\xa1\xb2\x3c\x4d": (">", 1e-9),
    }

    def __init__(self, path: Path):
        self.path = path
        self.handle = None
        self.endian = "<"
        self.scale = 1e-6
        self.linktype = None
        self.pos = 0
        self.error = ""

    def _open(self) -> bool:
        if self.handle:
            return True
        try:
            if self.path.is_symlink() or not self.path.is_file():
                return False
            handle = self.path.open("rb")
        except OSError:
            return False
        head = handle.read(24)
        if len(head) < 24:
            handle.close()
            return False
        if head[:4] not in self.MAGICS:
            handle.close()
            self.error = "not a pcap file"
            return False
        self.endian, self.scale = self.MAGICS[head[:4]]
        self.linktype = struct.unpack(self.endian + "I", head[20:24])[0]
        self.handle, self.pos = handle, 24
        return True

    def packets(self, limit: int = 5000):
        """Up to `limit` complete records: (ts, data)."""
        if not self._open():
            return
        handle = self.handle
        for _ in range(limit):
            handle.seek(self.pos)
            rec = handle.read(16)
            if len(rec) < 16:
                return
            sec, frac, incl, _orig = struct.unpack(self.endian + "IIII", rec)
            if incl > 262144:
                self.error = "corrupt record"
                return
            data = handle.read(incl)
            if len(data) < incl:
                return
            self.pos += 16 + incl
            yield sec + frac * self.scale, data

    def close(self):
        if self.handle:
            self.handle.close()
            self.handle = None


def l3_of(linktype: int, data: bytes):
    """(ethertype, offset) of the network layer, or None."""
    if linktype == 1 and len(data) >= 14:
        etype, off = struct.unpack(">H", data[12:14])[0], 14
        while etype == 0x8100 and len(data) >= off + 4:
            etype, off = struct.unpack(">H", data[off + 2 : off + 4])[0], off + 4
        return etype, off
    if linktype == 113 and len(data) >= 16:
        return struct.unpack(">H", data[14:16])[0], 16
    if linktype == 276 and len(data) >= 20:
        return struct.unpack(">H", data[0:2])[0], 20
    if linktype in (101, 12, 228) and data:
        return (0x0800 if data[0] >> 4 == 4 else 0x86DD), 0
    return None


def decode(linktype: int, data: bytes):
    """(proto, src, sport, dst, dport, flags, seq, payload) or None."""
    l3 = l3_of(linktype, data)
    if not l3:
        return None
    etype, off = l3
    if etype == 0x0800 and len(data) >= off + 20:
        ihl = (data[off] & 0x0F) * 4
        total = struct.unpack(">H", data[off + 2 : off + 4])[0]
        frag = struct.unpack(">H", data[off + 6 : off + 8])[0]
        if frag & 0x1FFF:
            return None  # a later fragment: nothing parseable for this view
        proto, src, dst = (
            data[off + 9],
            ip4(data[off + 12 : off + 16]),
            ip4(data[off + 16 : off + 20]),
        )
        l4 = off + ihl
        end = min(len(data), off + total) if total else len(data)
    elif etype == 0x86DD and len(data) >= off + 40:
        proto, src, dst = (
            data[off + 6],
            ip6(data[off + 8 : off + 24]),
            ip6(data[off + 24 : off + 40]),
        )
        l4 = off + 40
        end = min(len(data), l4 + struct.unpack(">H", data[off + 4 : off + 6])[0])
    else:
        return None
    if proto == 6 and end >= l4 + 20:
        sport, dport, seq = struct.unpack(">HHI", data[l4 : l4 + 8])
        doff = (data[l4 + 12] >> 4) * 4
        flags = data[l4 + 13]
        return "tcp", src, sport, dst, dport, flags, seq, data[l4 + doff : end]
    if proto == 17 and end >= l4 + 8:
        sport, dport = struct.unpack(">HH", data[l4 : l4 + 4])
        return "udp", src, sport, dst, dport, 0, 0, data[l4 + 8 : end]
    if proto in (1, 58):
        return "icmp", src, 0, dst, 0, 0, 0, b""
    return None


# --- DNS -------------------------------------------------------------------------------

QTYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}


def dns_name(msg: bytes, pos: int, depth: int = 0):
    labels = []
    jumped_to = None
    for _ in range(128):
        if pos >= len(msg):
            return None, pos
        n = msg[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0 == 0xC0:
            if pos + 1 >= len(msg) or depth > 8:
                return None, pos
            target = ((n & 0x3F) << 8) | msg[pos + 1]
            rest, _ = dns_name(msg, target, depth + 1)
            if rest is None:
                return None, pos
            labels.append(rest)
            pos += 2
            jumped_to = pos
            break
        part = msg[pos + 1 : pos + 1 + n]
        if len(part) < n:
            return None, pos
        labels.append(re.sub(r"[^A-Za-z0-9_*-]", "?", part.decode("latin-1")))
        pos += 1 + n
    name = ".".join(x for x in labels if x)
    return name[:253], (jumped_to if jumped_to is not None else pos)


def parse_dns(payload: bytes):
    if len(payload) < 12:
        return None
    tid, flags, qd, an = struct.unpack(">HHHH", payload[:8])
    if qd != 1:
        return None
    qname, pos = dns_name(payload, 12)
    if qname is None or pos + 4 > len(payload):
        return None
    qtype = struct.unpack(">H", payload[pos : pos + 2])[0]
    pos += 4
    answers = []
    for _ in range(min(an, 32)):
        name, pos = dns_name(payload, pos)
        if name is None or pos + 10 > len(payload):
            break
        rtype, _cls, ttl, rdlen = struct.unpack(">HHIH", payload[pos : pos + 10])
        pos += 10
        rdata = payload[pos : pos + rdlen]
        value = ""
        if rtype == 1 and rdlen == 4:
            value = ip4(rdata)
        elif rtype == 28 and rdlen == 16:
            value = ip6(rdata)
        elif rtype in (5, 2, 12):
            value = dns_name(payload, pos)[0] or ""
        elif rtype == 16 and rdata:
            value = clean(rdata[1 : 1 + rdata[0]].decode("latin-1"), 255)
        if value:
            answers.append({"type": QTYPES.get(rtype, str(rtype)), "value": value, "ttl": ttl})
        pos += rdlen
    return {
        "tid": tid,
        "response": bool(flags & 0x8000),
        "rcode": flags & 0x000F,
        "qname": qname,
        "qtype": QTYPES.get(qtype, str(qtype)),
        "answers": answers,
    }


# --- TLS -------------------------------------------------------------------------------


def tls_sni(data: bytes) -> str:
    """The server name of a TLS ClientHello at the start of `data`, or ""."""
    try:
        if len(data) < 6 or data[0] != 0x16 or data[5] != 0x01:
            return ""
        pos = 5 + 4 + 2 + 32
        sid = data[pos]
        pos += 1 + sid
        cs = struct.unpack(">H", data[pos : pos + 2])[0]
        pos += 2 + cs
        cm = data[pos]
        pos += 1 + cm
        ext_end = pos + 2 + struct.unpack(">H", data[pos : pos + 2])[0]
        pos += 2
        while pos + 4 <= min(ext_end, len(data)):
            etype, elen = struct.unpack(">HH", data[pos : pos + 4])
            if etype == 0:
                name_len = struct.unpack(">H", data[pos + 7 : pos + 9])[0]
                return clean(data[pos + 9 : pos + 9 + name_len].decode("latin-1"), 253)
            pos += 4 + elen
    except (IndexError, struct.error):
        return ""
    return ""


# --- TCP streams and HTTP --------------------------------------------------------------


class Stream:
    """One direction of a TCP connection, in order, up to `cap` bytes kept."""

    def __init__(self, cap: int, keep_segments: bool):
        self.cap = cap
        self.next = None
        self.data = bytearray()
        self.total = 0
        self.pending: dict[int, tuple[float, bytes]] = {}
        self.segments: list[tuple[float, int, int]] = [] if keep_segments else None
        self.truncated = False

    def syn(self, seq: int) -> None:
        self.next = (seq + 1) & 0xFFFFFFFF

    def add(self, t: float, seq: int, payload: bytes) -> bool:
        """True when new in-order bytes arrived."""
        if not payload:
            return False
        if self.next is None:
            self.next = seq
        grew = False
        delta = (seq - self.next) & 0xFFFFFFFF
        if delta >= 0x80000000:  # older than expected: a retransmission, maybe overlapping
            skip = (self.next - seq) & 0xFFFFFFFF
            if skip >= len(payload):
                return False
            payload, seq = payload[skip:], self.next
            delta = 0
        if delta == 0:
            self._append(t, payload)
            grew = True
            while self.next in self.pending:
                pt, pdata = self.pending.pop(self.next)
                self._append(pt, pdata)
        elif len(self.pending) < MAX_PENDING_SEGMENTS:
            self.pending.setdefault(seq, (t, payload))
        return grew

    def _append(self, t: float, payload: bytes) -> None:
        self.next = (self.next + len(payload)) & 0xFFFFFFFF
        offset = self.total
        self.total += len(payload)
        room = self.cap - len(self.data)
        if room > 0:
            self.data += payload[:room]
            if self.segments is not None:
                self.segments.append((t, offset, min(len(payload), room)))
        if len(payload) > max(room, 0):
            self.truncated = True


def header_value(headers: list, name: str) -> str:
    name = name.lower()
    for k, v in headers:
        if k.lower() == name:
            return v
    return ""


def parse_head(buf: bytearray, start: int):
    """(first line, headers, body start) of an HTTP head at `start`, or None
    while incomplete, or False when it is not HTTP."""
    end = buf.find(b"\r\n\r\n", start, start + MAX_HEADER_BYTES)
    if end < 0:
        if len(buf) - start > MAX_HEADER_BYTES:
            return False
        return None
    lines = bytes(buf[start:end]).split(b"\r\n")
    headers = []
    for line in lines[1 : MAX_HEADERS + 1]:
        k, sep, v = line.partition(b":")
        if not sep:
            continue
        headers.append(
            [clean(k.decode("latin-1").strip(), 256), clean(v.decode("latin-1").strip(), 8192)]
        )
    return lines[0], headers, end + 4


def body_extent(buf: bytearray, start: int, headers: list, closed: bool, no_body: bool):
    """(body length on the wire, complete) from Content-Length / chunked /
    connection close."""
    if no_body:
        return 0, True
    if "chunked" in header_value(headers, "transfer-encoding").lower():
        pos = start
        while True:
            line_end = buf.find(b"\r\n", pos, pos + 64)
            if line_end < 0:
                return len(buf) - start, closed
            try:
                size = int(bytes(buf[pos:line_end]).split(b";")[0].strip() or b"0", 16)
            except ValueError:
                return len(buf) - start, True
            pos = line_end + 2 + size + 2
            if size == 0:
                # trailers end with an empty line; assume none
                return min(pos, len(buf)) - start, pos <= len(buf) or closed
            if pos > len(buf):
                return len(buf) - start, closed
    length = header_value(headers, "content-length")
    if length.isdigit():
        n = int(length)
        have = len(buf) - start
        return min(n, have), have >= n or closed
    return len(buf) - start, closed


class Http:
    """HTTP/1.x exchanges of one connection, request and response in order."""

    def __init__(self):
        self.req_pos = 0
        self.resp_pos = 0
        self.waiting: list[dict] = []  # requests without a response yet
        self.count = 0
        self.dead = False

    def requests(self, flow, stream: Stream, t: float, closed: bool):
        out = []
        while not self.dead and self.req_pos < len(stream.data):
            head = parse_head(stream.data, self.req_pos)
            if head is False:
                self.dead = True
                break
            if head is None:
                break
            first, headers, body_start = head
            m = REQUEST_LINE.match(first)
            if not m:
                self.dead = True
                break
            method = m.group(1).decode()
            blen, complete = body_extent(
                stream.data,
                body_start,
                headers,
                closed,
                method in ("GET", "HEAD", "OPTIONS", "DELETE")
                and not header_value(headers, "content-length")
                and "chunked" not in header_value(headers, "transfer-encoding").lower(),
            )
            if not complete:
                break
            self.count += 1
            target = clean(m.group(2).decode("latin-1"), 8192)
            host = header_value(headers, "host") or flow.server[0]
            url = (
                target
                if target.startswith(("http://", "https://"))
                else f"http://{host}{target if target.startswith('/') else '/' + target}"
            )
            body = bytes(stream.data[body_start : body_start + blen])
            ev = {
                "k": "http",
                "id": f"{flow.id}#{self.count}",
                "conn": flow.id,
                "t": round(t, 3),
                "source": "pcap",
                "method": method,
                "url": url,
                "host": clean(host, 253),
                "path": target,
                "version": m.group(3).decode(),
                "req_headers": headers,
                "req_head_offset": self.req_pos,
                "req_body_offset": body_start,
                "req_body_len": blen,
                "req_body_preview": b64(body[:PREVIEW]),
                "req_body_size": blen,
                "client": f"{flow.client[0]}:{flow.client[1]}",
                "server": f"{flow.server[0]}:{flow.server[1]}",
                "status": 0,
                "sni": flow.sni,
            }
            self.req_pos = body_start + blen
            self.waiting.append(ev)
            out.append(ev)
        return out

    def responses(self, stream: Stream, t: float, closed: bool):
        out = []
        while self.waiting and self.resp_pos < len(stream.data):
            head = parse_head(stream.data, self.resp_pos)
            if not head:
                break
            first, headers, body_start = head
            m = STATUS_LINE.match(first)
            if not m:
                self.waiting.clear()
                break
            status = int(m.group(2))
            req = self.waiting[0]
            no_body = req["method"] == "HEAD" or status in (204, 304) or 100 <= status < 200
            blen, complete = body_extent(stream.data, body_start, headers, closed, no_body)
            if not complete:
                break
            if 100 <= status < 200:
                self.resp_pos = body_start
                continue
            self.waiting.pop(0)
            body = bytes(stream.data[body_start : body_start + blen])
            out.append(
                {
                    "k": "http_response",
                    "id": req["id"],
                    "conn": req["conn"],
                    "t": round(t, 3),
                    "status": status,
                    "reason": clean((m.group(3) or b"").decode("latin-1"), 256),
                    "resp_headers": headers,
                    "resp_head_offset": self.resp_pos,
                    "resp_body_offset": body_start,
                    "resp_body_len": blen,
                    "resp_body_preview": b64(body[:PREVIEW]),
                    "resp_body_size": blen,
                    "content_type": clean(header_value(headers, "content-type"), 256),
                    "content_encoding": clean(header_value(headers, "content-encoding"), 64),
                    "truncated": stream.truncated,
                }
            )
            self.resp_pos = body_start + blen
        return out


class Flow:
    __slots__ = (
        "id",
        "proto",
        "client",
        "server",
        "first",
        "last",
        "pkts",
        "bytes",
        "sni",
        "state",
        "c2s",
        "s2c",
        "http",
        "updated",
        "dirty",
        "keep",
        "cc",
    )

    def __init__(self, fid, proto, client, server, t, cap, keep_segments, keep):
        self.id, self.proto, self.client, self.server = fid, proto, client, server
        self.first = self.last = t
        self.pkts = [0, 0]
        self.bytes = [0, 0]
        self.sni = ""
        self.state = "open"
        self.keep = keep
        self.c2s = Stream(cap, keep_segments) if proto == "tcp" and keep else None
        self.s2c = Stream(cap, keep_segments) if proto == "tcp" and keep else None
        self.http = Http() if proto == "tcp" and keep else None
        self.updated = 0.0
        self.dirty = False
        self.cc = ""

    def summary(self) -> dict:
        return {
            "conn": self.id,
            "proto": self.proto,
            "client": f"{self.client[0]}:{self.client[1]}",
            "server": f"{self.server[0]}:{self.server[1]}",
            "server_ip": self.server[0],
            "server_port": self.server[1],
            "first": round(self.first, 3),
            "last": round(self.last, 3),
            "pkts_out": self.pkts[0],
            "pkts_in": self.pkts[1],
            "bytes_out": self.bytes[0],
            "bytes_in": self.bytes[1],
            "sni": self.sni,
            "state": self.state,
            "cc": self.cc,
        }


class Net:
    """Connections, DNS and HTTP from a stream of packets."""

    def __init__(
        self,
        guest_net: str = "",
        cap: int = FEED_STREAM_CAP,
        keep_segments: bool = False,
        only: str = "",
        keep_limit: int | None = None,
    ):
        self.guest_net = guest_net
        self.cap = cap
        self.keep_segments = keep_segments
        self.only = only
        # #4338 add. 2: the recorded streams keep the bytes of at most this many
        # TCP connections (the first ones); later ones are counted, not kept.
        self.keep_limit = keep_limit
        self.kept = 0
        self.flows: OrderedDict = OrderedDict()
        self.index: dict = {}
        self.dropped_flows = 0
        self.packets = 0
        self.geo = None  # #4338 add. 2: a geo_mmdb.Reader, when the host has the country database

    def is_guest(self, ip: str) -> bool:
        return bool(self.guest_net) and ip.startswith(self.guest_net)

    def flow_for(self, proto, src, sport, dst, dport, flags, t):
        key = (proto, src, sport, dst, dport)
        rkey = (proto, dst, dport, src, sport)
        if key in self.index:
            return self.index[key], 0
        if rkey in self.index:
            return self.index[rkey], 1
        if len(self.flows) >= MAX_FLOWS:
            self.dropped_flows += 1
            return None, 0
        # Who opened it: the SYN's sender; else the guest; else the sender.
        if proto == "tcp" and flags & 0x12 == 0x12:
            client, server = (dst, dport), (src, sport)
        elif proto == "tcp" and flags & 0x02:
            client, server = (src, sport), (dst, dport)
        elif self.is_guest(dst) and not self.is_guest(src):
            client, server = (dst, dport), (src, sport)
        else:
            client, server = (src, sport), (dst, dport)
        fid = conn_id(proto, client, server, t)
        keep = not self.only or fid == self.only
        if keep and proto == "tcp" and self.keep_limit is not None:
            keep = self.kept < self.keep_limit
            self.kept += keep
        flow = Flow(fid, proto, client, server, t, self.cap, self.keep_segments, keep)
        if self.geo is not None and not self.is_guest(server[0]):
            flow.cc = self.geo.country(server[0])
        self.flows[fid] = flow
        self.index[(proto, client[0], client[1], server[0], server[1])] = flow
        return flow, 0 if (src, sport) == client else 1

    def packet(self, t: float, linktype: int, data: bytes) -> list[dict]:
        d = decode(linktype, data)
        if not d:
            return []
        self.packets += 1
        proto, src, sport, dst, dport, flags, seq, payload = d
        flow, direction = self.flow_for(proto, src, sport, dst, dport, flags, t)
        if flow is None:
            return []
        events = []
        new = flow.pkts == [0, 0]
        flow.last = t
        flow.pkts[direction] += 1
        flow.bytes[direction] += len(payload)
        flow.dirty = True
        if new and not self.only:
            events.append({"k": "conn", "t": round(t, 3), **flow.summary()})
        if proto == "udp" and 53 in (sport, dport) and payload:
            dns = parse_dns(payload)
            if dns and not self.only:
                events.append(
                    {
                        "k": "dns",
                        "t": round(t, 3),
                        "conn": flow.id,
                        "client": f"{flow.client[0]}",
                        "server": flow.server[0],
                        **dns,
                    }
                )
        if proto == "tcp" and flow.keep:
            stream = flow.c2s if direction == 0 else flow.s2c
            if flags & 0x02:
                stream.syn(seq)
            grew = stream.add(t, seq, payload)
            closing = bool(flags & 0x05)
            if closing:
                flow.state = "reset" if flags & 0x04 else "closed"
            if grew and direction == 0 and not flow.sni and stream.total <= len(payload) + 16:
                flow.sni = tls_sni(bytes(stream.data[:4096]))
            if not self.only and (grew or closing):
                if direction == 0 or closing:
                    events += flow.http.requests(flow, flow.c2s, t, closing)
                events += flow.http.responses(flow.s2c, t, closing)
            if closing:
                flow.dirty = True
                flow.updated = 0.0
        if not self.only and flow.dirty and t - flow.updated >= CONN_UPDATE_EVERY:
            flow.updated, flow.dirty = t, False
            events.append({"k": "conn_update", "t": round(t, 3), **flow.summary()})
        return events

    def flush(self, now_pcap: float) -> list[dict]:
        out = []
        for flow in self.flows.values():
            if flow.dirty and now_pcap - flow.updated >= CONN_UPDATE_EVERY:
                flow.updated, flow.dirty = now_pcap, False
                out.append({"k": "conn_update", "t": round(flow.last, 3), **flow.summary()})
        return out


def stream_dump(
    pcap: Path,
    conn: str,
    guest_net: str = "",
    cap: int = DUMP_STREAM_CAP,
    max_packets: int = 2_000_000,
) -> dict:
    """One connection's data, both directions, as the messages each side sent
    in turn (consecutive segments of one side joined). Reads the capture from
    the start, keeping only that connection's bytes."""
    if not re.fullmatch(r"(tcp|udp)-[0-9a-f]{14}", conn or ""):
        return {"error": "bad connection id"}
    follower = PcapFollower(pcap)
    net = Net(guest_net, cap=cap, keep_segments=True, only=conn)
    udp: list = []
    count = 0
    while count < max_packets:
        batch = list(follower.packets(20000))
        if not batch:
            break
        for t, data in batch:
            count += 1
            net.packet(t, follower.linktype, data)
            flow = net.flows.get(conn)
            if flow is not None and flow.proto == "udp" and len(udp) < 2000:
                d = decode(follower.linktype, data)
                if (
                    d
                    and d[0] == "udp"
                    and conn_id("udp", flow.client, flow.server, flow.first) == conn
                ):
                    direction = "out" if (d[1], d[2]) == flow.client else "in"
                    if {(d[1], d[2]), (d[3], d[4])} == {flow.client, flow.server}:
                        udp.append(
                            {
                                "dir": direction,
                                "t": round(t, 3),
                                "data": b64(d[7][:65536]),
                                "size": len(d[7]),
                            }
                        )
    follower.close()
    flow = net.flows.get(conn)
    if flow is None:
        return {"error": "no such connection in this run's capture"}
    if flow.proto == "udp":
        return {"conn": conn, **flow.summary(), "messages": udp, "truncated": len(udp) >= 2000}
    return tcp_stream(flow, cap)


def tcp_stream(flow, cap: int) -> dict:
    """A kept TCP connection as the messages each side sent in turn."""
    marks = [("out", t, off, n) for t, off, n in flow.c2s.segments] + [
        ("in", t, off, n) for t, off, n in flow.s2c.segments
    ]
    marks.sort(key=lambda m: m[1])
    messages: list = []
    for direction, t, off, n in marks:
        if messages and messages[-1]["dir"] == direction and messages[-1]["_end"] == off:
            messages[-1]["_end"] += n
            continue
        messages.append({"dir": direction, "t": round(t, 3), "offset": off, "_end": off + n})
    for msg in messages:
        src = flow.c2s.data if msg["dir"] == "out" else flow.s2c.data
        raw = bytes(src[msg["offset"] : msg.pop("_end")])
        msg["size"] = len(raw)
        msg["data"] = b64(raw)
    return {
        "conn": flow.id,
        **flow.summary(),
        "messages": messages,
        "bytes_kept_out": len(flow.c2s.data),
        "bytes_kept_in": len(flow.s2c.data),
        "truncated": flow.c2s.truncated or flow.s2c.truncated,
        "cap": cap,
    }


# --- line sources ----------------------------------------------------------------------


class LineFollower:
    """Complete lines appended to a file, read in bounded chunks."""

    def __init__(self, path: Path):
        self.path = path
        self.pos = 0
        self.rest = b""
        self.skipped = 0

    def lines(self, max_bytes: int = READ_CHUNK):
        try:
            if self.path.is_symlink() or not self.path.is_file():
                return []
            with self.path.open("rb") as handle:
                handle.seek(self.pos)
                data = handle.read(max_bytes)
        except OSError:
            return []
        if not data:
            return []
        self.pos += len(data)
        data = self.rest + data
        parts = data.split(b"\n")
        self.rest = parts.pop()
        if len(self.rest) > MAX_LINE:
            self.rest = b""
            self.skipped += 1
        out = []
        for line in parts:
            if len(line) > MAX_LINE:
                self.skipped += 1
                continue
            out.append(line)
        return out


def mitm_events(line: bytes, n: int):
    try:
        flow = json.loads(line)
    except ValueError:
        return None
    if not isinstance(flow, dict):
        return None
    if flow.get("kind") != "http":
        if str(flow.get("kind", "")).startswith("tls_failed"):
            return {
                "k": "tls_failure",
                "t": flow.get("ts_start"),
                "sni": clean(flow.get("sni", ""), 253),
                "client": clean(flow.get("client", ""), 64),
                "side": clean(flow.get("kind", ""), 32),
                "error": clean(flow.get("error", ""), 512),
            }
        return None

    def body(b):
        b = b if isinstance(b, dict) else {}
        preview = b.get("preview_b64", "")
        return {
            "size": int(b.get("size") or 0),
            "decoded_size": int(b.get("decoded_size") or 0),
            "sha256": clean(b.get("sha256", ""), 64),
            "preview": preview if isinstance(preview, str) and len(preview) <= 64 * 1024 else "",
            "truncated": bool(b.get("truncated")),
        }

    def headers(h):
        return [
            [clean(k, 256), clean(v, 8192)]
            for k, v in (h if isinstance(h, list) else [])[:MAX_HEADERS]
            if isinstance(k, str) and isinstance(v, str)
        ]

    req, resp = body(flow.get("request_body")), body(flow.get("response_body"))
    return {
        "k": "http",
        "id": f"mitm-{n}",
        "source": "mitm",
        "t": flow.get("ts_start"),
        "t_end": flow.get("ts_end"),
        "method": clean(flow.get("method", ""), 16),
        "url": clean(flow.get("url", ""), 8192),
        "host": clean(flow.get("host", ""), 253),
        "path": clean(flow.get("path", ""), 8192),
        "version": clean(flow.get("http_version", ""), 16),
        "scheme": clean(flow.get("scheme", ""), 8),
        "client": clean(flow.get("client", ""), 64),
        "server": clean(flow.get("server_addr", ""), 64),
        "sni": clean(flow.get("sni", ""), 253),
        "tls_version": clean(flow.get("tls_version", ""), 32),
        "status": int(flow.get("status") or 0),
        "reason": clean(flow.get("reason", ""), 256),
        "content_type": clean(flow.get("content_type", ""), 256),
        "req_headers": headers(flow.get("request_headers")),
        "resp_headers": headers(flow.get("response_headers")),
        "req_body": req,
        "resp_body": resp,
        "req_body_preview": req["preview"],
        "resp_body_preview": resp["preview"],
        "req_body_size": req["size"],
        "resp_body_size": resp["size"],
        "error": clean(flow.get("error", ""), 512),
    }


SEVERITY = {1: "high", 2: "medium", 3: "low", 4: "info"}
# #4369: the alert's whole EVE record rides along for the Threats tab's detail view;
# above this size its packet and body fields are dropped (and named in `_dropped`).
EVE_RAW_MAX = 96 * 1024
EVE_BULK = (
    ("packet",),
    ("payload",),
    ("payload_printable",),
    ("http", "http_response_body"),
    ("http", "http_response_body_printable"),
    ("http", "http_request_body"),
    ("http", "http_request_body_printable"),
)


def eve_raw(ev: dict, size: int) -> dict:
    if size <= EVE_RAW_MAX:
        return ev
    dropped = []
    for path in EVE_BULK:
        node = ev
        for part in path[:-1]:
            node = node.get(part) if isinstance(node, dict) else None
        if isinstance(node, dict) and path[-1] in node:
            del node[path[-1]]
            dropped.append(".".join(path))
    ev["_dropped"] = dropped
    return ev


def eve_event(line: bytes):
    try:
        ev = json.loads(line)
    except ValueError:
        return None
    if (
        not isinstance(ev, dict)
        or ev.get("event_type") != "alert"
        or not isinstance(ev.get("alert"), dict)
    ):
        return None
    alert = ev["alert"]
    sev = alert.get("severity") if isinstance(alert.get("severity"), int) else 3
    return {
        "k": "alert",
        "t": clean(ev.get("timestamp", ""), 40),
        "src": f"{clean(ev.get('src_ip', ''), 64)}:{ev.get('src_port', '')}",
        "dst": f"{clean(ev.get('dest_ip', ''), 64)}:{ev.get('dest_port', '')}",
        "proto": clean(ev.get("proto", ""), 16),
        "sid": alert.get("signature_id"),
        "signature": clean(alert.get("signature", ""), 512),
        "category": clean(alert.get("category", ""), 256),
        "severity": sev,
        "level": SEVERITY.get(sev, "low"),
        "action": clean(alert.get("action", ""), 16),
        "app_proto": clean(ev.get("app_proto", ""), 32),
        "raw": eve_raw(ev, len(line)),
    }


GUEST_KINDS = {"proc", "proc_exit", "file", "note", "control"}


def guest_event(line: bytes):
    """One framed guest monitor line ("APIARY1 <crc32> <base64 json>"),
    checked and reduced to known fields; anything else is None."""
    at = line.find(b"APIARY1 ")
    if at < 0:
        return None
    m = GUEST_LINE.match(line[at:].strip())
    if not m:
        return None
    try:
        raw = base64.b64decode(m.group(2), validate=True)
    except (binascii.Error, ValueError):
        return None
    if f"{zlib.crc32(raw) & 0xFFFFFFFF:08x}" != m.group(1).decode():
        return None
    try:
        ev = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(ev, dict) or ev.get("k") not in GUEST_KINDS:
        return None
    out = {
        "k": ev["k"],
        "source": "guest",
        "t": ev.get("t") if isinstance(ev.get("t"), (int, float)) else None,
    }
    for key in ("pid", "ppid", "uid", "size", "fd"):
        if isinstance(ev.get(key), int):
            out[key] = ev[key]
    for key, limit in (
        ("name", 256),
        ("cmd", 4096),
        ("path", 4096),
        ("op", 32),
        ("msg", 1024),
        ("sha256", 64),
        ("exe", 4096),
        ("cwd", 1024),
        ("user", 64),
        ("magic", 128),
        ("state", 32),
    ):
        if isinstance(ev.get(key), str):
            out[key] = clean(ev[key], limit)
    return out


# --- stats -----------------------------------------------------------------------------


def domstats(domain: str) -> dict:
    try:
        out = subprocess.run(
            [
                VIRSH,
                "-c",
                LIBVIRT_URI,
                "domstats",
                domain,
                "--cpu-total",
                "--balloon",
                "--vcpu",
                "--state",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout
    except (subprocess.TimeoutExpired, OSError):
        return {}
    values = {}
    for line in out.splitlines():
        k, sep, v = line.strip().partition("=")
        if sep:
            values[k] = v
    return values


def proc_tree_stats(spec: str) -> dict:
    """#4568: the CPU time and resident memory of a host process and every
    process under it, in domstats' keys, for a guest that is not a libvirt
    domain (the Android emulator). `spec` is "<pid>" or "<pid>:<vcpus>"."""
    pid_text, _, vcpus = spec.partition(":")
    if not pid_text.isdigit():
        return {}
    root = int(pid_text)
    tick = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    page_kib = (os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096) // 1024
    stats: dict[int, tuple[int, int, int]] = {}  # pid -> (ppid, cpu ticks, rss pages)
    try:
        entries = os.listdir("/proc")
    except OSError:
        return {}
    for name in entries:
        if not name.isdigit():
            continue
        try:
            raw = Path(f"/proc/{name}/stat").read_text()
        except OSError:
            continue
        # The command name is in parentheses and may hold spaces; the fields after it are fixed.
        fields = raw[raw.rfind(")") + 2 :].split()
        try:
            stats[int(name)] = (int(fields[1]), int(fields[11]) + int(fields[12]), int(fields[21]))
        except (IndexError, ValueError):
            continue
    if root not in stats:
        return {}
    children: dict[int, list[int]] = {}
    for pid, (ppid, _, _) in stats.items():
        children.setdefault(ppid, []).append(pid)
    todo, seen = [root], set()
    cpu = rss = 0
    while todo and len(seen) < 4096:
        pid = todo.pop()
        if pid in seen:
            continue
        seen.add(pid)
        _, ticks, pages = stats[pid]
        cpu += ticks
        rss += pages
        todo += children.get(pid, [])
    return {
        "cpu.time": str(cpu * 1_000_000_000 // max(1, tick)),
        "vcpu.current": vcpus if vcpus.isdigit() else "1",
        "balloon.rss": str(rss * page_kib),
    }


class Stats:
    def __init__(self, domain: str, reader=domstats):
        self.domain = domain
        self.reader = reader
        self.prev = None

    def sample(self, now: float):
        v = self.reader(self.domain)
        if not v:
            return None
        try:
            cpu = int(v.get("cpu.time", "0"))
            vcpus = max(1, int(v.get("vcpu.current", "1")))
        except ValueError:
            return None
        pct = None
        if self.prev:
            dt = now - self.prev[0]
            if dt > 0:
                pct = round(
                    max(0.0, min(100.0, (cpu - self.prev[1]) / (dt * 1e9 * vcpus) * 100)), 1
                )
        self.prev = (now, cpu)
        ev = {"k": "stats", "t": round(now, 3), "cpu_pct": pct, "vcpus": vcpus}
        for key, name in (
            ("balloon.rss", "rss_kib"),
            ("balloon.current", "mem_kib"),
            ("balloon.maximum", "mem_max_kib"),
            ("balloon.available", "guest_total_kib"),
            ("balloon.unused", "guest_free_kib"),
        ):
            if v.get(key, "").isdigit():
                ev[name] = int(v[key])
        return ev


# --- the feed --------------------------------------------------------------------------

_GEO: list = []


def _geo():
    """The host's country database (geo_mmdb), opened once per process; None without it."""
    if not _GEO:
        try:
            import geo_mmdb

            _GEO.append(geo_mmdb.open_default())
        except ImportError:
            _GEO.append(None)
    return _GEO[0]


def _cape_module():
    """cape_monitor.py beside this file (#4370); None without it."""
    try:
        import cape_monitor

        return cape_monitor
    except ImportError:
        return None


def _telemetry_module():
    """guest_telemetry.py beside this file (#4370); None without it."""
    try:
        import guest_telemetry

        return guest_telemetry
    except ImportError:
        return None


def sources_of(state: dict) -> dict:
    """What this run can show live and, where it cannot, why."""
    route = state.get("route", "")
    feeds = state.get("feeds") or {}
    reasons = ROUTE_REASONS.get(route, {})

    def entry(available: bool, why: str = "", note: str = ""):
        return {"live": available, "reason": "" if available else why, "note": note}

    network = bool(feeds.get("pcap"))
    cape = bool(feeds.get("cape_logs"))
    return {
        "network": entry(
            network,
            reasons.get("network", "This run has no live capture on the sandbox host."),
            "Plaintext HTTP is reassembled from the capture; HTTPS bodies need the mitm mode or TLS interception."
            if network and not feeds.get("mitm")
            else "",
        ),
        "http_decrypted": entry(
            bool(feeds.get("mitm")),
            "HTTPS is not decrypted in this run (choose the mitm network mode or TLS interception).",
        ),
        "threats": entry(
            bool(feeds.get("eve")),
            "No Suricata pass reads this run's capture, so there are no live alerts.",
            "Suricata reads the guest's capture as it is written; alerts appear once its rules are loaded (about half a minute after the run starts, packets from before are not lost). The report has the complete pass."
            if feeds.get("eve")
            else "",
        ),
        "processes": entry(
            bool(feeds.get("console") or feeds.get("telemetry") or cape),
            reasons.get("processes", "This run has no live guest monitor."),
            "From the guest's Sysmon log over its one-way serial line, as each event is written; the end-of-run Sysmon export is the full record."
            if feeds.get("telemetry")
            else CAPE_NOTES["processes"]
            if cape
            else "",
        ),
        "files": entry(
            bool(feeds.get("console") or feeds.get("telemetry") or cape or feeds.get("cape_files")),
            reasons.get("files", "This run has no live guest monitor."),
            CAPE_NOTES["files"] if cape or feeds.get("cape_files") else "",
        ),
        "registry": entry(
            bool(feeds.get("telemetry") or cape),
            reasons.get("registry", "Only the Windows guests report registry changes."),
            CAPE_NOTES["registry"] if cape else "",
        ),
        "guest_network": entry(
            bool(feeds.get("telemetry") or cape),
            reasons.get(
                "guest_network",
                "Only the Windows guests name the process behind a connection or DNS query.",
            ),
            "Sysmon's network connections and DNS queries, each with the process that made it."
            if feeds.get("telemetry")
            else CAPE_NOTES["guest_network"]
            if cape
            else "",
        ),
        "stats": entry(
            bool(feeds.get("stats_domain") or feeds.get("stats_log")),
            "No domain statistics for this run.",
        ),
        "actions": entry(bool(feeds.get("actions")), "This run keeps no action log."),
        "browser": entry(
            network and bool(feeds.get("browser_dir")),
            "Not a browser run, or no live capture.",
            "Pages come from the live HTTP feed; the browser's own network log is read when the run ends."
            if feeds.get("browser_dir")
            else "",
        ),
    }


class Feed:
    """All live sources of one run, polled in turn. `emit(event)` writes one
    event and may block (that is the backpressure)."""

    def __init__(self, state: dict, control_reader=None, stats_reader=domstats):
        self.state = state
        feeds = state.get("feeds") or {}
        self.pcap = PcapFollower(Path(feeds["pcap"])) if feeds.get("pcap") else None
        self.net = Net(feeds.get("guest_net", ""))
        self.net.geo = _geo()
        self.mitm = LineFollower(Path(feeds["mitm"])) if feeds.get("mitm") else None
        self.eve = LineFollower(Path(feeds["eve"])) if feeds.get("eve") else None
        self.console = LineFollower(Path(feeds["console"])) if feeds.get("console") else None
        self.telemetry = LineFollower(Path(feeds["telemetry"])) if feeds.get("telemetry") else None
        self.tlm = _telemetry_module() if self.telemetry else None
        self.actions = LineFollower(Path(feeds["actions"])) if feeds.get("actions") else None
        # #4370: a running CAPE task's monitor logs and uploaded-files list.
        cape_mod = _cape_module() if (feeds.get("cape_logs") or feeds.get("cape_files")) else None
        self.cape = (
            cape_mod.CapeMonitor(
                Path(feeds["cape_logs"]) if feeds.get("cape_logs") else None,
                Path(feeds["cape_files"]) if feeds.get("cape_files") else None,
            )
            if cape_mod
            else None
        )
        self.stats = (
            Stats(feeds["stats_domain"], stats_reader) if feeds.get("stats_domain") else None
        )
        # #4338 add. 2: the samples the runner logged while the guest ran (stats_logger),
        # read back when the run is recorded for replay.
        self.stats_log = LineFollower(Path(feeds["stats_log"])) if feeds.get("stats_log") else None
        self.control_reader = control_reader
        self.last_control = None
        self.last_stats = 0.0
        self.last_flush = 0.0
        self.mitm_n = 0
        self.count = 0
        self.capped = False
        self.pcap_time = 0.0

    def hello(self) -> dict:
        control = self.state.get("control") or {}
        return {
            "k": "hello",
            "run": self.state.get("run_id"),
            "route": self.state.get("route"),
            "job": self.state.get("job"),
            "published_at": self.state.get("published_at"),
            "ends_by": self.state.get("ends_by"),
            "interactive": bool(self.state.get("interactive")),
            "control_mode": control.get("control_mode", ""),
            "guest_net": (self.state.get("feeds") or {}).get("guest_net", ""),
            "sources": sources_of(self.state),
        }

    def poll(self, now: float) -> list[dict]:
        """One round over every source; [] when nothing is new."""
        out: list[dict] = []
        if self.pcap:
            for t, data in self.pcap.packets(4000):
                self.pcap_time = t
                out += self.net.packet(t, self.pcap.linktype, data)
            if now - self.last_flush >= CONN_UPDATE_EVERY and self.pcap_time:
                self.last_flush = now
                out += self.net.flush(self.pcap_time + CONN_UPDATE_EVERY)
        if self.mitm:
            for line in self.mitm.lines():
                self.mitm_n += 1
                ev = mitm_events(line, self.mitm_n)
                if ev:
                    out.append(ev)
        if self.eve:
            out += [ev for ev in (eve_event(line) for line in self.eve.lines()) if ev]
        if self.console:
            out += [ev for ev in (guest_event(line) for line in self.console.lines()) if ev]
        if self.telemetry and self.tlm:
            out += [
                ev
                for ev in (self.tlm.from_feed_line(line) for line in self.telemetry.lines())
                if ev
            ]
        if self.cape:
            out += self.cape.poll(now)
        if self.actions:
            for line in self.actions.lines():
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if isinstance(entry, dict):
                    out.append(
                        {
                            "k": "action",
                            **{
                                k: entry[k]
                                for k in ("seq", "t", "actor", "action", "detail", "by")
                                if k in entry
                            },
                        }
                    )
        if self.stats_log:
            out += [ev for ev in (stats_line(line) for line in self.stats_log.lines()) if ev]
        if self.control_reader:
            control = self.control_reader()
            if control:
                view = {k: v for k, v in control.items() if k != "updated_at"}
                if view != self.last_control:
                    self.last_control = view
                    out.append({"k": "control", **view})
        if self.stats and now - self.last_stats >= STATS_EVERY:
            self.last_stats = now
            ev = self.stats.sample(now)
            if ev:
                out.append(ev)
        if self.count + len(out) > MAX_EVENTS:
            out = out[: max(0, MAX_EVENTS - self.count)]
            if not self.capped:
                self.capped = True
                out.append(
                    {
                        "k": "notice",
                        "level": "warning",
                        "msg": f"this live session reached {MAX_EVENTS} events; reopen it for a fresh session (the PCAP has everything)",
                    }
                )
        self.count += len(out)
        return out

    def close(self):
        if self.pcap:
            self.pcap.close()
        if self.cape:
            self.cape.close()


# --- recorded runs (#4338 addendum 2) ---------------------------------------------------
#
# When a run ends, the runner records what its live feed showed, so the same
# workspace page replays it beside the screen recording: one JSON object per
# line (the feed's own events, ordered by time), and every kept TCP
# connection's stream as its own file. Both are size-bounded and live beside
# the run's other artifacts.

RECORD_CAP = 48 * 1024 * 1024  # bytes of recorded feed per run
RECORD_STREAMS = 300  # TCP connections whose bytes are kept
RECORD_STREAM_CAP = 1024 * 1024  # per direction per connection
RECORD_STREAMS_TOTAL = 64 * 1024 * 1024  # all stream files of one run together
STATS_NUMBERS = (
    "cpu_pct",
    "vcpus",
    "rss_kib",
    "mem_kib",
    "mem_max_kib",
    "guest_total_kib",
    "guest_free_kib",
)


def stats_line(line: bytes):
    """One line of the runner's stats log, reduced to known numeric fields."""
    try:
        ev = json.loads(line)
    except ValueError:
        return None
    if not isinstance(ev, dict) or not isinstance(ev.get("t"), (int, float)):
        return None
    out = {"k": "stats", "t": round(float(ev["t"]), 3)}
    for key in STATS_NUMBERS:
        if isinstance(ev.get(key), (int, float)) and not isinstance(ev.get(key), bool):
            out[key] = ev[key]
    return out


def stats_logger(
    domain: str, path: Path, stop, every: float = STATS_EVERY, reader=domstats
) -> None:
    """Samples the domain's CPU and memory into `path` until `stop` is set
    (a threading.Event); the run's recorded feed replays them. Bounded by the
    run's length (one short line every `every` seconds)."""
    stats = Stats(domain, reader)
    with path.open("a", encoding="utf-8") as handle:
        while not stop.is_set():
            ev = stats.sample(time.time())
            if ev:
                handle.write(json.dumps({k: v for k, v in ev.items() if k != "k"}) + "\n")
                handle.flush()
            stop.wait(every)


def _event_time(ev: dict) -> float:
    t = ev.get("t")
    if isinstance(t, (int, float)) and not isinstance(t, bool):
        return float(t)
    if isinstance(t, str) and t:
        try:
            from datetime import datetime

            return datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return 0.0
    return 0.0


RECORD_EXTRA_KINDS = ("proc", "proc_exit", "file", "reg", "gnet", "gdns", "gsys", "action", "note")


def record_feed(
    state: dict,
    out: Path,
    cap_bytes: int = RECORD_CAP,
    extra: list | None = None,
    extra_from: str = "the guest's Sysmon log",
) -> dict:
    """The run's feed, read to the end of every source the run kept, written to
    `out` (hello first, then events by time, then "end"). `extra` are events
    the runner derived after the run (the Windows guest's Sysmon processes and
    file writes, which have no live channel; the Linux guest's strace tree and
    the Android guest's process lists and logcat, #4568), merged in by time;
    `extra_from` names where they came from in the hello's notes. Never follows
    a symlink at `out`; stops at `cap_bytes` and says so in the last line."""
    feed = Feed(
        {
            **state,
            "feeds": {k: v for k, v in (state.get("feeds") or {}).items() if k != "stats_domain"},
        },
        control_reader=None,
        stats_reader=None,
    )
    events: list[dict] = []
    now = 0.0
    try:
        idle = 0
        while idle < 2:
            now += CONN_UPDATE_EVERY
            batch = feed.poll(now)
            events += batch
            idle = idle + 1 if not batch else 0
        if feed.pcap_time:
            events += feed.net.flush(feed.pcap_time + 10 * CONN_UPDATE_EVERY)
            for flow in feed.net.flows.values():
                events.append({"k": "conn_update", "t": round(flow.last, 3), **flow.summary()})
    finally:
        feed.close()
    sysmon = [
        e
        for e in (extra or [])[:MAX_EVENTS]
        if isinstance(e, dict) and e.get("k") in RECORD_EXTRA_KINDS
    ]
    live_guest = any(
        e.get("k") in ("proc", "file", "reg") and e.get("source") == "guest" for e in events
    )
    events += sysmon
    events.sort(key=_event_time)
    hello = feed.hello()
    hello["recorded"] = True
    # #4370: with the live channel, `extra` holds only what it missed (source "sysmon").
    gap = f" Events the live channel missed are added from {extra_from}, read when the run ended."
    source = extra_from[:1].upper() + extra_from[1:]
    if any(e["k"] == "proc" for e in sysmon) and not live_guest:
        hello["sources"]["processes"] = {
            "live": True,
            "reason": "",
            "note": f"From {extra_from}, read when the run ended and placed at the time each process started.",
        }
    elif sysmon and live_guest:
        hello["sources"]["processes"]["note"] = (
            hello["sources"]["processes"].get("note") or ""
        ) + gap
    if any(e["k"] == "file" for e in sysmon) and not live_guest:
        hello["sources"]["files"] = {
            "live": True,
            "reason": "",
            "note": f"From {extra_from}, read when the run ended.",
        }
    if any(e["k"] == "reg" for e in sysmon) and not live_guest:
        hello["sources"]["registry"] = {
            "live": True,
            "reason": "",
            "note": f"From {extra_from}, read when the run ended.",
        }
    if any(e["k"] == "gsys" for e in sysmon) and "system" not in hello["sources"]:
        hello["sources"]["system"] = {
            "live": True,
            "reason": "",
            "note": f"{source}, read when the run ended.",
        }
    if any(e["k"] == "action" for e in sysmon):
        hello["sources"]["actions"] = {"live": True, "reason": "", "note": ""}
    first = next((_event_time(e) for e in events if _event_time(e) > 0), 0.0)
    last = max((_event_time(e) for e in events), default=0.0)
    hello["first_event"], hello["last_event"] = round(first, 3), round(last, 3)
    written = kept = 0
    capped = False
    if out.is_symlink():
        raise OSError(f"{out} is a symlink")
    part = out.with_name(f".{out.name}.{os.getpid()}.part")
    with part.open("w", encoding="utf-8") as handle:
        for ev in [hello, *events]:
            line = json.dumps(ev, ensure_ascii=False, separators=(",", ":")) + "\n"
            if written + len(line) > cap_bytes - 512:
                capped = True
                break
            handle.write(line)
            written += len(line)
            kept += 1
        end = {
            "k": "end",
            "t": round(last, 3),
            "reason": "recorded run" + (f" (cut at {cap_bytes} bytes)" if capped else ""),
        }
        handle.write(json.dumps(end) + "\n")
    part.chmod(0o640)
    os.replace(part, out)
    return {
        "file": out.name,
        "events": kept - 1,
        "bytes": out.stat().st_size,
        "capped": capped,
        "first_event": hello["first_event"],
        "last_event": hello["last_event"],
    }


def dump_streams(
    pcap: Path,
    out_dir: Path,
    job: str,
    guest_net: str = "",
    max_conns: int = RECORD_STREAMS,
    per_dir_cap: int = RECORD_STREAM_CAP,
    total_cap: int = RECORD_STREAMS_TOTAL,
) -> dict:
    """Every kept TCP connection of the capture with data, as
    `<job>.stream-<conn>.jsonl` in `out_dir` (the stream viewer's format), in
    one pass over the capture. Bounded in connections, bytes per direction
    and bytes overall."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", job or ""):
        return {"files": 0, "error": "bad job name"}
    follower = PcapFollower(pcap)
    net = Net(guest_net, cap=per_dir_cap, keep_segments=True, keep_limit=max_conns)
    while True:
        batch = list(follower.packets(20000))
        if not batch:
            break
        for t, data in batch:
            net.packet(t, follower.linktype, data)
    follower.close()
    files = total = skipped = 0
    for flow in net.flows.values():
        if flow.proto != "tcp" or flow.c2s is None or not (flow.c2s.data or flow.s2c.data):
            continue
        text = json.dumps(tcp_stream(flow, per_dir_cap), separators=(",", ":"))
        if total + len(text) > total_cap:
            skipped += 1
            continue
        # Never ".json": the results importer takes every *.json for a run result.
        dest = out_dir / f"{job}.stream-{flow.id}.jsonl"
        if dest.is_symlink():
            continue
        dest.write_text(text, encoding="utf-8")
        dest.chmod(0o640)
        files += 1
        total += len(text)
    return {
        "files": files,
        "bytes": total,
        "skipped_over_cap": skipped,
        "connections_not_kept": max(0, net.kept - max_conns),
        "dropped_flows": net.dropped_flows,
    }


def main(argv=None) -> int:
    """`live_feed.py record --state STATE.json --out FEED.jsonl [--streams DIR --job JOB]
    [--extra EVENTS.jsonl --extra-from TEXT]`: records a finished run for replay (the
    Windows runner calls record_feed/dump_streams directly; the Linux one through
    linux_replay.py).
    `live_feed.py stats (--domain D | --pid PID[:VCPUS]) --out STATS.jsonl`: samples the
    guest's CPU and memory every 2 s until SIGTERM (#4568: every Linux-route run, the
    Android emulator's process tree included)."""
    import argparse
    import signal
    import threading

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("record")
    r.add_argument("--state", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--streams")
    r.add_argument("--job", default="")
    r.add_argument("--extra")
    r.add_argument("--extra-from", default="the guest's Sysmon log")
    st = sub.add_parser("stats")
    who = st.add_mutually_exclusive_group(required=True)
    who.add_argument("--domain")
    who.add_argument("--pid")
    st.add_argument("--out", required=True)
    st.add_argument("--every", type=float, default=STATS_EVERY)
    args = parser.parse_args(argv)
    if args.cmd == "stats":
        if args.domain and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", args.domain):
            parser.error("bad domain name")
        if args.pid and not re.fullmatch(r"\d{1,9}(:\d{1,3})?", args.pid):
            parser.error("bad pid")
        out = Path(args.out)
        if out.is_symlink():
            parser.error("the stats log is a symlink")
        stop = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        signal.signal(signal.SIGINT, lambda *_: stop.set())
        reader = domstats if args.domain else proc_tree_stats
        stats_logger(args.domain or args.pid, out, stop, max(0.5, args.every), reader)
        return 0
    state = json.loads(Path(args.state).read_text()[:1_000_000])
    extra = []
    if args.extra:
        with Path(args.extra).open(encoding="utf-8", errors="replace") as handle:
            for n, line in enumerate(handle):
                if n >= MAX_EVENTS:
                    break
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if isinstance(ev, dict):
                    extra.append(ev)
    print(json.dumps(record_feed(state, Path(args.out), extra=extra, extra_from=args.extra_from)))
    pcap = (state.get("feeds") or {}).get("pcap")
    if args.streams and pcap:
        print(
            json.dumps(
                dump_streams(
                    Path(pcap),
                    Path(args.streams),
                    args.job,
                    (state.get("feeds") or {}).get("guest_net", ""),
                )
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
