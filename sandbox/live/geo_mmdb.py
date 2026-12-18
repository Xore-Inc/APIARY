"""Country of an IP address from a MaxMind DB file (GeoLite2-Country), stdlib only.

#4338 addendum 2: the workspace's HTTP and connection rows and the web-page
analysis show the country an upstream address is hosted in. The sandbox host
already keeps the GeoLite2 databases for the analysis stack; this reads the
binary format (MaxMind DB spec 2.0) directly, so the host needs no extra
package. Lookups are local: no address leaves the host.

    reader = Reader(path)          # raises OSError/ValueError on a bad file
    reader.country("93.184.215.14")  -> "US" or ""
"""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path

DEFAULT_PATHS = (
    "/var/lib/apiary/geoip/GeoLite2-Country.mmdb",
    "/var/dockge/stacks/apiary/analysis/geoip/GeoLite2-Country.mmdb",
)
META_MARKER = b"\xab\xcd\xefMaxMind.com"
MAX_FILE = 256 * 1024 * 1024


class Reader:
    def __init__(self, path: str | Path):
        path = Path(path)
        if path.is_symlink() and not path.resolve().is_file():
            raise ValueError("bad database path")
        if path.stat().st_size > MAX_FILE:
            raise ValueError("database too large")
        self.buf = path.read_bytes()
        at = self.buf.rfind(META_MARKER, max(0, len(self.buf) - 128 * 1024))
        if at < 0:
            raise ValueError("not a MaxMind DB file")
        meta, _ = self._decode(at + len(META_MARKER), base=at + len(META_MARKER))
        if not isinstance(meta, dict):
            raise ValueError("bad metadata")
        self.node_count = int(meta["node_count"])
        self.record_size = int(meta["record_size"])
        self.ip_version = int(meta.get("ip_version", 6))
        if self.record_size not in (24, 28, 32):
            raise ValueError("unsupported record size")
        self.node_bytes = self.record_size * 2 // 8
        self.tree_size = self.node_bytes * self.node_count
        self.data_start = self.tree_size + 16
        self.ipv4_start = 0
        if self.ip_version == 6:
            node = 0
            for _ in range(96):
                if node >= self.node_count:
                    break
                node = self._record(node, 0)
            self.ipv4_start = node

    # --- search tree -------------------------------------------------------------

    def _record(self, node: int, bit: int) -> int:
        off = node * self.node_bytes
        b = self.buf
        if self.record_size == 24:
            o = off + bit * 3
            return (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]
        if self.record_size == 28:
            if bit == 0:
                return ((b[off + 3] & 0xF0) << 20) | (b[off] << 16) | (b[off + 1] << 8) | b[off + 2]
            return ((b[off + 3] & 0x0F) << 24) | (b[off + 4] << 16) | (b[off + 5] << 8) | b[off + 6]
        return struct.unpack_from(">I", b, off + bit * 4)[0]

    def lookup(self, ip: str):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version == 6 and self.ip_version == 4:
            return None
        packed = addr.packed
        node = self.ipv4_start if addr.version == 4 and self.ip_version == 6 else 0
        bits = len(packed) * 8
        for i in range(bits):
            if node >= self.node_count:
                break
            node = self._record(node, (packed[i >> 3] >> (7 - (i & 7))) & 1)
        if node <= self.node_count:
            return None
        offset = node - self.node_count - 16
        value, _ = self._decode(self.data_start + offset, base=self.data_start)
        return value

    def country(self, ip: str) -> str:
        try:
            value = self.lookup(ip)
        except (IndexError, ValueError, struct.error, KeyError, RecursionError):
            return ""
        if not isinstance(value, dict):
            return ""
        for key in ("country", "registered_country"):
            entry = value.get(key)
            if isinstance(entry, dict) and isinstance(entry.get("iso_code"), str):
                return entry["iso_code"][:2]
        return ""

    # --- data section ------------------------------------------------------------

    def _size(self, ctrl: int, pos: int) -> tuple[int, int]:
        size = ctrl & 0x1F
        b = self.buf
        if size == 29:
            return 29 + b[pos], pos + 1
        if size == 30:
            return 285 + ((b[pos] << 8) | b[pos + 1]), pos + 2
        if size == 31:
            return 65821 + ((b[pos] << 16) | (b[pos + 1] << 8) | b[pos + 2]), pos + 3
        return size, pos

    def _decode(self, pos: int, base: int, depth: int = 0):
        if depth > 32:
            raise ValueError("data nested too deeply")
        b = self.buf
        ctrl = b[pos]
        pos += 1
        kind = ctrl >> 5
        if kind == 1:  # pointer
            ss, vvv = (ctrl >> 3) & 3, ctrl & 7
            if ss == 0:
                ptr, pos = (vvv << 8) | b[pos], pos + 1
            elif ss == 1:
                ptr, pos = ((vvv << 16) | (b[pos] << 8) | b[pos + 1]) + 2048, pos + 2
            elif ss == 2:
                ptr, pos = (
                    ((vvv << 24) | (b[pos] << 16) | (b[pos + 1] << 8) | b[pos + 2]) + 526336,
                    pos + 3,
                )
            else:
                ptr, pos = struct.unpack_from(">I", b, pos)[0], pos + 4
            value, _ = self._decode(base + ptr, base, depth + 1)
            return value, pos
        if kind == 0:
            kind = 7 + b[pos]
            pos += 1
        size, pos = self._size(ctrl, pos)
        if kind == 2:
            return b[pos : pos + size].decode("utf-8", "replace"), pos + size
        if kind == 3:
            return struct.unpack_from(">d", b, pos)[0], pos + 8
        if kind == 4:
            return bytes(b[pos : pos + size]), pos + size
        if kind in (5, 6, 9, 10):
            return int.from_bytes(b[pos : pos + size], "big"), pos + size
        if kind == 8:
            return int.from_bytes(
                b[pos : pos + size].rjust(4, b"\0"), "big", signed=True
            ), pos + size
        if kind == 7:
            out = {}
            for _ in range(size):
                key, pos = self._decode(pos, base, depth + 1)
                value, pos = self._decode(pos, base, depth + 1)
                out[str(key)] = value
            return out, pos
        if kind == 11:
            items = []
            for _ in range(size):
                value, pos = self._decode(pos, base, depth + 1)
                items.append(value)
            return items, pos
        if kind == 14:
            return bool(size), pos
        if kind == 15:
            return struct.unpack_from(">f", b, pos)[0], pos + 4
        if kind in (12, 13):
            return None, pos
        raise ValueError(f"unknown data type {kind}")


def open_default(paths=DEFAULT_PATHS):
    """The first readable country database, or None."""
    for path in paths:
        try:
            return Reader(path)
        except (OSError, ValueError, KeyError, IndexError, struct.error):
            continue
    return None
