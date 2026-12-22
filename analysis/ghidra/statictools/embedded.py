"""Embedded payloads inside a sample (#4338 part C).

Rev·Deck and Ghidra analyse the file they are given. A dropper that carries
its real payload in a resource, an overlay or an appended archive is then
judged by its loader stub alone: WannaCry's launcher DLL
(ca076102...) looked like "a small game executable" because the worm, its
kill switch, the SMB exploit and the ransomware all sit in nested PE images
and a password-protected archive inside it.

This module finds those payloads by structure, never by running anything:

* nested PE images: an ``MZ`` header whose ``e_lfanew`` points at a ``PE\\0\\0``
  signature; the image ends where the last section's raw data ends;
* nested ELF images: the ELF header's section and program header tables give
  the end of the image;
* ZIP archives: the end-of-central-directory record gives the archive's start
  and end; the members are *listed* (name, sizes, encrypted flag), never
  decompressed or decrypted here.

A file packed with UPX (#4631) is unpacked with UPX's own decompressor, which
reads the compressed blocks and never runs the file. The unpacked program is
reported as a child, so it gets its own analysis; without it Ghidra sees only
the loader stub, or nothing at all.

Only top-level payloads are reported: an image found inside an image that was
already reported belongs to that child, and the worker recurses into children
itself (with its own depth bound). Everything is bounded (count, per-child
size, total size) so a crafted file cannot make the response unbounded.

Pure Python on purpose: the carving is plain struct parsing that is easy to
test without the C extensions, and it runs inside the statictools container,
not on the host, like every other parser of attacker-supplied bytes.
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
import resource
import struct
import subprocess
import tempfile
import zipfile

MAX_CHILDREN = 16
MAX_CHILD_BYTES = 48 * 1024 * 1024
MAX_TOTAL_BYTES = 96 * 1024 * 1024
MIN_CHILD_BYTES = 1024
MAX_ARCHIVE_ENTRIES = 200
MAX_PE_SECTIONS = 96

UPX = os.environ.get("UPX_BIN", "/usr/local/bin/upx")
UPX_MARK = b"UPX!"
UPX_TIMEOUT = 60
UPX_HEADER_AREA = 0x400


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def pe_extent(data: bytes, off: int) -> int | None:
    """Size of a PE image starting at ``off``, or None if it is not one."""
    if data[off : off + 2] != b"MZ" or off + 0x40 > len(data):
        return None
    e_lfanew = _u32(data, off + 0x3C)
    pe = off + e_lfanew
    if not (0x40 <= e_lfanew < 0x1000) or pe + 24 > len(data) or data[pe : pe + 4] != b"PE\x00\x00":
        return None
    n_sections = _u16(data, pe + 6)
    opt_size = _u16(data, pe + 20)
    if not (0 < n_sections <= MAX_PE_SECTIONS):
        return None
    table = pe + 24 + opt_size
    if table + 40 * n_sections > len(data):
        return None
    end = table + 40 * n_sections - off
    for i in range(n_sections):
        sec = table + 40 * i
        raw_size, raw_ptr = _u32(data, sec + 16), _u32(data, sec + 20)
        if raw_size and raw_ptr:
            end = max(end, raw_ptr + raw_size)
    end = min(end, len(data) - off)
    return end if end >= MIN_CHILD_BYTES else None


def elf_extent(data: bytes, off: int) -> int | None:
    """Size of an ELF image starting at ``off``, or None if it is not one."""
    if data[off : off + 4] != b"\x7fELF" or off + 0x34 > len(data):
        return None
    cls, endian = data[off + 4], data[off + 5]
    if cls not in (1, 2) or endian not in (1, 2):
        return None
    e = "<" if endian == 1 else ">"
    try:
        if cls == 1:
            phoff, shoff = struct.unpack_from(e + "II", data, off + 0x1C)
            phentsize, phnum, shentsize, shnum = struct.unpack_from(e + "HHHH", data, off + 0x2A)
        else:
            phoff, shoff = struct.unpack_from(e + "QQ", data, off + 0x20)
            phentsize, phnum, shentsize, shnum = struct.unpack_from(e + "HHHH", data, off + 0x36)
    except struct.error:
        return None
    end = max(shoff + shentsize * shnum if shnum else 0, phoff + phentsize * phnum if phnum else 0)
    for i in range(min(phnum, 64)):
        ph = off + phoff + i * phentsize
        try:
            if cls == 1:
                p_offset, _, _, p_filesz = struct.unpack_from(e + "IIII", data, ph + 4)
            else:
                p_offset, _, _, p_filesz = struct.unpack_from(e + "QQQQ", data, ph + 8)
        except struct.error:
            break
        end = max(end, p_offset + p_filesz)
    end = min(end, len(data) - off)
    return end if end >= MIN_CHILD_BYTES else None


def zip_archives(data: bytes) -> list[tuple[int, int]]:
    """(start, size) of every ZIP archive found through its end-of-central-directory."""
    out = []
    pos = data.find(b"PK\x05\x06")
    while pos != -1:
        if pos + 22 <= len(data):
            cd_size, cd_offset = _u32(data, pos + 12), _u32(data, pos + 16)
            comment_len = _u16(data, pos + 20)
            start = pos - cd_size - cd_offset
            end = pos + 22 + comment_len
            if 0 <= start < pos and data[start : start + 4] == b"PK\x03\x04" and end <= len(data):
                out.append((start, end - start))
        pos = data.find(b"PK\x05\x06", pos + 4)
    return out


def zip_local_runs(data: bytes, skip: list[tuple[int, int]]) -> list[tuple[int, int, list[dict]]]:
    """ZIP archives without an end-of-central-directory record (truncated, or
    written that way on purpose, as WannaCry's resource archive is): a run of
    consecutive local file headers. Returns (start, size, entries)."""
    out = []
    pos = data.find(b"PK\x03\x04")
    while pos != -1:
        if any(s <= pos < e for s, e in skip):
            pos = data.find(b"PK\x03\x04", pos + 4)
            continue
        start, entries, cur = pos, [], pos
        while (
            cur + 30 <= len(data)
            and data[cur : cur + 4] == b"PK\x03\x04"
            and len(entries) < MAX_ARCHIVE_ENTRIES
        ):
            flags, _method = _u16(data, cur + 6), _u16(data, cur + 8)
            csize, usize = _u32(data, cur + 18), _u32(data, cur + 22)
            nlen, xlen = _u16(data, cur + 26), _u16(data, cur + 28)
            name = data[cur + 30 : cur + 30 + nlen].decode("utf-8", "replace")
            if flags & 0x8 or nlen == 0 or cur + 30 + nlen + xlen + csize > len(data):
                break  # sizes in a data descriptor (or nonsense): stop the walk here
            entries.append(
                {
                    "name": name[:200],
                    "size": usize,
                    "compressed": csize,
                    "encrypted": bool(flags & 0x1),
                }
            )
            cur += 30 + nlen + xlen + csize
        if len(entries) >= 2 and cur - start >= MIN_CHILD_BYTES:
            out.append((start, cur - start, entries))
            pos = data.find(b"PK\x03\x04", cur)
        else:
            pos = data.find(b"PK\x03\x04", pos + 4)
    return out


def list_archive(blob: bytes) -> dict:
    """Member names and sizes of a ZIP archive, without decompressing anything."""
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            infos = zf.infolist()
    except (zipfile.BadZipFile, ValueError, OSError) as e:
        return {"error": f"{type(e).__name__}: {e}"[:200], "entries": []}
    entries = [
        {
            "name": i.filename[:200],
            "size": i.file_size,
            "compressed": i.compress_size,
            "encrypted": bool(i.flag_bits & 0x1),
        }
        for i in infos[:MAX_ARCHIVE_ENTRIES]
    ]
    return {"entries": entries, "entries_total": len(infos)}


def carve(
    data: bytes, labels: list[tuple[int, int, str]] | None = None, include_data: bool = True
) -> dict:
    """Top-level embedded payloads of ``data`` (the file itself at offset 0 excluded).

    ``labels`` are (start, end, label) file ranges a format parser knows about
    (PE resources, the overlay); a child inside one is tagged with its label.
    """
    found: list[tuple[int, int, str]] = []
    for magic, extent, kind in ((b"MZ", pe_extent, "pe"), (b"\x7fELF", elf_extent, "elf")):
        pos = data.find(magic, 1)
        while pos != -1:
            size = extent(data, pos)
            if size:
                found.append((pos, size, kind))
            pos = data.find(magic, pos + 1)
    listings: dict[int, dict] = {}
    complete = zip_archives(data)
    for start, size in complete:
        if start > 0:
            found.append((start, size, "zip"))
    for start, size, entries in zip_local_runs(data, [(s, s + n) for s, n in complete]):
        if start > 0:
            found.append((start, size, "zip"))
            listings[start] = {
                "entries": entries,
                "entries_total": len(entries),
                "listed_from": "local headers",
            }
    found.sort()
    children, total, skipped, covered = [], 0, {}, []
    for off, size, kind in found:
        if any(s <= off < e for s, e in covered):
            continue  # inside a payload already reported: the worker recurses into it
        limit = (
            "child_limit"
            if len(children) >= MAX_CHILDREN
            else "child_too_large"
            if size > MAX_CHILD_BYTES
            else "total_bytes"
            if total + size > MAX_TOTAL_BYTES
            else None
        )
        if limit:
            skipped[limit] = skipped.get(limit, 0) + 1
            continue
        blob = data[off : off + size]
        child = {
            "kind": kind,
            "offset": off,
            "size": size,
            "sha256": hashlib.sha256(blob).hexdigest(),
            "source": next((lbl for s, e, lbl in (labels or []) if s <= off < e), "carved"),
        }
        if kind == "zip":
            child["archive"] = listings.get(off) or list_archive(blob)
        if include_data:
            child["data_b64"] = base64.b64encode(blob).decode()
        children.append(child)
        covered.append((off, off + size))
        total += size
    return {
        "children": children,
        "truncated": bool(skipped),
        # How many payloads were seen and left out, by limit (#4672). What is
        # nested inside them is unknown.
        "skipped": skipped,
        "scanned_bytes": len(data),
    }


def upx_version() -> str:
    try:
        out = subprocess.run([UPX, "--version"], capture_output=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return "absent"
    return out.decode("utf-8", "replace").split("\n", 1)[0]


def _upx_limits() -> None:
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_CHILD_BYTES, MAX_CHILD_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU, (UPX_TIMEOUT, UPX_TIMEOUT))


def repair_upx(data: bytes) -> bytes | None:
    """A copy of a packed ELF with UPX's own markers put back, or None when
    nothing was altered. Malware overwrites the magic or zeroes the sizes so
    that `upx -d` refuses the file, while the stub still runs without them.
    The pack header near the end of the file holds the original values."""
    if data[:4] != b"\x7fELF" or data[4:5] != b"\x01" or len(data) < 512:
        return None
    e = "<" if data[5] == 1 else ">"
    phoff = struct.unpack_from(e + "I", data, 0x1C)[0]
    phentsize, phnum = struct.unpack_from(e + "HH", data, 0x2A)
    info = phoff + phentsize * phnum  # l_info: checksum, magic, size, version, format
    if not 52 <= info <= UPX_HEADER_AREA:
        return None
    magic = data[info + 4 : info + 8]
    tail = data.rfind(magic, max(0, len(data) - 64))
    # Version and format repeat in both headers: that, not the magic, is what
    # says the file is UPX's work.
    if (
        tail < 0
        or tail + 28 > len(data)
        or data[info + 10 : info + 12] != data[tail + 4 : tail + 6]
    ):
        return None
    file_size = data[tail + 24 : tail + 28]
    if data[info + 11] >= 128 and e == "<" or data[info + 11] < 128 and e == ">":
        return None
    out = bytearray(data)
    sizes = info + 12 + 4  # p_info: program id, file size, block size
    if out[sizes : sizes + 4] != file_size:
        out[sizes : sizes + 8] = file_size * 2
    if magic != UPX_MARK:
        out = bytearray(bytes(out).replace(magic, UPX_MARK))
    return bytes(out) if out != data else None


def unpack_upx(data: bytes, include_data: bool = True) -> tuple[dict, dict | None] | None:
    """The program inside a UPX-packed one: (what happened, child or None).
    None when the file carries no UPX mark. A mark alone proves nothing, and
    UPX answers "not packed" for a capture that lost its end too, so its own
    words are kept instead of being read as a verdict."""
    kind = "pe" if data[:2] == b"MZ" else "elf" if data[:4] == b"\x7fELF" else None
    repaired = repair_upx(data) if kind == "elf" else None
    if kind is None or (UPX_MARK not in data and not repaired):
        return None
    note = {"packer": "upx", "state": "failed", "reason": None, "repaired": bool(repaired)}
    with tempfile.TemporaryDirectory() as tmp:
        packed, out = os.path.join(tmp, "in"), os.path.join(tmp, "out")
        with open(packed, "wb") as fh:
            fh.write(repaired or data)
        try:
            run = subprocess.run(
                [UPX, "-d", "-q", "-o", out, packed],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=UPX_TIMEOUT,
                preexec_fn=_upx_limits,
            )
            said = run.stderr.decode("utf-8", "replace").strip()
            if run.returncode == 0:
                with open(out, "rb") as fh:
                    blob = fh.read(MAX_CHILD_BYTES + 1)
            else:
                blob = b""
                note["reason"] = (
                    said.splitlines()[-1].rpartition("in: ")[2][:200]
                    if said
                    else f"exit {run.returncode}"
                )
        except subprocess.TimeoutExpired:
            blob, note["reason"] = b"", f"no result within {UPX_TIMEOUT} s"
        except OSError as e:
            blob, note["reason"] = b"", f"{type(e).__name__}: {e.strerror}"
    if not blob:
        return note, None
    if len(blob) > MAX_CHILD_BYTES:
        note["reason"] = "child_too_large"
        return note, None
    note["state"] = "unpacked"
    child = {
        "kind": kind,
        "offset": 0,
        "size": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest(),
        "source": "unpacked:upx",
    }
    if include_data:
        child["data_b64"] = base64.b64encode(blob).decode()
    return note, child


def pe_labels(data: bytes) -> list[tuple[int, int, str]]:
    """File ranges of a PE's resources and overlay, labelled, via lief (best effort)."""
    try:
        import lief  # noqa: PLC0415 - optional; the carving works without it
    except ImportError:
        return []
    try:
        binary = lief.PE.parse(list(data))
    except Exception:  # noqa: BLE001 - lief on hostile input: labels are optional
        return []
    if binary is None:
        return []
    out = []
    try:
        if binary.has_resources:

            def walk(node, path, depth=0):
                kids = getattr(node, "children", None) or getattr(node, "childs", None) or []
                for child in kids:
                    name = (
                        child.name
                        if getattr(child, "has_name", False)
                        else str(getattr(child, "id", "?"))
                    )
                    if getattr(child, "is_data", False):
                        off = binary.rva_to_offset(child.offset)
                        out.append((off, off + len(child.content), "resource:" + "/".join(path)))
                    elif depth < 4:
                        walk(child, path + [name], depth + 1)

            walk(binary.resources, [])
        overlay = bytes(binary.overlay)
        if overlay:
            out.append((len(data) - len(overlay), len(data), "overlay"))
    except Exception:  # noqa: BLE001
        pass
    return out


def embedded(data: bytes, include_data: bool = True) -> dict:
    labels = pe_labels(data) if data[:2] == b"MZ" else []
    out = carve(data, labels, include_data)
    unpacked = unpack_upx(data, include_data)
    if unpacked:
        out["unpacking"], child = unpacked
        # UPX's compressed copy of the program's own header starts with the
        # ELF magic too; it is part of the packed stream, not a payload.
        out["children"] = [
            c for c in out["children"] if c["kind"] != "elf" or c["offset"] >= UPX_HEADER_AREA
        ]
        if child:
            out["children"].insert(0, child)
    return out
