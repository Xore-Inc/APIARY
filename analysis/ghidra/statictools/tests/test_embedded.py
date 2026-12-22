#!/usr/bin/env python3
"""embedded.py (#4338 part C): nested PE/ELF images and ZIP archives are found
by structure, only at the top level, bounded, and archives are listed without
being decompressed. Pure Python: runs without lief."""

from __future__ import annotations

import base64
import hashlib
import io
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import embedded  # noqa: E402

fails: list[str] = []


def check(cond, label):
    print(("  PASS  " if cond else "  FAIL  ") + label)
    if not cond:
        fails.append(label)


def pe(size: int, marker: bytes = b"") -> bytes:
    """A minimal PE image of exactly ``size`` bytes: one section whose raw data
    runs to the end of the image."""
    e_lfanew = 0x80
    head = bytearray(0x200)
    head[0:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, e_lfanew)
    head[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<H", head, e_lfanew + 6, 1)  # one section
    struct.pack_into("<H", head, e_lfanew + 20, 0xE0)  # optional header size
    sec = e_lfanew + 24 + 0xE0
    head[sec : sec + 5] = b".text"
    struct.pack_into("<II", head, sec + 16, size - 0x200, 0x200)  # raw size, raw pointer
    body = bytearray(size - 0x200)
    body[: len(marker)] = marker
    return bytes(head) + bytes(body)


def elf64(size: int) -> bytes:
    head = bytearray(0x40)
    head[0:4] = b"\x7fELF"
    head[4], head[5] = 2, 1
    phoff = 0x40
    struct.pack_into("<QQ", head, 0x20, phoff, 0)
    struct.pack_into("<HHHH", head, 0x36, 56, 1, 64, 0)
    ph = bytearray(56)
    struct.pack_into("<I", ph, 0, 1)
    struct.pack_into("<QQQQ", ph, 8, 0, 0, 0, size)  # p_offset 0, p_filesz = size
    return bytes(head + ph) + bytes(size - 0x40 - 56)


def test_nested_pe_found_top_level_only():
    inner = pe(4096, b"inner-payload")
    middle = pe(4096 + len(inner))[:0x200] + inner + bytes(4096 - 0x200)
    middle = pe(len(middle))[:0x200] + middle[0x200:]
    outer = pe(8192) + middle + b"tail"
    r = embedded.carve(outer)
    kinds = [(c["kind"], c["offset"]) for c in r["children"]]
    check(
        kinds == [("pe", 8192)], f"one top-level child at the nested image's offset (got {kinds})"
    )
    child = r["children"][0]
    blob = base64.b64decode(child["data_b64"])
    check(
        child["size"] == len(middle)
        and blob == middle
        and child["sha256"] == hashlib.sha256(middle).hexdigest(),
        "the child's bytes, size and SHA-256 are exactly the nested image",
    )
    again = embedded.carve(blob)
    check(
        [c["kind"] for c in again["children"]] == ["pe"],
        "carving the child finds its own nested image (worker recursion)",
    )


def test_elf_and_labels():
    host = pe(4096)
    data = host + elf64(2048) + bytes(100)
    r = embedded.carve(data, labels=[(4096, 4096 + 2048, "resource:BIN/101")])
    check(
        [(c["kind"], c["source"]) for c in r["children"]] == [("elf", "resource:BIN/101")],
        "a nested ELF is found and tagged with the resource it lies in",
    )


def test_zip_listed_not_extracted():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("r.wnry", b"Q: What happened to my files?" * 50)
        zf.writestr("msg/m_english.wnry", b"x" * 300)
    blob = bytearray(buf.getvalue())
    # mark the first member encrypted (bit 0 of the general purpose flags) in
    # both its local header and its central directory entry, as WannaCry's is
    blob[6] |= 1
    cd = blob.find(b"PK\x01\x02")
    blob[cd + 8] |= 1
    data = pe(4096) + bytes(blob)
    r = embedded.carve(data)
    z = [c for c in r["children"] if c["kind"] == "zip"]
    entries = z[0]["archive"]["entries"] if z else []
    check(
        len(z) == 1 and [e["name"] for e in entries] == ["r.wnry", "msg/m_english.wnry"],
        "an appended ZIP is reported with its member names",
    )
    check(
        entries and entries[0]["encrypted"] is True and entries[1]["encrypted"] is False,
        "the encrypted flag is reported; nothing is decrypted",
    )


def test_zip_without_central_directory():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("b.wnry", b"B" * 900)
        zf.writestr("c.wnry", b"C" * 900)
        zf.writestr("t.wnry", b"T" * 900)
    blob = buf.getvalue()
    local_only = blob[: blob.find(b"PK\x01\x02")]  # no central directory, no EOCD
    r = embedded.carve(pe(4096) + local_only + bytes(64))
    z = [c for c in r["children"] if c["kind"] == "zip"]
    check(
        len(z) == 1
        and [e["name"] for e in z[0]["archive"]["entries"]] == ["b.wnry", "c.wnry", "t.wnry"]
        and z[0]["archive"]["listed_from"] == "local headers",
        "a ZIP without a central directory is listed from its local headers",
    )


def with_upx(script: str, data: bytes) -> dict:
    """Run embedded() with a stand-in for the UPX program; the real one is
    exercised in the image by regression/evidence_check.py."""
    with tempfile.TemporaryDirectory() as tmp:
        fake = Path(tmp) / "upx"
        fake.write_text("#!/bin/sh\n" + script)
        fake.chmod(0o755)
        before, embedded.UPX = embedded.UPX, str(fake)
        try:
            return embedded.embedded(data)
        finally:
            embedded.UPX = before


def test_upx_packed_program():
    # called as: upx -d -q -o OUT IN
    packed = bytearray(elf64(8192) + b"UPX!")
    packed[156:160] = b"\x7fELF"  # the packed copy of the program's own header
    packed[156 + 4], packed[156 + 5] = 1, 1
    packed[156 + 0x34 : 156 + 0x38] = b"\x01\0\0\0"
    packed = bytes(packed)
    r = with_upx('printf "\\177ELFunpacked" > "$4"', packed)
    child = r["children"][0]
    check(
        r["unpacking"] == {"packer": "upx", "state": "unpacked", "reason": None, "repaired": False}
        and base64.b64decode(child["data_b64"]) == b"\x7fELFunpacked"
        and (child["kind"], child["source"]) == ("elf", "unpacked:upx"),
        "the unpacked program is the first child, with its bytes",
    )
    r = with_upx('echo "upx: $5: CantUnpackException: header corrupted" >&2; exit 1', packed)
    check(
        r["unpacking"]["state"] == "failed"
        and r["unpacking"]["reason"] == "CantUnpackException: header corrupted"
        and r["children"] == [],
        "a file UPX refuses is reported with UPX's reason, without a path",
    )
    before, embedded.UPX = embedded.UPX, "/nonexistent/upx"
    try:
        r = embedded.embedded(packed)
    finally:
        embedded.UPX = before
    check(
        r["unpacking"]["state"] == "failed", "a missing unpacker is a failure, not 'nothing found'"
    )
    check(
        "unpacking" not in embedded.embedded(elf64(2048))
        and "unpacking" not in embedded.embedded(b"notes about UPX!" * 200),
        "no mark, or a mark in a file that is no program, says nothing about packing",
    )


def test_upx_markers_put_back():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "regression"))
    from fixtures import MIPS_PACKED as packed

    info = 52 + 2 * 32  # behind the ELF header and two program headers
    no_sizes = bytearray(packed)
    no_sizes[info + 16 : info + 24] = bytes(8)
    renamed = packed.replace(b"UPX!", b"YTS\x99")
    check(embedded.repair_upx(packed) is None, "an unaltered file is left alone")
    check(embedded.repair_upx(renamed) == packed, "a replaced magic is put back everywhere")
    check(embedded.repair_upx(bytes(no_sizes)) == packed, "zeroed sizes are restored")
    check(embedded.repair_upx(renamed[:3000]) is None, "without the pack header nothing is guessed")
    check(embedded.repair_upx(elf64(8192)) is None, "an ordinary program is not UPX's work")


def test_bounds_and_garbage():
    fake = b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x7FFFFFFF) + bytes(200)
    check(
        embedded.carve(pe(4096) + fake)["children"] == [],
        "an MZ without a valid PE header is ignored",
    )
    many = pe(2048) + b"".join(pe(2048) for _ in range(embedded.MAX_CHILDREN + 3))
    r = embedded.carve(many)
    check(
        len(r["children"]) == embedded.MAX_CHILDREN and r["truncated"],
        "the child count is capped and reported",
    )
    check(
        "data_b64" not in embedded.carve(pe(4096) + pe(4096), include_data=False)["children"][0],
        "include_data=False returns metadata only",
    )


if __name__ == "__main__":
    test_nested_pe_found_top_level_only()
    test_elf_and_labels()
    test_zip_listed_not_extracted()
    test_zip_without_central_directory()
    test_bounds_and_garbage()
    test_upx_packed_program()
    test_upx_markers_put_back()
    if fails:
        print(f"\n{len(fails)} failure(s)")
        sys.exit(1)
    print("\nall embedded tests passed")
