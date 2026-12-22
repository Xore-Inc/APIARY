"""Harmless files for evidence_check.py, assembled here byte by byte (#4740).

No third-party binaries: the PE imports a few Windows functions and returns 0,
the ELF files exit at once. They are parsed, never run.
"""

import struct

# One line per function in the PE, so a capability can be told from its neighbour.
FUNCTIONS = [
    [("KERNEL32.dll", "CreateMutexA"), ("KERNEL32.dll", "GetTickCount")],
    [("ADVAPI32.dll", "RegOpenKeyExA"), ("ADVAPI32.dll", "RegSetValueExA")],
    [("KERNEL32.dll", "GetComputerNameA"), ("ADVAPI32.dll", "GetUserNameA")],
    [("KERNEL32.dll", "GetComputerNameA"), ("KERNEL32.dll", "WriteFile")],
]
# More than server.py's MAX_STRINGS_PER_CATEGORY, so the total has to survive
# the clipping.
STRING_COUNT = 260
IMAGE_BASE = 0x140000000
TEXT_RVA, DATA_RVA = 0x1000, 0x3000


def _imports() -> tuple[bytearray, dict]:
    by_dll: dict = {}
    for function in FUNCTIONS:
        for dll, name in function:
            names = by_dll.setdefault(dll, [])
            if name not in names:
                names.append(name)
    data = bytearray(20 * (len(by_dll) + 1))
    slots = {}
    for index, (dll, names) in enumerate(by_dll.items()):
        hints = []
        for name in names:
            hints.append(len(data))
            data += b"\0\0" + name.encode() + b"\0"
            data += bytes(len(data) % 2)
        dll_name = len(data)
        data += dll.encode() + b"\0"
        data += bytes(-len(data) % 8)
        tables = []
        for _ in ("lookup table", "address table"):
            tables.append(DATA_RVA + len(data))
            for name, hint in zip(names, hints, strict=True):
                slots[dll, name] = DATA_RVA + len(data)
                data += struct.pack("<Q", DATA_RVA + hint)
            data += bytes(8)
        struct.pack_into(
            "<IIIII", data, 20 * index, tables[0], 0, 0, DATA_RVA + dll_name, tables[1]
        )
    return data, slots


def pe() -> bytes:
    data, slots = _imports()
    first_string = DATA_RVA + len(data)
    for i in range(STRING_COUNT):
        data += b"APIARY fixture string %03d\0" % i

    code = bytearray()
    starts = []
    for function in FUNCTIONS:
        code += b"\xcc" * (-len(code) % 16)
        starts.append(len(code))
        code += b"\x48\x83\xec\x48"  # sub rsp, 48h
        for key in function:
            code += b"\x48\x31\xc9\x48\x31\xd2"  # xor rcx, rcx; xor rdx, rdx
            code += b"\xff\x15" + struct.pack("<i", slots[key] - (TEXT_RVA + len(code) + 6))
        code += b"\x31\xc0\x48\x83\xc4\x48\xc3"  # xor eax, eax; add rsp, 48h; ret
    code += b"\xcc" * (-len(code) % 16)
    entry = TEXT_RVA + len(code)
    code += b"\x48\x83\xec\x28"
    for start in starts:
        code += b"\xe8" + struct.pack("<i", TEXT_RVA + start - (TEXT_RVA + len(code) + 5))
    code += b"\x48\x8d\x0d" + struct.pack("<i", first_string - (TEXT_RVA + len(code) + 7))
    code += b"\x31\xc0\x48\x83\xc4\x28\xc3"

    text = bytes(code) + bytes(-len(code) % 0x200)
    raw_data = bytes(data) + bytes(-len(data) % 0x200)
    head = bytearray(0x200)
    head[:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 0x80)
    head[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", head, 0x84, 0x8664, 2, 1700000000, 0, 0, 240, 0x22)
    optional = 0x98
    struct.pack_into(
        "<HBBIIIII", head, optional, 0x20B, 14, 0, len(text), len(raw_data), 0, entry, TEXT_RVA
    )
    struct.pack_into(
        "<QIIHHHHHHIIIIHHQQQQII", head, optional + 24, IMAGE_BASE, 0x1000, 0x200, 6, 0, 0, 0, 6, 0,
        0, 0x6000, 0x200, 0, 3, 0x8100, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )  # fmt: skip
    struct.pack_into("<II", head, optional + 120, DATA_RVA, 20 * 3)
    for i, (name, size, rva, raw, offset, flags) in enumerate(
        [
            (b".text", len(code), TEXT_RVA, len(text), 0x200, 0x60000020),
            (b".data", len(data), DATA_RVA, len(raw_data), 0x200 + len(text), 0xC0000040),
        ]
    ):
        struct.pack_into(
            "<8sIIIIIIHHI", head, optional + 240 + 40 * i,
            name, size, rva, raw, offset, 0, 0, 0, 0, flags,
        )  # fmt: skip
    return bytes(head) + text + raw_data


def elf(machine: int, order: str, code: bytes) -> bytes:
    """A static ELF64 (x86-64) or ELF32 (anything else) with one code segment."""
    is64 = machine == 62
    head_size, segment_size = (64, 56) if is64 else (52, 32)
    size = head_size + segment_size + len(code)
    ident = b"\x7fELF" + bytes([2 if is64 else 1, 1 if order == "<" else 2, 1]) + bytes(9)
    base = 0x400000
    start = base + head_size + segment_size
    word = "Q" if is64 else "I"
    head = ident + struct.pack(
        f"{order}HHI{word}{word}{word}IHHHHHH",
        2, machine, 1, start, head_size, 0, 0, head_size, segment_size, 1, 0, 0, 0,
    )  # fmt: skip
    if is64:
        segment = struct.pack(order + "IIQQQQQQ", 1, 5, 0, base, base, size, size, 0x1000)
    else:
        segment = struct.pack(order + "IIIIIIII", 1, 0, base, base, size, size, 5, 0x1000)
    return head + segment + code


FIXTURES = {
    # mov eax, 60; xor edi, edi; syscall. The string takes FLOSS past its early
    # exit for files without any, up to where it declines the format.
    "elf-x86_64": elf(62, "<", b"\xb8\x3c\0\0\0\x31\xff\x0f\x05APIARY fixture string\0"),
    # li v0, 4001; syscall: an architecture capa's default backend declines.
    "elf-mips": elf(8, ">", b"\x24\x02\x0f\xa1\0\0\0\x0c"),
    "pe-x86_64": pe(),
    "text": b"APIARY fixture: plain text, not a program.\n" * 20,
}
