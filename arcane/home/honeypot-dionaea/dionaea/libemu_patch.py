#!/usr/bin/env python3
"""Stop libemu from killing dionaea with SIGFPE (#4013).

`sensor-dionaea_dionaea` crash-looped with exit 136 about every three hours
(kernel log: `trap divide error ... in libemu.so.2.0.0[39d52,...]`, always the
same offset, on a dionaea "pool" thread). 0x39d52 is the `div` in
emu_hashtable_search(): `eh->hash(key) % eh->size` with `eh->size == 0`.

How a zero-size table is built (libemu 0.2.0+git20120122, the Ubuntu 18.04
package the dionaea image installs):

- dionaea's filter_emu processor (dionaea.cfg `processors=...,filter_emu`, so
  every inbound stream of every service, TCP and UDP) hands each received
  chunk to emu_shellcode_test(e, data, size).
- emu_shellcode_test() first scans for GetPC candidates. A call opcode (0xe8)
  at offset 0 counts even when the rest of the call is not there: the buffer
  is copied into the emulated memory (zero-filled), so a chunk of just
  `e8` parses as `call +0` and is accepted.
- With a candidate found it builds emu_source_instruction_graph_create(),
  whose hash table has `datasize / 2` buckets. For a 1-byte chunk that is 0.
- The first lookup then divides by zero. (The size is also truncated to
  uint16_t on the way in, so any chunk of 65537, 131073, ... bytes does the
  same.)

So one single 0xe8 byte on any dionaea port, TCP or UDP, from anyone, takes
the whole process down; internet scanners send such probes at random. That is
input-driven, not load-driven: the image did not change across the crashes.

Reproduced against the unpatched package with tests/libemu_sigfpe_repro.c:
`emu_shellcode_test(e, "\\xe8", 1)` dies with SIGFPE.

A second hazard of the same kind turned up while reading the divide sites:
the emulated IDIV (functions/idiv.c) divides with the host's own signed
divide, so a guest `idiv` of INT_MIN by -1 (EDX:EAX = 0x8000000000000000,
divisor 0xffffffff; or DX:AX = 0x80000000, divisor 0xffff) overflows the host
quotient too and raises #DE in the sensor. The existing check for a quotient
outside the type's range comes after the division, too late. Shellcode that
does this is attacker-supplied bytes. Also in the repro.

The fixes, applied to the libemu source tree before it is built:

1. emu_hashtable_new(): a table has at least one bucket, so the modulo can
   never be by zero, whatever size a caller computes.
2. idiv: treat INT_MIN / -1 as the quotient overflow it is (the emulated
   instruction fails like it does for other out-of-range quotients) before
   dividing.

Usage: libemu_patch.py <libemu source dir>   (the build stage in the
Dockerfile). Idempotent.
"""

import sys
from pathlib import Path

MARKER = "honeypot-stack: #4013"

HASHTABLE_OLD = """	eh->size = size;
"""
HASHTABLE_NEW = f"""	/* {MARKER}: a table needs at least one bucket. emu_source.c asks for
	 * datasize/2, which is 0 for a one-byte chunk, and every lookup does
	 * `hash % eh->size` (SIGFPE for a size of 0). */
	if (size == 0)
		size = 1;
	eh->size = size;
"""

# The malloc/memset that size the bucket array read `size` after this point,
# so they allocate the same (non-zero) count the modulo uses.

IDIV_OLD = """	INTOF(dbits) q_result = (INTOF(dbits))dividend / (INTOF(bits))divisor; \\
"""
IDIV_NEW = f"""	/* {MARKER}: INT_MIN / -1 overflows the host's own idiv (#DE) just as it \\
	 * does the guest's; fail the emulated instruction before dividing. */ \\
	if ( (INTOF(bits))divisor == -1 && \\
		 (INTOF(dbits))dividend == (INTOF(dbits))((UINTOF(dbits))1 << ((dbits) - 1)) ) \\
	{{ \\
		emu_strerror_set(cpu->emu,"div quotient larger than intborder (%i bits)\\n",bits); \\
		emu_errno_set(cpu->emu,EINVAL); \\
		return -1; \\
	}} \\
	INTOF(dbits) q_result = (INTOF(dbits))dividend / (INTOF(bits))divisor; \\
"""


def patch_file(path, old, new, label):
    text = path.read_text()
    if MARKER in text:
        return f"libemu_patch: {label} already patched, skipping"
    if text.count(old) != 1:
        raise SystemExit(
            f"libemu_patch: unexpected layout in {path} ({label}): expected exactly one match"
        )
    path.write_text(text.replace(old, new, 1))
    return f"libemu_patch: patched {label}"


def apply_patch(src):
    src = Path(src)
    return [
        patch_file(
            src / "src" / "emu_hashtable.c", HASHTABLE_OLD, HASHTABLE_NEW, "emu_hashtable_new"
        ),
        patch_file(src / "src" / "functions" / "idiv.c", IDIV_OLD, IDIV_NEW, "idiv"),
    ]


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    for line in apply_patch(sys.argv[1]):
        print(line)
