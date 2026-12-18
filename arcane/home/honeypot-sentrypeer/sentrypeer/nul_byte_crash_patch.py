#!/usr/bin/env python3
"""Build-time patch for SentryPeer's sentrypeer_rust/src/sip.rs (#1424).

sentrypeer_rust::sip::log_sip_packet() builds a CString directly from raw
received packet bytes and calls .unwrap() on the Result -- CString::new()
fails whenever the input contains an embedded NUL (0x00) byte anywhere
before the end. Confirmed live: a single 0x00 byte sent to the SIP
listener (even our own healthcheck's `nc -z -u` probe) crashes the
tls_tokio_runtime thread with a NulError panic. This is a trivial DoS for
a sensor whose entire job is sitting on the open internet accepting
arbitrary garbage -- real attacker traffic, not just malformed input, will
contain stray NUL bytes often enough to make this a routine crash.

Same exact-match-replace + idempotency-marker shape as
dionaea/log_rotation_patch.py and hellpot/router_patch.py: escape any
embedded NUL byte to a visible "\\x00" before constructing the CString,
instead of dropping or crashing on it -- preserves full packet content
for evidence/artifact purposes (this repo's own #1415 epic requirement),
just makes it representable as a C string.

SentryPeer v5.0.0 (#3941 B6) fixed the crash upstream (#419): its new
packet_to_cstring() replaces each NUL with "." and logs the packet. That
keeps the sensor up, but a "." cannot be told apart from a real dot in the
captured payload, so the patch now re-targets that one replacement to the
visible "\\x00" escape this sensor has always logged.
"""

import sys

PATH = "sentrypeer_rust/src/sip.rs"
MARKER = "// #1424 nul_byte_crash_patch: sanitized before CString::new"

ORIGINAL = """    CString::new(String::from_utf8_lossy(buf).replace('\\0', ".")).ok()"""

PATCHED = """    // #1424 nul_byte_crash_patch: sanitized before CString::new
    CString::new(String::from_utf8_lossy(buf).replace('\\0', "\\\\x00")).ok()"""

# Upstream's own unit test pins the "." form; it is updated to the escape so
# `make check` keeps testing what this image actually ships.
ORIGINAL_TEST = """            Some(c"INVITE sip:test.SIP/2.0\\r\\n.")"""
PATCHED_TEST = """            Some(c"INVITE sip:test\\\\x00SIP/2.0\\r\\n\\\\x00")"""

with open(PATH) as f:
    text = f.read()

if MARKER in text:
    print(f"{PATH}: already patched, skipping")
    sys.exit(0)

for block, name in ((ORIGINAL, "target block"), (ORIGINAL_TEST, "upstream NUL test")):
    count = text.count(block)
    if count != 1:
        print(f"{PATH}: expected exactly 1 match for the {name}, found {count}", file=sys.stderr)
        sys.exit(1)

with open(PATH, "w") as f:
    f.write(text.replace(ORIGINAL, PATCHED).replace(ORIGINAL_TEST, PATCHED_TEST))

print(f"{PATH}: patched (nul-byte CString crash)")
