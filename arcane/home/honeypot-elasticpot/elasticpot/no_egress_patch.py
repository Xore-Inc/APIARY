#!/usr/bin/env python3
"""Build-time patch for the vendored elasticpot checkout (#1423).

Re-anchored for v2.0.3 (#4277): the project restructured
(elasticpot.py -> honeypot.py, plus a new elasticpot/ package and
setup.py, bontchev/elasticpot's own commit history), and the call this
patch removes moved with it, from elasticpot.py's module scope into
honeypot.py's set_options(). The multi-line parenthesized import also
changed shape (black-formatted, one name per concern).

core/tools.py's get_public_ip() now wraps its urlopen() in a bare
except that returns '127.0.0.1' on failure, so a sensor with no
outbound internet access no longer crashes outright the way the old
2020 code this patch was first written against did -- but it still
blocks startup for the full `timeout=10` before falling back, and it
still makes an outbound HTTPS request to https://ident.me that this
stack's sensors deliberately don't have a route for (persona-design.md's
per-honeypot outbound policy). Swapping in get_local_ip() (unchanged
since 2020: a local UDP socket connect with a hardcoded 127.0.0.1
fallback, no network egress) removes both the delay and the call,
keeping every downstream field populated with a same-shaped value --
nothing here needs the honeypot's real internet-facing IP specifically,
since this container has no meaningful public IP of its own anyway (it
sits behind HP_BIND=10.8.0.2 and WireGuard/NAT).
"""

import sys

TARGET = "honeypot.py"
MARKER = "# no_egress_patch: get_local_ip"

IMPORT_OLD = """from core.tools import (
    get_public_ip,
    import_plugins,
    mkdir,
    stop_plugins,
)"""
IMPORT_NEW = (
    """from core.tools import (  """
    + MARKER
    + """
    get_local_ip,
    import_plugins,
    mkdir,
    stop_plugins,
)"""
)

CALL_OLD = "    cfg_options['public_ip'] = get_public_ip(cfg_options['public_ip_url'])"
CALL_NEW = "    cfg_options['public_ip'] = get_local_ip().encode('utf-8')  " + MARKER

with open(TARGET) as f:
    src = f.read()

if MARKER in src:
    sys.exit(0)  # already patched, idempotent

if src.count(IMPORT_OLD) != 1:
    sys.exit(
        f"no_egress_patch: expected exactly one match for the import block in {TARGET}, found {src.count(IMPORT_OLD)}"
    )
if src.count(CALL_OLD) != 1:
    sys.exit(
        f"no_egress_patch: expected exactly one match for the get_public_ip call in {TARGET}, found {src.count(CALL_OLD)}"
    )

src = src.replace(IMPORT_OLD, IMPORT_NEW, 1)
src = src.replace(CALL_OLD, CALL_NEW, 1)

with open(TARGET, "w") as f:
    f.write(src)
