"""Imported first by the worker tests: no default may reach a live service.

The self-hosted CI runners share a host with the ghidra stack, whose loopback
ports are the worker's defaults. A test that left one of them unset uploaded
its fake samples to the live Rev·Deck on every CI run (#4172). Port 1 refuses
every connection, so a forgotten override now fails soft inside the test. An
empty value would not do: that switches the feature off.
"""

import os
import tempfile

CLOSED = "http://127.0.0.1:1"

for name in (
    "GHIDRA_API_BASE",
    "GHIDRA_TRIAGE_API_BASE",
    "GHIDRA_TRIAGE_RUNTIME_BASE",
    "REVDECK_API_BASE",
    "STATICTOOLS_API_BASE",
):
    os.environ[name] = CLOSED

_token = tempfile.NamedTemporaryFile("w", prefix="ghidra-token-", delete=False)
with _token:
    _token.write("t" * 64)
os.environ["GHIDRA_SERVICE_TOKEN_FILE"] = _token.name
