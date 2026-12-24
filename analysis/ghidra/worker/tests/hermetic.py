"""Imported first by the worker tests: no default may reach a live service or path.

The self-hosted CI runners share a host with the ghidra stack, whose loopback
ports are the worker's defaults. A test that left one of them unset uploaded
its fake samples to the live Rev·Deck on every CI run (#4172). Port 1 refuses
every connection, so a forgotten override now fails soft inside the test. An
empty value would not do: that switches the feature off.

The same holds for every spool, queue, result and state path: all of them lie
under one temporary root here, and a test that wants its own sets it.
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

# Sample roots that are Docker volumes are found by name: names nobody has.
os.environ["GHIDRA_DIONAEA_VOLUME"] = "apiary-test-no-such-volume-dionaea"
os.environ["GHIDRA_DASHBOARD_STATE_VOLUME"] = "apiary-test-no-such-volume-state"

# The queue lives in Elasticsearch: never through the host's docker network.
os.environ["GPU_QUEUE_TRANSPORT"] = "direct"
os.environ["GPU_QUEUE_ES_HOST"] = CLOSED

ROOT = tempfile.mkdtemp(prefix="ghidra-test-root-")
for name, leaf in {
    "APIARY_RULE_FEEDS": "upstream-rule-feeds.py",
    "APIARY_RULES_ROOT": "rules",
    "ES_CA_CERT": "es-ca.crt",
    "GHIDRA_COWRIE_DOWNLOADS_DIR": "cowrie-downloads",
    "GHIDRA_EMBEDDED_DIR": "embedded",
    "GHIDRA_LOCK": "ghidra-worker.lock",
    "GHIDRA_REQUEST_DIR": "requests",
    "GHIDRA_RESULTS_DIR": "results",
    "GHIDRA_SAMPLES_DIR": "samples",
    "GHIDRA_SAMPLE_STORE_DIR": "sample-store",
    "GHIDRA_UPLOAD_DIR": "uploads",
    "GHIDRA_YARA_RULES": "rules.yarc",
    "GPU_QUEUE_ES_CURL_CONFIG": "es.curlrc",
    "GPU_QUEUE_SIGMA_ATTACK_DIR": "attack",
    "STATICTOOLS_LOCK_FILE": "statictools.lock",
}.items():
    os.environ[name] = os.path.join(ROOT, leaf)

_token = tempfile.NamedTemporaryFile("w", prefix="ghidra-token-", delete=False)
with _token:
    _token.write("t" * 64)
os.environ["GHIDRA_SERVICE_TOKEN_FILE"] = _token.name
