"""#4081: the backend API listener must not bind 0.0.0.0.

The honeypot-dashboard-backend stack attaches backend-service to honeynet
(the dashboard's path), honeypot-llm and, through apiary-overlay-attach, the
llm_ollama overlay. A 0.0.0.0 bind answered plain HTTP on every one of those
networks, including the unauthenticated /livez, /readyz, /healthz and
/metrics routes. The listener must be pinned to its honeynet address, and the
healthcheck must probe that same address.

Plain text checks, no YAML parser: the CI docs job installs only pytest.
"""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE = (REPO_ROOT / "arcane/home/honeypot-dashboard-backend/compose.yml").read_text()


def _listen_addr():
    match = re.search(r"^\s*-\s*LISTEN_ADDR=([^\s#]+)\s*$", COMPOSE, re.MULTILINE)
    assert match, "LISTEN_ADDR is not set on backend-service"
    return match.group(1)


def test_listener_is_not_bound_to_all_interfaces():
    assert not _listen_addr().startswith("0.0.0.0"), _listen_addr()


def test_listener_address_is_the_static_honeynet_address():
    host, _, port = _listen_addr().rpartition(":")
    assert port == "8081"
    assert re.search(rf"ipv4_address:\s*{re.escape(host)}\b", COMPOSE), host


def test_listener_stays_off_the_llm_network_address():
    # honeypot-llm stays attached for outbound Ollama calls; the listener is
    # pinned to the honeynet address above, so it is not on that network.
    assert re.search(r"^\s*honeypot-llm:\s*$", COMPOSE, re.MULTILINE)
    assert _listen_addr().startswith("172.16.6.")


def test_healthcheck_probes_the_bound_address():
    host, _, _ = _listen_addr().rpartition(":")
    assert f"http://{host}:8081/livez" in COMPOSE
    healthcheck = COMPOSE[COMPOSE.index("    healthcheck:") :]
    healthcheck = healthcheck[: healthcheck.index("start_period")]
    assert "127.0.0.1" not in healthcheck
