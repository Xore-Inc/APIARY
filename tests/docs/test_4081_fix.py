"""#4081: the backend API listener must not bind 0.0.0.0.

The honeypot-dashboard-backend stack attaches backend-service to honeynet
(the dashboard's path), honeypot-llm and, through apiary-overlay-attach, the
llm_ollama overlay. A 0.0.0.0 bind answered plain HTTP on every one of those
networks, including the unauthenticated /livez, /readyz, /healthz and
/metrics routes. The listener must be pinned to its honeynet address, and the
healthcheck must probe that same address.
"""

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE = REPO_ROOT / "arcane/home/honeypot-dashboard-backend/compose.yml"


def _service():
    document = yaml.safe_load(COMPOSE.read_text())
    return document["services"]["backend-service"]


def _listen_addr(service):
    for entry in service["environment"]:
        if entry.startswith("LISTEN_ADDR="):
            return entry.split("=", 1)[1]
    raise AssertionError("LISTEN_ADDR is not set on backend-service")


def test_listener_is_not_bound_to_all_interfaces():
    addr = _listen_addr(_service())
    assert not addr.startswith("0.0.0.0"), addr


def test_listener_address_is_the_static_honeynet_address():
    service = _service()
    addr = _listen_addr(service)
    host, _, port = addr.rpartition(":")
    assert port == "8081"
    honeynet = service["networks"]["honeynet"]
    assert honeynet["ipv4_address"] == host


def test_listener_stays_off_the_llm_network_address():
    service = _service()
    # Still attached for outbound Ollama calls; the listener is pinned above.
    assert "honeypot-llm" in service["networks"]
    assert _listen_addr(service).startswith("172.16.6.")


def test_healthcheck_probes_the_bound_address():
    service = _service()
    test = " ".join(service["healthcheck"]["test"])
    host, _, _ = _listen_addr(service).rpartition(":")
    assert f"http://{host}:8081/livez" in test
    assert "127.0.0.1" not in test
