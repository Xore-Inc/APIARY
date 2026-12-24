#!/usr/bin/env python3
"""Regression test for #2329: the backend must reach the Ollama it is told to use.

/api/v1/llm-search (llm_search.rs) answers {"available": false} forever when
either half is missing: OLLAMA_URL on the backend, or the network that carries
the `ollama` alias (Docker aliases are per network). A loopback host would pass
llm_search.rs's own check and still name the backend's container.

The two halves live in different stacks, so nothing else fails when one of them
is renamed.
"""

import pathlib
import sys
import urllib.parse

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ops/swarm"))
import module_pins  # noqa: E402


def _stack(name):
    return yaml.safe_load(module_pins.stack_text(ROOT, name) or "")


def _network_names(stack_name, stack, service):
    """key in the service -> deployed network name"""
    names = {}
    for key in service["networks"]:
        body = stack["networks"][key] or {}
        names[key] = body.get("name") or f"{stack_name}_{key}"
    return names


def test_backend_and_ollama_share_the_network_with_the_alias():
    backend_stack, llm_stack = _stack("backend-api"), _stack("llm")
    backend, ollama = backend_stack["services"]["api"], llm_stack["services"]["ollama"]
    url = urllib.parse.urlsplit(backend["environment"]["OLLAMA_URL"])
    assert (url.scheme, url.path, url.query, url.username) == ("http", "", "", None)

    carrying = {
        name
        for key, name in _network_names("llm", llm_stack, ollama).items()
        if url.hostname in (ollama["networks"][key] or {}).get("aliases", [])
    }
    assert carrying, f"no network of the llm stack carries the alias {url.hostname!r}"
    joined = _network_names("backend-api", backend_stack, backend)
    shared = [key for key, name in joined.items() if name in carrying]
    assert shared, f"the backend joins {sorted(joined.values())}, not {sorted(carrying)}"
    assert all(backend_stack["networks"][key].get("external") is True for key in shared)


def test_ollama_listens_on_the_port_the_backend_uses():
    url = urllib.parse.urlsplit(
        _stack("backend-api")["services"]["api"]["environment"]["OLLAMA_URL"]
    )
    ollama = _stack("llm")["services"]["ollama"]
    host = str((ollama.get("environment") or {}).get("OLLAMA_HOST", ""))
    assert host.rpartition(":")[2] in ("", str(url.port))
    assert url.port == 11434


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
