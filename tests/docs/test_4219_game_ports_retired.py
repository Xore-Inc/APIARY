#!/usr/bin/env python3
"""Regression tests for #4219: the VPS game-port forwards are retired.

25565/tcp (Minecraft) and 27015/udp (Source engine) were published by Traefik
and forwarded through two socat containers to homeserver ports where nothing
listened. No maintained, OSI-licensed honeypot met the #4112 onboarding
criteria for either protocol, so the publish, the socat services, the Traefik
entrypoints and the routers are removed, and the probe expects 25565 closed.

Plain-text checks only: the CI runner does not install PyYAML.
"""

import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parents[2]
VPS = REPO / "vps"


def _read(*parts):
    return (VPS.joinpath(*parts)).read_text(encoding="utf-8")


def test_no_vps_stack_publishes_or_forwards_game_ports():
    published = []
    for stack in sorted((REPO / "swarm/stacks").glob("vps-*/stack.yml")):
        text = stack.read_text(encoding="utf-8")
        assert "socat-minecraft" not in text and "socat-game-udp" not in text, stack
        published += re.findall(r"published: (\d+)", text)
    assert "25565" not in published and "27015" not in published
    # The web publishes stay.
    assert "443" in published and "80" in published


def test_traefik_static_has_no_game_entrypoints():
    static = _read("traefik", "traefik.yml")
    assert not re.search(r"^  (minecraft|game-udp):\s*$", static, re.M)
    assert ":25565" not in static and ":27015" not in static


def test_traefik_dynamic_has_no_game_routers():
    text = _read("traefik", "dynamic.yml")
    assert "socat-minecraft" not in text and "socat-game-udp" not in text
    assert not re.search(r"^(tcp|udp):\s*$", text, re.M)


def test_probe_expects_game_ports_closed():
    text = _read("test-services.sh")
    assert "tcp_closed" in text and "25565" in text
    assert 'tcp_check  "Minecraft"' not in text and 'udp_check  "CS2' not in text
