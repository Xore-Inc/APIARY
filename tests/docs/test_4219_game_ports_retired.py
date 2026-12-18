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


def test_traefik_publishes_no_game_ports():
    compose = _read("docker-compose.yml")
    assert '"25565:25565"' not in compose and '"27015:27015/udp"' not in compose
    # The web publishes stay.
    assert '"443:443"' in compose and '"80:80"' in compose


def test_socat_game_forwards_are_gone():
    compose = _read("docker-compose.yml")
    assert "socat-minecraft" not in compose
    assert "socat-game-udp" not in compose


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
