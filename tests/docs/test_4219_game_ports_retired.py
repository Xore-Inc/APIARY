#!/usr/bin/env python3
"""Regression tests for #4219: the VPS game-port forwards are retired.

25565/tcp (Minecraft) and 27015/udp (Source engine) were published by Traefik
and forwarded through two socat containers to homeserver ports where nothing
listened. No maintained, OSI-licensed honeypot met the #4112 onboarding
criteria for either protocol, so the publish, the socat services, the Traefik
entrypoints and the routers are removed, and the probe expects both ports to
be closed.
"""
import pathlib
import re

import yaml

REPO = pathlib.Path(__file__).resolve().parents[2]
VPS = REPO / "vps"


def _compose():
    return yaml.safe_load((VPS / "docker-compose.yml").read_text(encoding="utf-8"))


def test_traefik_publishes_no_game_ports():
    ports = _compose()["services"]["traefik"]["ports"]
    assert not [p for p in ports if "25565" in str(p) or "27015" in str(p)]
    assert "443:443" in ports and "80:80" in ports


def test_socat_game_forwards_are_gone():
    services = _compose()["services"]
    assert "socat-minecraft" not in services
    assert "socat-game-udp" not in services


def test_traefik_static_has_no_game_entrypoints():
    entry = yaml.safe_load((VPS / "traefik" / "traefik.yml").read_text(encoding="utf-8"))["entryPoints"]
    assert "minecraft" not in entry and "game-udp" not in entry


def test_traefik_dynamic_has_no_game_routers():
    text = (VPS / "traefik" / "dynamic.yml").read_text(encoding="utf-8")
    assert "socat-minecraft" not in text and "socat-game-udp" not in text
    assert not re.search(r"^(tcp|udp):\s*$", text, re.M)


def test_probe_expects_game_ports_closed():
    text = (VPS / "test-services.sh").read_text(encoding="utf-8")
    assert "tcp_closed" in text and "25565" in text
    assert "tcp_check  \"Minecraft\"" not in text and "udp_check  \"CS2" not in text
