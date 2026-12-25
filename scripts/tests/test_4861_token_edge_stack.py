"""The token listener on the VPS holds one capability and one folder (#4861)."""

import pathlib
import re

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_ports_match_the_guard_and_nothing_else_is_reachable():
    edge = yaml.safe_load((ROOT / "swarm/stacks/token-edge/stack.yml").read_text())["services"][
        "edge"
    ]
    assert edge["cap_drop"] == ["ALL"] and edge["cap_add"] == ["NET_BIND_SERVICE"]
    assert edge["read_only"] is True and "ports" not in edge
    assert [(v["target"], v["read_only"]) for v in edge["volumes"]] == [("/run/secrets/edge", True)]
    assert "@sha256:" in edge["image"]
    guard = (ROOT / "vps/cloudflare-origin-guard.sh").read_text()
    redirect = re.search(r"DIRECT_PORTS:-80:(\d+) 443:(\d+)", guard).groups()
    listen = (edge["environment"]["EDGE_HTTP"], edge["environment"]["EDGE_HTTPS"])
    assert all(
        spec.endswith(f",tcp4/0.0.0.0:{port}") for spec, port in zip(listen, redirect, strict=True)
    )
