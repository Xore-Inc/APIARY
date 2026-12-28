#!/usr/bin/env python3
"""Every family of events gets country and network for its source (APIARY#4541).

The geoip processors on source.ip ran for sensor and IDS documents only, so an
address that just the network monitors (Zeek, huginn) or the reverse proxy saw
had neither country nor ASN anywhere.
"""

import pathlib
import re

SETUP = (
    pathlib.Path(__file__).resolve().parents[2]
    / "arcane"
    / "home"
    / "honeypot-init"
    / "analysis"
    / "elasticsearch-setup.sh"
)


def _source_geoip_conditions():
    text = SETUP.read_text()
    body = text[text.index("Geo + ASN enrichment for Suricata") :]
    body = body[: body.index("\nJSON\n")]
    found = []
    for block in re.findall(r'"geoip": \{(.*?)\n\s*\}', body, re.S):
        if '"field": "source.ip"' not in block:
            continue
        found.append(
            (
                re.search(r'"target_field": "([^"]+)"', block)[1],
                re.search(r'"if": "([^"]+)"', block)[1],
            )
        )
    return found


def test_source_geo_and_asn_cover_every_family():
    conditions = _source_geoip_conditions()
    assert sorted(target for target, _ in conditions) == ["source.as", "source.geo"]
    for target, condition in conditions:
        families = set(re.findall(r"ctx\.(\w+) != null", condition))
        assert families == {"honeypot", "suricata", "zeek", "huginn", "traefik"}, target
