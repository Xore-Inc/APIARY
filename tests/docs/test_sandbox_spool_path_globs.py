#!/usr/bin/env python3
"""The purge and analysis-request path units share one spool directory.

Each must watch only its own file type. With DirectoryNotEmpty on the shared
directory, a waiting *.request re-triggered the purge service (which only
drains *.purge) about ten times a second, and the start limit that used to
stop that loop was removed by #4124.
"""

import configparser
import pathlib

SANDBOX = pathlib.Path(__file__).resolve().parents[2] / "sandbox"
SPOOL = "/var/lib/honeypot-sandbox/requests/pending"


def _path_section(name):
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.optionxform = str
    cp.read(SANDBOX / name)
    return dict(cp["Path"])


def test_purge_unit_matches_only_purge_markers():
    path = _path_section("honeypot-sandbox-purge.path")
    assert path.get("PathExistsGlob") == f"{SPOOL}/*.purge"
    assert "DirectoryNotEmpty" not in path
    assert path["Unit"] == "honeypot-sandbox-purge.service"


def test_request_unit_matches_only_analysis_requests():
    path = _path_section("honeypot-sandbox-web-requests.path")
    assert path.get("PathExistsGlob") == f"{SPOOL}/*.request"
    assert "DirectoryNotEmpty" not in path
    assert path["Unit"] == "honeypot-sandbox-web-requests.service"


def test_scripts_drain_the_same_suffixes():
    assert 'PENDING.glob("*.purge")' in (SANDBOX / "honeypot-sandbox-purge.py").read_text()
    assert '"$pending"/*.request' in (SANDBOX / "process-web-requests.sh").read_text()
