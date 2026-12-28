#!/usr/bin/env python3
"""elasticsearch-setup.sh must not clear a configured geoip-honeypot pipeline.

Run by hand without ES_HOME_NET/PUBLIC_IP (outside the honeypot-init Compose
service), the script installed geoip-honeypot with home_net=[] and
public_ip="" for ten hours on 2026-11-30/12-01. It now refuses when a value is
empty here but set in the live pipeline. curl is replaced by a stub, so no
Elasticsearch is needed.
"""

import os
import pathlib
import subprocess

REPO = pathlib.Path(__file__).resolve().parents[2]
SETUP = REPO / "arcane" / "home" / "honeypot-init" / "analysis" / "elasticsearch-setup.sh"
LIVE = '{"geoip-honeypot":{"processors":[{"script":{"params":{"home_net":["192.0.2.1"],"public_ip":"192.0.2.1"}}}]}}'

STUB = """#!/bin/sh
echo "$*" >> "$FAKE_CURL_LOG"
case "$*" in
  *PUT*) echo '{"acknowledged":true}' ;;
  *"_ingest/pipeline/geoip-honeypot"*) printf '%s' "$FAKE_GEOIP" ;;
  *) echo '{"acknowledged":true}' ;;
esac
"""


def _run(tmp_path, live, **env):
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    stub = bindir / "curl"
    stub.write_text(STUB)
    stub.chmod(0o755)
    log = tmp_path / "curl.log"
    log.write_text("")
    run_env = {k: v for k, v in os.environ.items() if k not in ("ES_HOME_NET", "PUBLIC_IP")}
    run_env.update(
        PATH=f"{bindir}:{os.environ['PATH']}", FAKE_CURL_LOG=str(log), FAKE_GEOIP=live, **env
    )
    res = subprocess.run(
        ["sh", str(SETUP)], capture_output=True, text=True, env=run_env, timeout=120
    )
    puts = [
        ln
        for ln in log.read_text().splitlines()
        if "-X PUT" in ln and "_ingest/pipeline/geoip-honeypot" in ln
    ]
    return res, puts


def test_refuses_to_clear_live_home_net(tmp_path):
    res, puts = _run(tmp_path, LIVE)
    assert res.returncode == 1
    assert "refusing to clear" in res.stderr
    assert puts == []


def test_refuses_to_clear_live_public_ip(tmp_path):
    res, puts = _run(tmp_path, LIVE, ES_HOME_NET="192.0.2.1")
    assert res.returncode == 1 and "PUBLIC_IP is empty" in res.stderr
    assert puts == []


def test_installs_with_values_or_on_a_fresh_cluster(tmp_path):
    res, puts = _run(tmp_path, LIVE, ES_HOME_NET="192.0.2.1", PUBLIC_IP="192.0.2.1")
    assert res.returncode == 0, res.stderr[-500:]
    assert len(puts) == 1
    res, puts = _run(tmp_path, "")  # no pipeline yet: empty values are allowed
    assert res.returncode == 0, res.stderr[-500:]
    assert len(puts) == 1


def test_explicit_override(tmp_path):
    res, puts = _run(tmp_path, LIVE, ES_SETUP_ALLOW_EMPTY_HOME_NET="1")
    assert res.returncode == 0, res.stderr[-500:]
    assert len(puts) == 1


def test_private_addresses_alone_are_not_our_public_ones(tmp_path):
    private = "192.168.7.0/24, 10.9.0.0/24,fd00::/8"
    res, puts = _run(tmp_path, "{}", ES_HOME_NET=private)
    assert res.returncode == 1 and puts == []
    assert "private addresses only" in res.stderr
    for more in (
        {"PUBLIC_IP": "192.0.2.1"},
        {"ES_HOME_NET": f"{private},192.0.2.0/29"},
        {"ES_SETUP_ALLOW_EMPTY_HOME_NET": "1"},
    ):
        res, puts = _run(tmp_path, "{}", **{"ES_HOME_NET": private, **more})
        assert puts, res.stderr
