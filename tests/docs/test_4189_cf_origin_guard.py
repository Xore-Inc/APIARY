#!/usr/bin/env python3
"""Regression test for #4189: only Cloudflare may open the VPS web origin.

Traefik's 80/443 are Docker-published, so the firewalld input rule never sees
them. vps/cloudflare-origin-guard.sh filters them in DOCKER-USER. These tests
render the ruleset without root and check its shape, the list validation, and
that the units and the installer are wired.
"""

import os
import pathlib
import subprocess

REPO = pathlib.Path(__file__).resolve().parents[2]
VPS = REPO / "vps"
GUARD = VPS / "cloudflare-origin-guard.sh"


def _render(list_text, tmp_path, **env):
    lst = tmp_path / "cf.txt"
    lst.write_text(list_text)
    run_env = dict(os.environ, PUBLIC_IF="eth0", **env)
    return subprocess.run(
        ["sh", str(GUARD), "render", str(lst)], capture_output=True, text=True, env=run_env
    )


def _bootstrap():
    return (VPS / "cloudflare-ips-v4.txt").read_text()


def test_bootstrap_list_renders_one_return_per_range(tmp_path):
    res = _render(_bootstrap(), tmp_path)
    assert res.returncode == 0, res.stderr
    ranges = [ln for ln in _bootstrap().splitlines() if ln and not ln.startswith("#")]
    assert len(ranges) >= 10
    for cidr in ranges:
        assert f"-A APIARY-CF-ORIGIN -s {cidr} -j RETURN" in res.stdout
    lines = res.stdout.splitlines()
    assert lines[0] == "*filter" and lines[-1] == "COMMIT"
    # The chain is declared, so a --noflush restore replaces it atomically.
    assert ":APIARY-CF-ORIGIN - [0:0]" in lines


def test_only_public_interface_and_dnat_flows_to_80_443_are_dropped(tmp_path):
    out = _render(_bootstrap(), tmp_path).stdout.splitlines()
    out = out[: out.index("*nat")]
    assert "-A APIARY-CF-ORIGIN ! -i eth0 -j RETURN" in out
    drops = [ln for ln in out if ln.endswith("-j DROP")]
    assert len(drops) == 2
    for port, line in zip(("80", "443"), drops, strict=False):
        assert f"--ctorigdstport {port}" in line
        assert "--ctstate NEW" in line and "--ctstate DNAT" in line
    # Every CF RETURN and the interface RETURN come before the first DROP.
    first_drop = out.index(drops[0])
    returns = [i for i, ln in enumerate(out) if ln.endswith("-j RETURN") and "comment" not in ln]
    assert max(returns) < first_drop
    # The game ports were retired in #4219; the guard never renders them.
    assert not any("25565" in ln or "27015" in ln for ln in out)


def test_everyone_else_is_sent_to_the_token_edge(tmp_path):
    """#4861: before Docker's jump, only on the public interface and address."""
    out = _render(_bootstrap(), tmp_path).stdout.splitlines()
    nat = out[out.index("*nat") :]
    rules = [ln.removeprefix("-A APIARY-CF-DIRECT ") for ln in nat if ln.startswith("-A ")]
    assert rules[:2] == ["! -i eth0 -j RETURN", "-m addrtype ! --dst-type LOCAL -j RETURN"]
    ranges = [ln for ln in _bootstrap().splitlines() if ln and not ln.startswith("#")]
    assert rules[2:-2] == [f"-s {cidr} -j RETURN" for cidr in ranges]
    assert rules[-2:] == [
        "-p tcp --dport 80 -j REDIRECT --to-ports 18480",
        "-p tcp --dport 443 -j REDIRECT --to-ports 18443",
    ]


def test_the_token_edge_ports_take_only_redirected_connections(tmp_path):
    out = _render(_bootstrap(), tmp_path).stdout
    for port in ("18480", "18443"):
        assert (
            f"-A APIARY-CF-EDGE -i eth0 -p tcp --dport {port} -m conntrack ! --ctstate DNAT"
            " -j REJECT --reject-with icmp-admin-prohibited"
        ) in out
    for pairs in ("80", "80:x", "80:18480;443:18443", "a80:18480"):
        assert _render(_bootstrap(), tmp_path, DIRECT_PORTS=pairs).returncode == 2


def test_guard_ports_are_configurable(tmp_path):
    out = _render(_bootstrap(), tmp_path, GUARD_PORTS="443").stdout
    assert out.count("-j DROP") == 1 and "--ctorigdstport 443" in out


def test_broken_lists_are_refused(tmp_path):
    good = _bootstrap()
    for bad in (
        "0.0.0.0/0\n",
        good + "10.0.0.0/4\n",
        good + "300.1.1.1/24\n",
        good + "1.2.3.4\n",
        good + "1.2.3.0/24 extra\n",
        "\n".join(good.splitlines()[:6]) + "\n",
    ):
        res = _render(bad, tmp_path)
        assert res.returncode != 0, bad
        assert "-j DROP" not in res.stdout


def test_units_and_installer_are_wired():
    service = (VPS / "apiary-cf-origin-guard.service").read_text()
    assert "PartOf=docker.service" in service and "WantedBy=docker.service" in service
    assert "ExecStart=/usr/local/libexec/apiary-cf-origin-guard apply" in service
    assert "ExecStop=/usr/local/libexec/apiary-cf-origin-guard rollback" in service
    refresh = (VPS / "apiary-cf-origin-refresh.service").read_text()
    assert "apiary-cf-origin-guard refresh" in refresh
    assert "OnCalendar=" in (VPS / "apiary-cf-origin-refresh.timer").read_text()
    installer = (VPS / "install-cloudflare-origin-guard.sh").read_text()
    assert "/usr/local/libexec/apiary-cf-origin-guard" in installer
    assert "apiary-cf-origin-refresh.timer" in installer
    assert "step_cf_origin_guard" in (REPO / "scripts" / "install-vps.sh").read_text()
