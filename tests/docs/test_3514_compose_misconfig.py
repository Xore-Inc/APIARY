"""#3514: scripts/check-compose-misconfig.py flags what a compose service must not
grant by accident, passes the repository as it is, and fails closed both ways (an
unlisted finding, a listed entry that matches nothing)."""

import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "ccm", ROOT / "scripts" / "check-compose-misconfig.py"
)
ccm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ccm)


def rules(svc):
    return sorted(rule for rule, _ in ccm.service_findings(svc))


def test_each_rule_fires():
    assert rules({"privileged": True}) == ["C001"]
    assert rules({"network_mode": "host"}) == ["C002"]
    # #4806: a swarm stack joins the host network as a network named `host`.
    assert sorted(r for r, _ in ccm.service_findings({"networks": ["hostnet"]}, {"hostnet"})) == [
        "C002"
    ]
    assert ccm._host_network_keys({"hostnet": {"external": True, "name": "host"}, "es": {}}) == {
        "hostnet"
    }
    assert ccm.service_findings({"networks": {"es": {}}}, {"hostnet"}) == []
    assert rules({"pid": "host", "ipc": "host"}) == ["C003", "C003"]
    assert rules({"volumes": ["/var/run/docker.sock:/var/run/docker.sock"]}) == ["C004"]
    assert rules({"volumes": [{"type": "bind", "source": "/", "target": "/host"}]}) == ["C004"]
    assert rules({"cap_add": ["SYS_ADMIN", "NET_BIND_SERVICE"]}) == ["C005"]
    assert rules({"cap_add": ["CAP_SYS_PTRACE"]}) == ["C005"]
    assert rules({"security_opt": ["seccomp=unconfined"]}) == ["C006"]
    assert rules({"environment": {"DB_PASSWORD": "hunter2"}}) == ["C007"]
    assert rules({"environment": ["API_TOKEN=abc123"]}) == ["C007"]


def test_fine_things_are_not_flagged():
    assert rules({"volumes": ["data:/var/lib/x", "./conf:/etc/x:ro", "/srv/app:/app"]}) == []
    assert (
        rules({"cap_add": ["NET_ADMIN", "NET_RAW"], "security_opt": ["no-new-privileges:true"]})
        == []
    )
    env = {
        "DB_PASSWORD": "${DB_PASSWORD:?set it}",
        "DB_PASSWORD_FILE": "/run/secrets/db",
        "PASS_ACCESS_TOKEN": "true",
        "TOKEN_URL": "https://idp.example/token",
        "EMPTY_SECRET": "",
    }
    assert rules({"environment": env}) == []


def test_repository_passes_and_fails_closed(monkeypatch, capsys):
    assert ccm.main([]) == 0
    real = dict(ccm.ALLOWED)
    monkeypatch.setattr(ccm, "ALLOWED", {})
    assert ccm.main([]) == 1  # unlisted findings fail
    stale = dict(real)
    stale[("docker-compose.sandbox.yml", "nonexistent", "C001")] = "gone"
    monkeypatch.setattr(ccm, "ALLOWED", stale)
    assert ccm.main([]) == 1  # a stale entry fails
    assert "matches nothing" in capsys.readouterr().err
