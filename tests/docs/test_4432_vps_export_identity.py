#!/usr/bin/env python3
"""#4432: the VPS export pull signs with its own Ed25519 service identity.

The refresh script runs once per timer tick on the VPS host with EXPORT_SIGNER
set. These tests drive the real script against a local HTTP server with a
stub signer (to see exactly what is sent), and the real minter with a real key
(to see that what it signs verifies and carries exactly the claims the
dashboard's verifier requires).
"""

from __future__ import annotations

import base64
import json
import os
import pathlib
import shutil
import stat
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "vps/portbridge-manual-blackhole-refresh.sh"
MINTER = REPO / "scripts/service-identity/mint-service-assertion.sh"
ISSUER = REPO / "scripts/service-identity/issue-service-identity.sh"
SERVICE = REPO / "vps/apiary-manual-blackhole-pull.service"
TIMER = REPO / "vps/apiary-manual-blackhole-pull.timer"
INSTALLER = REPO / "vps/install-manual-blackhole-pull.sh"
EXPORT_ROUTE = "/export/portbridge-manual-blackhole.txt"
FAKE_JWS = "aGVhZA.Y2xhaW1z.c2ln"
LIST = "# apiary manual blackhole: 2 active\n192.0.2.10\n198.51.100.7\n"

needs_tools = pytest.mark.skipif(
    not (shutil.which("curl") and shutil.which("sh")), reason="needs sh and curl"
)
needs_openssl = pytest.mark.skipif(
    not (shutil.which("openssl") and shutil.which("bash")), reason="needs openssl and bash"
)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        self.server.requests.append(
            {
                "path": self.path,
                "assertion": self.headers.get("X-Export-Assertion"),
                "token": self.headers.get("X-Export-Token"),
            }
        )
        status, body = self.server.answer
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.requests = []
    srv.answer = (200, LIST)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _signer(tmp_path: pathlib.Path, output: str | None = FAKE_JWS) -> pathlib.Path:
    """A stub minter that records its arguments and prints `output` (or fails)."""
    path = tmp_path / "signer.sh"
    log = tmp_path / "signer.args"
    body = f'printf "%s\\n" "$*" >> "{log}"\n' + (
        f'printf "%s\\n" "{output}"\n' if output is not None else "exit 2\n"
    )
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def _run(tmp_path, port, signer=None, token=None, work=None, prepare=None):
    dest = tmp_path / "blackhole" / "manual.txt"
    dest.parent.mkdir(exist_ok=True)
    if prepare:
        prepare(dest)
    else:
        dest.write_text("203.0.113.5\n")
    env = {
        k: v for k, v in os.environ.items() if k not in ("BLACKHOLE_EXPORT_TOKEN", "EXPORT_SIGNER")
    }
    env.update(
        {
            "MANUAL_BLACKHOLE_URL": f"http://127.0.0.1:{port}{EXPORT_ROUTE}",
            "BLACKHOLE_MANUAL_LIST": str(dest),
            "MANUAL_REFRESH_ONCE": "1",
        }
    )
    if signer:
        env["EXPORT_SIGNER"] = str(signer)
    if token:
        env["BLACKHOLE_EXPORT_TOKEN"] = token
    if work:
        env["MANUAL_WORK_DIR"] = str(work)
    proc = subprocess.run(["sh", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=60)
    return proc, dest.read_text()


@needs_tools
def test_a_signed_pull_sends_the_assertion_alone_and_writes_the_list(tmp_path, server):
    signer = _signer(tmp_path)
    proc, contents = _run(tmp_path, server.server_address[1], signer=signer, token="old-bearer")
    assert proc.returncode == 0, proc.stderr
    assert contents == LIST
    assert server.requests == [{"path": EXPORT_ROUTE, "assertion": FAKE_JWS, "token": None}], (
        "the bearer must never ride with the assertion"
    )
    assert (
        tmp_path / "signer.args"
    ).read_text().strip() == f"vps-export GET {EXPORT_ROUTE} --aud apiary-dashboard:export"
    assert FAKE_JWS not in proc.stderr and "old-bearer" not in proc.stderr


@needs_tools
def test_with_a_private_work_dir_a_planted_symlink_is_replaced_never_followed(tmp_path, server):
    """#4432: the shared volume is writable by another container. The download
    is staged in a root-only directory and renamed over manual.txt, so a
    symlink planted there (or as a temp name) never redirects root's write."""
    victim = tmp_path / "victim.txt"
    victim.write_text("do not touch\n")
    work = tmp_path / "work"
    work.mkdir(mode=0o700)

    def plant(dest):
        dest.symlink_to(victim)
        for pid in range(1, 64):
            (dest.parent / f"manual.txt.tmp.{pid}").symlink_to(victim)

    proc, contents = _run(
        tmp_path, server.server_address[1], signer=_signer(tmp_path), work=work, prepare=plant
    )
    assert proc.returncode == 0, proc.stderr
    dest = tmp_path / "blackhole" / "manual.txt"
    assert not dest.is_symlink() and contents == LIST
    assert stat.S_IMODE(dest.stat().st_mode) == 0o644, (
        "the list keeps the mode the sidecar wrote it with"
    )
    assert victim.read_text() == "do not touch\n"
    assert list(work.iterdir()) == []


@needs_tools
def test_the_signers_own_reason_reaches_the_log(tmp_path, server):
    signer = tmp_path / "signer.sh"
    signer.write_text(
        "#!/bin/sh\necho 'no service identity for vps-export in /x (run issue-service-identity.sh)' >&2\nexit 2\n"
    )
    signer.chmod(0o755)
    proc, _ = _run(tmp_path, server.server_address[1], signer=signer)
    assert proc.returncode == 1 and "signer: no service identity for vps-export" in proc.stderr


@needs_tools
def test_a_signer_that_fails_means_no_request_and_a_failed_run(tmp_path, server):
    proc, contents = _run(tmp_path, server.server_address[1], signer=_signer(tmp_path, output=None))
    assert proc.returncode == 1
    assert server.requests == []
    assert "[E-SIGN-FAILED]" in proc.stderr
    assert contents == "203.0.113.5\n"


@needs_tools
def test_a_signer_printing_junk_is_refused(tmp_path, server):
    proc, _ = _run(
        tmp_path,
        server.server_address[1],
        signer=_signer(tmp_path, output='x" header = "X-Evil: 1'),
    )
    assert proc.returncode == 1 and server.requests == [] and "[E-SIGN-FAILED]" in proc.stderr


@needs_tools
def test_a_refused_assertion_keeps_the_list_and_fails_the_run(tmp_path, server):
    server.answer = (401, "unauthorized")
    proc, contents = _run(tmp_path, server.server_address[1], signer=_signer(tmp_path))
    assert proc.returncode == 1 and "[E-EXPORT-STATUS]" in proc.stderr
    assert contents == "203.0.113.5\n"


@needs_tools
def test_an_empty_export_keeps_the_list_without_failing_the_unit(tmp_path, server):
    server.answer = (200, "")
    proc, contents = _run(tmp_path, server.server_address[1], signer=_signer(tmp_path))
    assert proc.returncode == 0 and "[E-EMPTY-BODY]" in proc.stderr
    assert contents == "203.0.113.5\n"


@needs_tools
def test_removing_the_last_block_clears_the_list(tmp_path, server):
    """#4930: one block, then none. The comment line proves it is a list."""
    header = "# apiary manual blackhole: {} active\n"
    server.answer = (200, header.format(1) + "192.0.2.10\n")
    _, contents = _run(tmp_path, server.server_address[1], signer=_signer(tmp_path))
    assert contents == header.format(1) + "192.0.2.10\n"
    server.answer = (200, header.format(0))
    proc, contents = _run(tmp_path, server.server_address[1], signer=_signer(tmp_path))
    assert proc.returncode == 0 and "(0 addresses)" in proc.stderr
    assert contents == header.format(0)


@needs_tools
def test_no_signer_and_no_bearer_is_refused_without_a_request(tmp_path, server):
    proc, _ = _run(tmp_path, server.server_address[1])
    assert proc.returncode == 1 and server.requests == [] and "[E-NO-EXPORT-TOKEN]" in proc.stderr


def _b64d(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


@needs_openssl
def test_the_real_minter_signs_exactly_the_claims_the_dashboard_verifies(tmp_path):
    ident = tmp_path / "ids"
    env = dict(os.environ, SERVICE_IDENTITY_DIR=str(ident), SERVICE_IDENTITY_ALLOW_NONROOT="1")
    issued = subprocess.run(
        ["bash", str(ISSUER), "vps-export"], env=env, capture_output=True, text=True, check=True
    ).stdout
    kid = next(line.split(": ", 1)[1] for line in issued.splitlines() if line.startswith("kid: "))
    assert "PRIVATE" not in issued, "the issuer printed key material"
    assert stat.S_IMODE((ident / f"{kid}.key").stat().st_mode) == 0o600
    subprocess.run(
        ["bash", str(ISSUER), "vps-export", "--activate", kid],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    token = subprocess.run(
        [
            "bash",
            str(MINTER),
            "vps-export",
            "GET",
            EXPORT_ROUTE,
            "--aud",
            "apiary-dashboard:export",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    head, claims, sig = token.split(".")
    assert json.loads(_b64d(head)) == {"alg": "EdDSA", "typ": "JWT", "kid": kid}
    body = json.loads(_b64d(claims))
    assert sorted(body) == ["aud", "exp", "htm", "htu", "iat", "iss", "jti", "nbf", "sub"]
    assert (body["iss"], body["sub"], body["aud"], body["htm"], body["htu"]) == (
        "vps-export",
        "service:vps-export",
        "apiary-dashboard:export",
        "GET",
        EXPORT_ROUTE,
    )
    assert body["exp"] - body["iat"] == 60 and body["nbf"] == body["iat"] and len(body["jti"]) == 32
    (tmp_path / "in").write_bytes(f"{head}.{claims}".encode())
    (tmp_path / "sig").write_bytes(_b64d(sig))
    subprocess.run(
        [
            "openssl",
            "pkey",
            "-in",
            str(ident / f"{kid}.key"),
            "-pubout",
            "-out",
            str(tmp_path / "pub.pem"),
        ],
        check=True,
        capture_output=True,
    )
    verified = subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            str(tmp_path / "pub.pem"),
            "-rawin",
            "-in",
            str(tmp_path / "in"),
            "-sigfile",
            str(tmp_path / "sig"),
        ],
        capture_output=True,
        text=True,
    )
    assert verified.returncode == 0, verified.stdout + verified.stderr


@needs_openssl
def test_the_minter_refuses_paths_outside_the_two_shapes(tmp_path):
    env = dict(os.environ, SERVICE_IDENTITY_DIR=str(tmp_path))
    for path in ["/export/../api/v1/x", "/export/a b", "/auth/login", "/export/x?y=1"]:
        proc = subprocess.run(
            ["bash", str(MINTER), "vps-export", "GET", path],
            env=env,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 2 and "bad path" in proc.stderr, path


def test_the_issuer_knows_the_caller():
    assert "vps-export" in ISSUER.read_text()


def test_the_unit_runs_on_the_host_with_the_signer_and_no_secret():
    unit = SERVICE.read_text()
    assert "Type=oneshot" in unit and "MANUAL_REFRESH_ONCE=1" in unit
    assert "EXPORT_SIGNER=/usr/local/libexec/apiary/mint-service-assertion.sh" in unit
    assert "EXPORT_AUDIENCE=apiary-dashboard:export" in unit
    assert "BLACKHOLE_EXPORT_TOKEN" not in unit and "NoNewPrivileges=yes" in unit
    assert (
        "ProtectSystem=strict" in unit
        and "MANUAL_WORK_DIR=/var/lib/apiary-manual-blackhole" in unit
    )
    assert (
        "StateDirectoryMode=0700" in unit
        and "MemoryMax=128M" in unit
        and "CapabilityBoundingSet=\n" in unit
    )
    timer = TIMER.read_text()
    assert "OnUnitActiveSec=5min" in timer and "WantedBy=timers.target" in timer


def test_the_installer_installs_without_handling_the_key():
    text = INSTALLER.read_text()
    assert "systemctl enable --now apiary-manual-blackhole-pull.timer" in text
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    assert "service-identities" not in code, "the installer must not touch the private key"
    assert "BLACKHOLE_EXPORT_TOKEN" not in code
    assert "DASHBOARD_CANDIDATE_HOST" in code and "DASHBOARD_CANDIDATE_PORT" in code, (
        "the URL must follow the VPS .env (#3648)"
    )
    # #3595: portbridge (the vps-portbridge stack, and the Compose rollback)
    # mounts this volume at /blackhole; test_3595_vps_portbridge_stack.py
    # holds the stack to it.
    assert "docker volume inspect vps_portbridge-blackhole" in code, (
        "the list directory must be the volume portbridge mounts at /blackhole"
    )
    assert "ReadWritePaths=" in code and "--refresh" in code


def test_deploy_refreshes_the_libexec_copies():
    text = (REPO / ".github/workflows/deploy.yml").read_text()
    assert "install-manual-blackhole-pull.sh --refresh" in text
