#!/usr/bin/env python3
"""Create/refresh the Elasticsearch roles and users of #3981 on the homeserver.

Runs as root on the homeserver. Reads ops/elasticsearch/security.json (roles
and users, never passwords), keeps one generated password per user in
/etc/apiary/es-security/users/<user>.pass (0600, created when missing, never
printed), and PUTs every role and user over TLS, verified against the APIARY CA.
Elasticsearch has no host port, so the tool runs itself in a throwaway container
on the `apiary-es` overlay and talks to https://elasticsearch:9200 there
(`overlay_command`), with the same files bind-mounted, so the passwords and curl
configs land on the host. ES_PROVISION_ADDR=<host>:<port> skips the container.
Idempotent: re-running re-applies the same definitions and passwords.

Users flagged host_curlrc also get /etc/apiary/es-clients/<user>.curlrc
(0600, `user = "<name>:<password>"`) for host tools that run curl with -K.

Authentication: as apiary-admin once that user exists; --bootstrap uses the
stage-1 anonymous superuser to create it (and everything else) the first time.

  sudo python3 -I scripts/es-security-provision.py [--config FILE] [--bootstrap]
  sudo python3 -I scripts/es-security-provision.py --check   # authenticate as every user
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
USERS_DIR = Path(os.environ.get("ES_SECURITY_USERS_DIR", "/etc/apiary/es-security/users"))
CLIENTS_DIR = Path(os.environ.get("ES_CLIENTS_DIR", "/etc/apiary/es-clients"))
CA = os.environ.get("ES_CA_CERT", "/etc/apiary/es-ca.crt")
SNI = "elasticsearch"

# #4892: the pinned image the other ES host tools use on apiary-es
# (sensor-freshness-watch.service); internal network, nothing is fetched.
OVERLAY_NETWORK = "apiary-es"
OVERLAY_ADDR = "elasticsearch:9200"
OVERLAY_IMAGE = (
    "ghcr.io/xore-inc/base-python:3.15-alpine"
    "@sha256:31a5aef6af9db17f5ce5395e814538a765ad2bcbf9328c335444e3784bc72165"
)


def overlay_command(config: Path, flags: list[str]) -> list[str]:
    """`docker run` that re-runs this tool on the apiary-es overlay (#4892).

    Same script, same config, same password and curl-config directories (read
    and written in place as root), the CA read-only; ES is the stack's service
    under its alias. Nothing secret is on the command line: the passwords are
    files in the mounted directories.
    """
    script = Path(__file__).resolve()
    return [
        "docker", "run", "--rm", "--user", "0:0", "--network", OVERLAY_NETWORK,
        "--read-only", "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
        "--security-opt", "no-new-privileges",
        "--mount", f"type=bind,source={script},target=/w/es-security-provision.py,readonly",
        "--mount", f"type=bind,source={config.resolve()},target=/w/security.json,readonly",
        "--mount", f"type=bind,source={USERS_DIR},target={USERS_DIR}",
        "--mount", f"type=bind,source={CLIENTS_DIR},target={CLIENTS_DIR}",
        "--mount", f"type=bind,source={CA},target={CA},readonly",
        "-e", f"ES_PROVISION_ADDR={OVERLAY_ADDR}",
        "-e", f"ES_SECURITY_USERS_DIR={USERS_DIR}",
        "-e", f"ES_CLIENTS_DIR={CLIENTS_DIR}",
        "-e", f"ES_CA_CERT={CA}",
        OVERLAY_IMAGE,
        "python3", "-I", "/w/es-security-provision.py", "--config", "/w/security.json", *flags,
    ]  # fmt: skip


class Es:
    def __init__(self, addr: tuple[str, int], auth: str | None) -> None:
        self.addr, self.auth = addr, auth
        # Hostname check + CA verification (PROTOCOL_TLS_CLIENT defaults);
        # ES 9 speaks TLS 1.2/1.3 only, so refuse anything older outright.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_verify_locations(cafile=CA)
        self.ctx = ctx

    def call(
        self, method: str, path: str, body: dict | None = None, auth: str | None = None
    ) -> tuple[int, dict]:
        sock = socket.create_connection(self.addr, timeout=30)
        tls = self.ctx.wrap_socket(sock, server_hostname=SNI)
        conn = http.client.HTTPConnection(SNI, timeout=30)
        conn.sock = tls
        headers = {"Content-Type": "application/json"}
        token = auth if auth is not None else self.auth
        if token:
            headers["Authorization"] = "Basic " + token
        conn.request(
            method, path, body=json.dumps(body) if body is not None else None, headers=headers
        )
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        try:
            return resp.status, json.loads(raw or b"{}")
        except ValueError:
            return resp.status, {"raw": raw[:200].decode("utf-8", "replace")}


def basic(user: str, password: str) -> str:
    return base64.b64encode(f"{user}:{password}".encode()).decode()


def password_for(user: str) -> str:
    USERS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = USERS_DIR / f"{user}.pass"
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_urlsafe(32))
    os.chmod(path, 0o600)
    return path.read_text().strip()


def write_curlrc(user: str, password: str) -> None:
    CLIENTS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = CLIENTS_DIR / f"{user}.curlrc"
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(f'user = "{user}:{password}"\n')
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--config", default=str(ROOT / "ops/elasticsearch/security.json"))
    ap.add_argument(
        "--bootstrap",
        action="store_true",
        help="authenticate anonymously (stage 1 only) instead of as apiary-admin",
    )
    ap.add_argument(
        "--check", action="store_true", help="authenticate as every user, change nothing"
    )
    ap.add_argument(
        "--bootstrap-elastic",
        action="store_true",
        help="fresh install: authenticate as elastic with the password in USERS_DIR/elastic.pass",
    )
    args = ap.parse_args(argv)
    if os.geteuid() != 0 and not os.environ.get("ES_SECURITY_USERS_DIR"):
        raise SystemExit("run as root (the password files are root 0600)")
    spec = json.loads(Path(args.config).read_text())
    override = os.environ.get("ES_PROVISION_ADDR", "")
    if not override:
        # Run where `elasticsearch` resolves.
        USERS_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        CLIENTS_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        flags = [
            f
            for f, on in (
                ("--bootstrap", args.bootstrap),
                ("--check", args.check),
                ("--bootstrap-elastic", args.bootstrap_elastic),
            )
            if on
        ]
        return subprocess.run(overlay_command(Path(args.config), flags), check=False).returncode
    host, _, port = override.rpartition(":")
    admin = (
        None
        if args.bootstrap or args.bootstrap_elastic
        else basic("apiary-admin", password_for("apiary-admin"))
    )
    if args.bootstrap_elastic:
        admin = basic("elastic", password_for("elastic"))
    es = Es((host, int(port)), admin)
    failures = 0
    if args.check:
        for user in spec["users"]:
            status, doc = es.call(
                "GET", "/_security/_authenticate", auth=basic(user, password_for(user))
            )
            ok = status == 200 and doc.get("username") == user
            failures += not ok
            print(f"{'ok ' if ok else 'BAD'} {user:28} {status} roles={doc.get('roles')}")
        return 1 if failures else 0
    for name, role in spec["roles"].items():
        status, doc = es.call("PUT", f"/_security/role/{name}", role)
        failures += status != 200
        print(f"role {name:28} {status}" + ("" if status == 200 else f" {doc}"))
    for user, entry in spec["users"].items():
        password = password_for(user)
        body = {
            "password": password,
            "roles": entry["roles"],
            "metadata": {"apiary_consumer": entry.get("consumer", ""), "issue": "3981"},
        }
        status, doc = es.call("PUT", f"/_security/user/{user}", body)
        failures += status != 200
        print(
            f"user {user:28} {status}"
            + ("" if status == 200 else f" {doc.get('error', {}).get('type')}")
        )
        if entry.get("host_curlrc"):
            write_curlrc(user, password)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
