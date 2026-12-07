#!/usr/bin/env python3
"""Create/refresh the Elasticsearch roles and users of #3981 on the homeserver.

Runs as root on the homeserver. Reads ops/elasticsearch/security.json (roles
and users, never passwords), keeps one generated password per user in
/etc/apiary/es-security/users/<user>.pass (0600, created when missing, never
printed), and PUTs every role and user through the shim's end-to-end TLS port
(hp-elasticsearch-shim:9243, verified against the APIARY CA with SNI
`elasticsearch`). The shim's address is the one on `apiary-es-clients` (then
`honeypot-llm-data`); the Swarm overlay address is tried last because the host
cannot reach it (#4328), and ES_PROVISION_ADDR=<ip>:9243 still overrides.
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


# Networks the shim sits on, in the order a host process should try them. The
# host's root namespace reaches the bridges (`apiary-es-clients` is the one every
# consumer uses, `honeypot-llm-data` the llm-worker's) but not the Swarm overlay
# `apiary-es`, whose address is only routable from inside the overlay. Docker
# lists networks alphabetically, so the first address is the overlay's: taking
# it dials an address nothing on the host can reach and times out (#4328).
SHIM_NETWORK_PREFERENCE = ("apiary-es-clients", "honeypot-llm-data")
SHIM_PORT = 9243
CONNECT_TIMEOUT = 5


def shim_candidates(networks: dict[str, dict]) -> list[tuple[str, str]]:
    """(network, ip) pairs from `docker inspect` network settings, best first.

    The preferred bridges come first in SHIM_NETWORK_PREFERENCE order, then any
    other network by name; the overlay goes last, since the host cannot dial it.
    Networks without an address (stopped container) are skipped.
    """
    named = [(name, (cfg or {}).get("IPAddress", "")) for name, cfg in networks.items()]
    named = [(name, ip) for name, ip in named if ip]

    def rank(item: tuple[str, str]) -> tuple[int, str]:
        name = item[0]
        if name in SHIM_NETWORK_PREFERENCE:
            return (0, f"{SHIM_NETWORK_PREFERENCE.index(name):02d}")
        return (2, name) if name == "apiary-es" else (1, name)

    return sorted(named, key=rank)


def pick_address(candidates: list[tuple[str, str]], connect=None) -> tuple[str, int]:
    """The first candidate that accepts a TCP connection on the shim's TLS port.

    Raises SystemExit naming every network and address that was dialled and why
    it failed, so a run that cannot reach the shim says which addresses it tried
    instead of dying later with a bare TimeoutError.
    """
    if not candidates:
        raise SystemExit("hp-elasticsearch-shim has no address on any network (is it running?)")
    connect = connect or (
        lambda addr: socket.create_connection(addr, timeout=CONNECT_TIMEOUT).close()
    )
    tried = []
    for network, ip in candidates:
        try:
            connect((ip, SHIM_PORT))
        except OSError as exc:
            tried.append(f"{network} {ip}:{SHIM_PORT} ({type(exc).__name__}: {exc})")
            continue
        return ip, SHIM_PORT
    raise SystemExit(
        "cannot reach hp-elasticsearch-shim from this host; dialled "
        + "; ".join(tried)
        + ". Run on the homeserver as root, or set ES_PROVISION_ADDR=<ip>:9243."
    )


def shim_address() -> tuple[str, int]:
    override = os.environ.get("ES_PROVISION_ADDR", "")
    if override:
        host, _, port = override.rpartition(":")
        return host, int(port)
    out = subprocess.run(
        ["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", "hp-elasticsearch-shim"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return pick_address(shim_candidates(json.loads(out or "{}")))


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
    args = ap.parse_args(argv)
    if os.geteuid() != 0 and not os.environ.get("ES_SECURITY_USERS_DIR"):
        raise SystemExit("run as root (the password files are root 0600)")
    spec = json.loads(Path(args.config).read_text())
    addr = shim_address()
    admin = None if args.bootstrap else basic("apiary-admin", password_for("apiary-admin"))
    es = Es(addr, admin)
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
