#!/usr/bin/env python3
"""Mint, fetch, check and retire self-test canarytokens for the benchmark (APIARY#4522).

Every token this script mints is a self-test token (`self_test: true`): its
fires land in `canary-selftest-v1-*`, never in `honeypot-v2-*`, so a benchmark
can neither alert nor skew a statistic. Retire every token when the run is over.

It talks to the API backend (`hp-apiary-backend`) as a signed actor, the same
way a dashboard does: `x-service-token` plus an Ed25519 `x-actor-assertion`.
Use the dev credential pair (#3866, apiary-dashboard `scripts/dev-credentials.sh`).
The backend marks that actor as `dev:` and the production key never leaves
the homeserver. Reach the backend through `dev-backend-tunnel.sh` or any
other route to its port 8081. Secrets are read from 0600 files only.

  canary-benchmark.py mint TYPE [--memo M] [--image PNG]  -> the minted record as JSON
  canary-benchmark.py carrier ID OUT_DIR                   -> the file a victim would open
  canary-benchmark.py fires ID                             -> the token's self-test fires
  canary-benchmark.py retire ID                            -> the retired record

Environment:
  CANARY_BENCH_BACKEND_URL      default http://127.0.0.1:8081
  CANARY_BENCH_TOKEN_FILE       default ~/.config/apiary/dev-service-token
  CANARY_BENCH_KEY_FILE         default ~/.config/apiary/dev-actor-signing-key.pem
  CANARY_BENCH_AUDIENCE         default apiary-backend:api
  CANARY_BENCH_ACTOR            default canary-benchmark

Carriers: upstream builds the PDF, .docx, .xlsx, folder zip and QR PNG, and
`carrier` downloads those. A `web_image` token is an image URL, so its carrier
is an HTML page that loads the image, written here. `--image` lets you pick the
image; the default is a 1x1 PNG generated on the spot, so there is no external
file and nothing captured is used. A `web` or `dns` token is a URL or a
hostname with nothing to download: its carrier is a Windows Internet Shortcut
(`.url`) to the URL (`http://<hostname>/` for `dns`), and the path is printed
together with the URL for a URL run.
"""

from __future__ import annotations

import argparse
import base64
import html
import http.client
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import zlib
from pathlib import Path

ISSUER = "apiary-dashboard"
LIFETIME_SECS = 60
CONFIG = Path.home() / ".config" / "apiary"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def secret_file(env: str, default: Path) -> Path:
    path = Path(os.environ.get(env, str(default))).expanduser()
    mode = path.stat().st_mode & 0o777
    if mode & 0o077:
        sys.exit(f"{path} is mode {mode:o}; a secret file must be 0600")
    return path


def sign(key: Path, message: bytes) -> bytes:
    """Ed25519 over `message` with openssl, so the script needs no Python package."""
    with tempfile.NamedTemporaryFile() as data:
        data.write(message)
        data.flush()
        return subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", data.name],
            check=True,
            capture_output=True,
        ).stdout


def assertion(method: str, path: str) -> str:
    """The actor assertion the backend verifies (trust.rs): one per request, `jti` used once."""
    now = int(time.time())
    actor = os.environ.get("CANARY_BENCH_ACTOR", "canary-benchmark")
    claims = {
        "sub": actor,
        "username": actor,
        "role": "admin",
        "aud": os.environ.get("CANARY_BENCH_AUDIENCE", "apiary-backend:api"),
        "iss": ISSUER,
        "iat": now,
        "nbf": now,
        "exp": now + LIFETIME_SECS,
        "jti": b64url(secrets.token_bytes(16)),
        "htm": method,
        "htu": urllib.parse.urlsplit(path).path,
    }
    header = b64url(b'{"alg":"EdDSA","typ":"JWT"}')
    signing_input = f"{header}.{b64url(json.dumps(claims, separators=(',', ':')).encode())}"
    key = secret_file("CANARY_BENCH_KEY_FILE", CONFIG / "dev-actor-signing-key.pem")
    return f"{signing_input}.{b64url(sign(key, signing_input.encode()))}"


def backend() -> tuple[str, str, int]:
    """The backend's scheme, host and port. Only http(s) to a host the operator
    configured: this script never follows a URL it was handed by a response."""
    base = urllib.parse.urlsplit(
        os.environ.get("CANARY_BENCH_BACKEND_URL", "http://127.0.0.1:8081")
    )
    if base.scheme not in ("http", "https") or not base.hostname or base.path not in ("", "/"):
        sys.exit("CANARY_BENCH_BACKEND_URL must be http(s)://host[:port]")
    return base.scheme, base.hostname, base.port or (443 if base.scheme == "https" else 80)


def call(method: str, path: str, body: dict | None = None) -> tuple[int, bytes, str]:
    scheme, host, port = backend()
    token = secret_file("CANARY_BENCH_TOKEN_FILE", CONFIG / "dev-service-token").read_text().strip()
    headers = {"x-service-token": token, "x-actor-assertion": assertion(method, path)}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["content-type"] = "application/json"
    connection = (http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection)(
        host, port, timeout=60
    )
    try:
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        return response.status, response.read(), response.getheader("content-type", "")
    finally:
        connection.close()


def ok(status: int, payload: bytes, _content_type: str, what: str) -> bytes:
    if status != 200:
        sys.exit(f"{what}: HTTP {status}: {payload.decode(errors='replace')[:300]}")
    return payload


def tiny_png() -> bytes:
    """A 1x1 opaque PNG, built here so the carrier holds nothing external."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        )

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(b"\x00\x4a\x7a\x9c"))
        + chunk(b"IEND", b"")
    )


def mint(args: argparse.Namespace) -> None:
    body: dict = {
        "token_type": args.type,
        "memo": args.memo or f"bench {args.type} {time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}",
        "self_test": True,
    }
    if args.type == "web_image":
        image = Path(args.image).read_bytes() if args.image else tiny_png()
        body.update(
            file_base64=base64.b64encode(image).decode(),
            file_name="pixel.png",
            file_content_type="image/png",
        )
    record = json.loads(ok(*call("POST", "/api/v1/canarytokens", body), "mint"))
    if record.get("self_test") is not True:
        sys.exit(
            f"mint: the backend did not mark {record.get('id')} as a self-test token; retire it by hand"
        )
    print(json.dumps(record, indent=2))


TOKEN_ID = re.compile(r"[A-Za-z0-9]{8,64}")


def token_id(value: str) -> str:
    """A canarytoken id as upstream mints them, so it is safe in a path and a file name."""
    if not TOKEN_ID.fullmatch(value):
        raise argparse.ArgumentTypeError(f"not a canarytoken id: {value!r}")
    return value


def record_of(token: str) -> dict:
    listing = json.loads(ok(*call("GET", "/api/v1/canarytokens"), "list"))
    rows = listing.get("tokens", listing) if isinstance(listing, dict) else listing
    for row in rows:
        if row.get("id") == token:
            return row
    sys.exit(f"no token {token}")


def carrier(args: argparse.Namespace) -> None:
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    record = record_of(args.id)
    if record.get("token_type") == "web_image":
        url = html.escape(record["token_url"], quote=True)
        page = out / f"canary-{args.id[:12]}.html"
        page.write_text(
            '<!doctype html>\n<html><head><meta charset="utf-8"><title>Quarterly figures</title></head>\n'
            f'<body><h1>Quarterly figures</h1><p>Loading chart&hellip;</p><img src="{url}" alt="chart"></body></html>\n'
        )
        print(page)
        return
    kind_of = record.get("token_type")
    if kind_of in ("web", "dns"):
        url = record["token_url"] if kind_of == "web" else f"http://{record['hostname']}/"
        if not re.fullmatch(r"https?://[^\s\r\n]+", url):
            sys.exit(f"carrier: {args.id} has no usable URL")
        shortcut = out / f"canary-{args.id[:12]}.url"
        shortcut.write_text(f"[InternetShortcut]\r\nURL={url}\r\n")
        print(shortcut)
        print(url)
        return
    status, payload, kind = call(
        "GET", f"/api/v1/canarytokens/{urllib.parse.quote(args.id)}/download"
    )
    ok(status, payload, kind, "download")
    suffix = {"application/pdf": ".pdf", "application/zip": ".zip", "image/png": ".png"}.get(
        kind.split(";")[0].strip(), ""
    )
    if not suffix:
        suffix = {"ms_word": ".docx", "ms_excel": ".xlsx"}.get(record.get("token_type", ""), ".bin")
    path = out / f"canary-{args.id[:12]}{suffix}"
    path.write_bytes(payload)
    print(path)


def fires(args: argparse.Namespace) -> None:
    query = urllib.parse.urlencode({"token": args.id, "size": 100})
    print(
        json.dumps(
            json.loads(ok(*call("GET", f"/api/v1/canarytokens/self-tests?{query}"), "fires")),
            indent=2,
        )
    )


def retire(args: argparse.Namespace) -> None:
    print(
        json.dumps(
            json.loads(
                ok(
                    *call("POST", f"/api/v1/canarytokens/{urllib.parse.quote(args.id)}/retire"),
                    "retire",
                )
            ),
            indent=2,
        )
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("mint")
    p.add_argument("type")
    p.add_argument("--memo")
    p.add_argument("--image")
    p.set_defaults(run=mint)
    p = sub.add_parser("carrier")
    p.add_argument("id", type=token_id)
    p.add_argument("out_dir")
    p.set_defaults(run=carrier)
    p = sub.add_parser("fires")
    p.add_argument("id", type=token_id)
    p.set_defaults(run=fires)
    p = sub.add_parser("retire")
    p.add_argument("id", type=token_id)
    p.set_defaults(run=retire)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
