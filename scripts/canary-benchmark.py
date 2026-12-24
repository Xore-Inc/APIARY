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
  canary-benchmark.py cell TYPE ROUTE GUEST MODE [--out D] -> one matrix cell, end to end, as JSON
  canary-benchmark.py matrix CELLS_FILE [--out D]          -> every cell of the file; exit 1 on a FAIL

`cell` mints a fresh self-test token, builds its carrier, queues a sandbox run
of it through the payload workbench (a file run, or a URL run for web_image,
web and dns), waits for the run, reads the token's fires, retires the token and
archives the run. Its verdict: in a mode that delivers (guarded, tor, proxy)
the token must fire; in one that does not (fakenet, isolated, mitm without
egress) it must not fire. `captured` says whether the run's DNS or HTTP tab
names the token (its hostname or its id): a record, not part of the verdict,
because an Office or URL token calls the apex domain with the id in the path,
and an isolated guest resolves nothing. Kept apart from the verdict, each cell
also records its receipt (`minted_at`, `queued_at`, `opened_at`, `first_fire`,
`retired_at`; `open_to_fire_s` is the open-to-trigger latency), the client that displayed the carrier (`opened_by`, from the
run's process capture) and its `outcome`: `signal-observed`,
`opened-without-signal` (displayed by a client that does not call back, such as
LibreOffice for an Office token), `failed-to-open` or `run-failed`. `matrix`
ends with a summary line: the outcomes, fires per eligible (delivering) cell
and fires per confirmed open. It first retires benchmark tokens an interrupted
run left live; a SIGTERM still retires the current cell's token. A CELLS_FILE has one cell per line,
`TYPE ROUTE GUEST MODE` (`#` starts a comment), e.g.
`ms_word windows-sandbox win11 guarded`. GUEST is the guest image
(`win11`, `win10`, `server2025`; `default` on the Linux route).

Environment:
  CANARY_BENCH_BACKEND_URL      default http://127.0.0.1:8081
  CANARY_BENCH_TOKEN_FILE       default ~/.config/apiary/dev-service-token
  CANARY_BENCH_KEY_FILE         default ~/.config/apiary/dev-actor-signing-key.pem
  CANARY_BENCH_AUDIENCE         default apiary-backend:api
  CANARY_BENCH_MOUNTED_AUDIENCE default apiary-backend:mounted (the mounted instance's own audience)
  CANARY_BENCH_ACTOR            default canary-benchmark
  CANARY_BENCH_MOUNTED_URL      default http://127.0.0.1:8082 (the mounted instance: uploads and
                                the payload workbench, as the dashboard calls them)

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
import calendar
import hashlib
import html
import http.client
import json
import os
import re
import secrets
import signal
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


def assertion(method: str, path: str, audience: str) -> str:
    """The actor assertion the backend verifies (trust.rs): one per request, `jti` used once."""
    now = int(time.time())
    actor = os.environ.get("CANARY_BENCH_ACTOR", "canary-benchmark")
    claims = {
        "sub": actor,
        "username": actor,
        "role": "admin",
        "aud": audience,
        "iss": ISSUER,
        "iat": now,
        "nbf": now,
        "exp": now + LIFETIME_SECS,
        "jti": b64url(secrets.token_bytes(16)),
        "htm": method,
        "htu": urllib.parse.urlsplit(path).path,
        "htq": b64url(hashlib.sha256(urllib.parse.urlsplit(path).query.encode()).digest()),
    }
    header = b64url(b'{"alg":"EdDSA","typ":"JWT"}')
    signing_input = f"{header}.{b64url(json.dumps(claims, separators=(',', ':')).encode())}"
    key = secret_file("CANARY_BENCH_KEY_FILE", CONFIG / "dev-actor-signing-key.pem")
    return f"{signing_input}.{b64url(sign(key, signing_input.encode()))}"


# The mounted instance serves uploads and the payload workbench (the dashboard
# routes every workbench call there); the regular one serves the canarytokens.
MOUNTED = "CANARY_BENCH_MOUNTED_URL"
DEFAULT_URLS = {
    "CANARY_BENCH_BACKEND_URL": "http://127.0.0.1:8081",
    "CANARY_BENCH_MOUNTED_URL": "http://127.0.0.1:8082",
}


def backend(env: str = "CANARY_BENCH_BACKEND_URL") -> tuple[str, str, int]:
    """The backend's scheme, host and port. Only http(s) to a host the operator
    configured: this script never follows a URL it was handed by a response."""
    base = urllib.parse.urlsplit(os.environ.get(env, DEFAULT_URLS[env]))
    if base.scheme not in ("http", "https") or not base.hostname or base.path not in ("", "/"):
        sys.exit(f"{env} must be http(s)://host[:port]")
    return base.scheme, base.hostname, base.port or (443 if base.scheme == "https" else 80)


def call(
    method: str,
    path: str,
    body: dict | None = None,
    *,
    raw: bytes | None = None,
    base_env: str = "CANARY_BENCH_BACKEND_URL",
) -> tuple[int, bytes, str]:
    scheme, host, port = backend(base_env)
    token = secret_file("CANARY_BENCH_TOKEN_FILE", CONFIG / "dev-service-token").read_text().strip()
    audience = (
        os.environ.get("CANARY_BENCH_MOUNTED_AUDIENCE", "apiary-backend:mounted")
        if base_env == MOUNTED
        else os.environ.get("CANARY_BENCH_AUDIENCE", "apiary-backend:api")
    )
    headers = {"x-service-token": token, "x-actor-assertion": assertion(method, path, audience)}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["content-type"] = "application/json"
    elif raw is not None:
        data = raw
        headers["content-type"] = "application/octet-stream"
    connection = (http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection)(
        host, port, timeout=120
    )
    try:
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        return response.status, response.read(), response.getheader("content-type", "")
    finally:
        connection.close()


def call_again(method: str, path: str, base_env: str, until: float) -> tuple[int, bytes, str]:
    """`call`, repeated until the monotonic time `until` while the connection
    breaks or the answer is a 5xx: a deploy of the backend or of Elasticsearch
    during the hour a run takes. For requests that may be sent twice."""
    while True:
        try:
            answer = call(method, path, base_env=base_env)
            if answer[0] < 500 or time.monotonic() > until:
                return answer
            problem = f"HTTP {answer[0]}"
        except (OSError, http.client.HTTPException) as error:
            if time.monotonic() > until:
                raise
            problem = repr(error)
        print(f"{method} {path}: {problem}, asking again", file=sys.stderr)
        time.sleep(30)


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
    print(json.dumps(minted(args.type, args.memo, args.image), indent=2))


def minted(kind: str, memo: str | None = None, image: str | None = None) -> dict:
    body: dict = {
        "token_type": kind,
        "memo": memo or f"bench {kind} {time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}",
        "self_test": True,
    }
    if kind == "web_image":
        image = Path(image).read_bytes() if image else tiny_png()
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
    return record


TOKEN_ID = re.compile(r"[A-Za-z0-9]{8,64}")


def token_id(value: str) -> str:
    """A canarytoken id as upstream mints them, so it is safe in a path and a file name."""
    if not TOKEN_ID.fullmatch(value):
        raise argparse.ArgumentTypeError(f"not a canarytoken id: {value!r}")
    return value


def record_of(token: str, wait: int = 0) -> dict:
    """The token's record. A token just minted is found only after the
    store's next refresh, so `wait` seconds are allowed for it to appear."""
    end = time.monotonic() + wait
    while True:
        listing = json.loads(ok(*call("GET", "/api/v1/canarytokens"), "list"))
        rows = listing.get("tokens", listing) if isinstance(listing, dict) else listing
        for row in rows:
            if row.get("id") == token:
                return row
        if time.monotonic() > end:
            sys.exit(f"no token {token}")
        time.sleep(3)


def carrier(args: argparse.Namespace) -> None:
    for line in carried(args.id, Path(args.out_dir)):
        print(line)


def write_carrier(out: Path, token: str, suffix: str, data: bytes) -> Path:
    """Write one carrier into `out` and return its path. The name is built from
    the token id and a fixed suffix only, and the resolved path must sit
    directly in the resolved output dir: nothing from a record or a response
    can steer the write elsewhere."""
    if not re.fullmatch(r"[a-z0-9]{1,64}", token) or not re.fullmatch(r"\.[a-z]{1,5}", suffix):
        sys.exit(f"carrier: refusing name for {token!r}{suffix!r}")
    base = out.resolve()
    target = (base / f"canary-{token[:12]}{suffix}").resolve()
    if target.parent != base:
        sys.exit(f"carrier: {target} is outside {base}")
    target.write_bytes(data)
    return target


def carried(token: str, out: Path) -> list[str]:
    """The carrier's path (and, for a URL token, the URL to open)."""
    out.mkdir(parents=True, exist_ok=True)
    args = argparse.Namespace(id=token)
    record = record_of(args.id, wait=60)
    if record.get("token_type") == "web_image":
        url = html.escape(record["token_url"], quote=True)
        page = write_carrier(
            out,
            args.id,
            ".html",
            (
                '<!doctype html>\n<html><head><meta charset="utf-8"><title>Quarterly figures</title></head>\n'
                f'<body><h1>Quarterly figures</h1><p>Loading chart&hellip;</p><img src="{url}" alt="chart"></body></html>\n'
            ).encode(),
        )
        return [str(page), record["token_url"]]
    kind_of = record.get("token_type")
    if kind_of in ("web", "dns"):
        url = record["token_url"] if kind_of == "web" else f"http://{record['hostname']}/"
        if not re.fullmatch(r"https?://[^\s\r\n]+", url):
            sys.exit(f"carrier: {args.id} has no usable URL")
        shortcut = write_carrier(
            out, args.id, ".url", f"[InternetShortcut]\r\nURL={url}\r\n".encode()
        )
        return [str(shortcut), url]
    status, payload, kind = call(
        "GET", f"/api/v1/canarytokens/{urllib.parse.quote(args.id)}/download"
    )
    ok(status, payload, kind, "download")
    suffix = {"application/pdf": ".pdf", "application/zip": ".zip", "image/png": ".png"}.get(
        kind.split(";")[0].strip(), ""
    )
    if not suffix:
        suffix = {"ms_word": ".docx", "ms_excel": ".xlsx"}.get(record.get("token_type", ""), ".bin")
    path = write_carrier(out, args.id, suffix, payload)
    return [str(path)]


def fires(args: argparse.Namespace) -> None:
    print(json.dumps(fired(args.id), indent=2))


def fired(token: str) -> dict:
    query = urllib.parse.urlencode({"token": token, "size": 100})
    return json.loads(ok(*call("GET", f"/api/v1/canarytokens/self-tests?{query}"), "fires"))


def retire(args: argparse.Namespace) -> None:
    print(json.dumps(retired(args.id), indent=2))


def retired(token: str) -> dict:
    path = f"/api/v1/canarytokens/{urllib.parse.quote(token)}/retire"
    until = time.monotonic() + 300
    return json.loads(ok(*call_again("POST", path, "CANARY_BENCH_BACKEND_URL", until), "retire"))


# --- One matrix cell, end to end (APIARY#4522's scripted rerun) ---

DELIVERING = ("guarded", "tor", "proxy")
# The backend prefixes every self-test token's memo (canarytokens.rs SELF_TEST_MEMO_PREFIX).
SELF_TEST_MEMO_PREFIX = "[apiary self-test] "
URL_TYPES = ("web_image", "web", "dns")
TERMINAL = ("completed", "skipped", "failed", "timed_out", "cancelled")
RUN_ID = re.compile(r"run_[0-9a-f]{16,64}")


def upload(path: Path) -> str:
    """The carrier as a new sample (administrators only); its SHA-256."""
    query = urllib.parse.urlencode({"filename": path.name})
    answer = json.loads(
        ok(
            *call(
                "POST",
                f"/api/v1/payloads/upload?{query}",
                raw=path.read_bytes(),
                base_env=MOUNTED,
            ),
            "upload",
        )
    )
    sha = answer.get("sha256") or answer.get("payload", {}).get("sha256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", sha or ""):
        sys.exit(f"upload: no sha256 in the answer: {json.dumps(answer)[:300]}")
    return sha


def queue(route: str, guest: str, mode: str, *, sha: str = "", url: str = "") -> dict:
    run_options = {"network_mode": mode, "duration_seconds": 120}
    if guest != "default":
        run_options["guest_image"] = guest
    # No recipe id: the analyzers given here are the run (a one-off analysis).
    body = {"analyzers": [{"analyzer_id": route, "run": run_options}]}
    if url:
        body.update(target_url=url, url_mode="open")
    else:
        body["payload_sha256"] = sha
    answer = json.loads(
        ok(*call("POST", "/api/v1/workbench/runs", body, base_env=MOUNTED), "queue")
    )
    if answer.get("reused"):
        sys.exit(f"queue: the backend reused run {answer['run'].get('id')}; a cell needs a new run")
    return answer["run"]


def child_of(run: dict, route: str) -> dict:
    return next((c for c in run.get("children", []) if c.get("analyzer_id") == route), {})


def wait_run(run_id: str, route: str, timeout: int) -> dict:
    if not RUN_ID.fullmatch(run_id):
        sys.exit(f"not a run id: {run_id!r}")
    end = time.monotonic() + timeout
    while True:
        answer = call_again("GET", f"/api/v1/workbench/runs/{run_id}", MOUNTED, end)
        run = json.loads(ok(*answer, "run"))
        run = run.get("run", run)
        if child_of(run, route).get("state") in TERMINAL or time.monotonic() > end:
            return run
        time.sleep(30)


def captured(run_id: str, route: str, token: str, hostname: str, wait: int = 0) -> bool:
    """The run's DNS tab names the token's hostname, or its HTTP tab the token
    id (an Office token calls the apex domain with the id in the path). The
    run's network capture is imported a little after the run completes, so
    `wait` seconds are allowed for it to show up."""
    end = time.monotonic() + wait
    while True:
        for tab, text in (("dns", hostname), ("http", token)):
            if not text:
                continue
            query = urllib.parse.urlencode({"q": text})
            status, payload, _ = call(
                "GET",
                f"/api/v1/workbench/runs/{run_id}/viewer/{route}/network/{tab}?{query}",
                base_env=MOUNTED,
            )
            if status == 200 and any(
                table.get("rows")
                for table in json.loads(payload).get("region", {}).get("tables", [])
            ):
                return True
        if time.monotonic() > end:
            return False
        time.sleep(10)


def archive(run_id: str) -> None:
    body = {"ids": [run_id], "archived": True}
    ok(*call("POST", "/api/v1/workbench/runs/archive", body, base_env=MOUNTED), "archive")


LAUNCHERS = {
    "cmd.exe",
    "conhost.exe",
    "explorer.exe",
    "powershell.exe",
    "pwsh.exe",
    "rundll32.exe",
    "bash",
    "sh",
    "dash",
    "gio",
    "python3",
    "xdg-open",
}


def opener(run_id: str, route: str, needles: list[str]) -> dict:
    """The first process, other than a shell or launcher, whose command line
    names the carrier (the staged sample file, or the token URL): the client
    that displayed it. Empty when the capture shows no such process."""
    status, payload, _ = call(
        "GET", f"/api/v1/workbench/runs/{run_id}/viewer/{route}/processes", base_env=MOUNTED
    )
    if status != 200:
        return {}
    found = []
    stack = list(json.loads(payload).get("nodes", []))
    while stack:
        node = stack.pop()
        stack.extend(node.get("children", []))
        line = node.get("command_line") or ""
        name = node.get("name") or ""
        if name.lower() not in LAUNCHERS and any(n and n in line for n in needles):
            found.append({"name": name, "at": node.get("started_at") or ""})
    return min(found, key=lambda p: p["at"]) if found else {}


def outcome(state: str, fires: int, opened: bool) -> str:
    """What the cell shows, kept apart from the verdict (#4522): a missing
    fire is only evidence against the token when the carrier was displayed."""
    if state != "completed":
        return "run-failed"
    if fires:
        return "signal-observed"
    return "opened-without-signal" if opened else "failed-to-open"


def verdict(mode: str, state: str, fires: int) -> str:
    """A completed run: a delivering mode must fire, any other must not."""
    if state != "completed":
        return "FAIL"
    return "PASS" if bool(fires) == (mode in DELIVERING) else "FAIL"


def run_cell(kind: str, route: str, guest: str, mode: str, out: Path, timeout: int) -> dict:
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    cell = {"type": kind, "route": route, "guest": guest, "mode": mode, "started": stamp}
    record = minted(kind, f"bench {kind} {route} {guest} {mode} {stamp}")
    token = record["id"]
    cell.update(token=token, hostname=record.get("hostname", ""), minted_at=now())
    try:
        lines = carried(token, out / f"{stamp}-{kind}-{guest}-{mode}")
        if kind in URL_TYPES:
            needles = [lines[1], token, cell["hostname"]]
            run = queue(route, guest, mode, url=lines[1])
        else:
            sha = upload(Path(lines[0]))
            needles = [sha[:16], Path(lines[0]).name]
            run = queue(route, guest, mode, sha=sha)
        queued = time.time()
        cell.update(run=run["id"], queued_at=now())
        run = wait_run(run["id"], route, timeout)
        child = child_of(run, route)
        cell.update(state=child.get("state", ""), reason=child.get("reason", ""))
        time.sleep(90)  # the adapter ships a fire to Elasticsearch within about a minute
        rows = fired(token).get("rows", [])
        cell["fires"] = len(rows)
        if rows:
            first = min(row.get("time", "") for row in rows)
            cell["first_fire"] = first
            at = calendar.timegm(time.strptime(first[:19], "%Y-%m-%dT%H:%M:%S"))
            cell["since_queued_s"] = round(at - queued)
        cell["captured"] = captured(run["id"], route, token, cell["hostname"], wait=180)
        shown = opener(run["id"], route, needles)
        cell.update(opened_by=shown.get("name", ""), opened_at=shown.get("at", ""))
        if rows and cell["opened_at"]:
            opened = calendar.timegm(time.strptime(cell["opened_at"][:19], "%Y-%m-%dT%H:%M:%S"))
            cell["open_to_fire_s"] = round(at - opened)
        cell["outcome"] = outcome(cell["state"], len(rows), bool(shown))
        cell["verdict"] = verdict(mode, cell["state"], len(rows))
    finally:
        cell["retired_at"] = retired(token).get("retired_at") or ""
        cell["retired"] = bool(cell["retired_at"])
        if cell.get("run"):
            try:
                archive(cell["run"])
            except SystemExit as err:  # a run still detonating may refuse; the token is retired
                if not isinstance(err.code, str):  # a stop signal, not a refusal
                    raise
                cell["archive_error"] = err.code
    return cell


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def summary(cells: list[dict]) -> dict:
    """Fires per eligible cell and per confirmed open, over the delivering
    cells (#4522): an unopened carrier says nothing about its token."""
    eligible = [c for c in cells if c["mode"] in DELIVERING]
    opened = [c for c in eligible if c.get("opened_by") or c.get("fires")]
    fired = [c for c in eligible if c.get("fires")]
    outcomes: dict[str, int] = {}
    for c in cells:
        outcomes[c.get("outcome", "run-failed")] = (
            outcomes.get(c.get("outcome", "run-failed"), 0) + 1
        )
    return {
        "summary": True,
        "cells": len(cells),
        "outcomes": outcomes,
        "fired_per_eligible": f"{len(fired)}/{len(eligible)}",
        "fired_per_open": f"{len(fired)}/{len(opened)}",
        "failed": sum(c.get("verdict") != "PASS" for c in cells),
    }


def sweep(max_age_s: int = 6 * 3600) -> list[str]:
    """Retire benchmark tokens a run left live (one killed mid-cell): every
    live self-test token whose memo starts with `bench ` and is older than a
    cell can take."""
    listing = json.loads(ok(*call("GET", "/api/v1/canarytokens"), "list"))
    rows = listing.get("tokens", listing) if isinstance(listing, dict) else listing
    done = []
    for row in rows:
        made = (row.get("created_at") or "")[:19]
        if (
            row.get("self_test") is True
            and not row.get("retired_at")
            and (row.get("memo") or "").removeprefix(SELF_TEST_MEMO_PREFIX).startswith("bench ")
            and made
            and time.time() - calendar.timegm(time.strptime(made, "%Y-%m-%dT%H:%M:%S")) > max_age_s
        ):
            retired(row["id"])
            done.append(row["id"])
    return done


def cell(args: argparse.Namespace) -> None:
    print(
        json.dumps(
            run_cell(args.type, args.route, args.guest, args.mode, Path(args.out), args.timeout)
        )
    )


def matrix(args: argparse.Namespace) -> None:
    cells = []
    for line in Path(args.cells).read_text().splitlines():
        fields = line.split("#", 1)[0].split()
        if fields:
            if len(fields) != 4:
                sys.exit(f"matrix: a cell is TYPE ROUTE GUEST MODE, not {line!r}")
            cells.append(fields)
    swept = sweep()
    if swept:
        print(json.dumps({"swept": swept}), flush=True)
    results = []
    for kind, route, guest, mode in cells:
        results.append(run_cell(kind, route, guest, mode, Path(args.out), args.timeout))
        print(json.dumps(results[-1]), flush=True)
    total = summary(results)
    print(json.dumps(total), flush=True)
    sys.exit(1 if total["failed"] else 0)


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
    for name, run in (("cell", cell), ("matrix", matrix)):
        p = sub.add_parser(name)
        if name == "cell":
            p.add_argument("type")
            p.add_argument("route", choices=("windows-sandbox", "linux-sandbox"))
            p.add_argument("guest")
            p.add_argument(
                "mode", choices=("guarded", "tor", "proxy", "fakenet", "isolated", "mitm")
            )
        else:
            p.add_argument("cells")
        p.add_argument("--out", default=str(Path.home() / ".local/state/apiary/canary-benchmark"))
        p.add_argument("--timeout", type=int, default=3600, help="seconds to wait for a run")
        p.set_defaults(run=run)
    args = parser.parse_args()
    # A stopped timer unit (SIGTERM) still retires the cell's token and archives its run.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    args.run(args)


if __name__ == "__main__":
    main()
