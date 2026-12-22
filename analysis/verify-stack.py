#!/usr/bin/env python3
"""Read-only end-to-end health gate for the backend and Elasticsearch ingestion.

One command for the tail end of RECOVERY.md / BACKUP-ESSENTIALS.md /
CGNAT-DEPLOYMENT.md: fetch the backend's source-health, judge it, print one
JSON verdict, exit nonzero when anything is wrong.

This used to scrape the retired Go dashboard's ``/api/stats`` (Sensors[].State,
ES.Sources[].Count, FilebeatState, YARA.Enabled) — a response shape deleted
with the Go service in #1659, so the gate could only ever fail. #2086 ports it
onto the Rust backend's ``/api/v1/source-health``. That used to be reached
through dashboard-next's ``/bff`` passthrough; dashboard-next left with
#3749, so the gate now asks the backend itself. The backend publishes no
port, so by default the request runs inside its container (``docker exec``
into ``--backend-container``, the same seam ``scripts/verify-deploy.sh`` uses
for /healthz). ``--backend-url`` points it at a reachable listener instead,
e.g. over the swarm overlay:

    Go api/stats                        /api/v1/source-health successor
    ----------------------------------  -----------------------------------
    Sensors[name].State == "waiting"    name absent from sensors[] (terms
                                        agg only buckets sensors that have
                                        logged at least once)
    ES.Sources[name].Count <= 0         sensors[name].documents <= 0
    (implicit) sensor gone quiet        sensors[name].state == "STALE" --
                                        rate-aware per #1931, so quiet-by-
                                        nature decoys are not failed for it
    ES.State not green/yellow           cluster_status not green/yellow
    FilebeatState != "healthy"          pipeline.state != "healthy"
    IngestState == "stale"              ingest.state == "stale"
    YARA disabled or errors             yara.enabled false, yara.errors > 0

The route needs a credential. Since #4424 the gate signs one with the
``diagnostics`` service identity, exactly as the diagnostics workflow's helper
does: ``scripts/service-identity/mint-service-assertion.sh`` (run as root; the
private key stays root 0600 in /etc/apiary/service-identities and is never read
by this script) mints one short-lived assertion for GET /api/v1/source-health,
addressed to the backend instance's own audience. The gate no longer holds or
asks for the dashboard's service token. On the docker-exec path the assertion
reaches curl on stdin, never on a command line.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

# Core decoys as they are actually named in event.sensor today. The old
# default list said "http" (never a sensor name — http-honeypot) and tanner
# (ten events ever; its snare/tanner pair is Traefik-served and all but
# silent, so requiring it would keep the gate permanently red).
DEFAULT_REQUIRE = "cowrie,dionaea,multipot,http-honeypot,conpot,suricata"

SOURCE_HEALTH_PATH = "/api/v1/source-health"
BACKEND_SERVICE = "backend-api_api"
GENERIC_AUDIENCE = "apiary-backend"
DEFAULT_MINTER = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "scripts",
    "service-identity",
    "mint-service-assertion.sh",
)
AUDIENCE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


class HTTPStatusError(Exception):
    def __init__(self, code):
        super().__init__(f"HTTP {code}")
        self.code = code


def mint(minter, audience):
    """One diagnostics assertion for GET source-health at ``audience``.

    The minter reads the root-only key itself; only the public JWS comes
    back, and it is never printed or put on a command line.
    """
    if not AUDIENCE.match(audience):
        raise ValueError("audience must be 1..64 of [A-Za-z0-9._:-]")
    result = subprocess.run(
        [minter, "diagnostics", "GET", SOURCE_HEALTH_PATH, "--aud", audience],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode != 0:
        raise OSError(
            "cannot mint the diagnostics service assertion (run as root; issue one with "
            "scripts/service-identity/issue-service-identity.sh diagnostics): "
            + result.stderr.strip()[-300:]
        )
    return result.stdout.strip()


def running_task(service):
    """Name of the one running task of a swarm service on this node (#5007)."""
    label = f"label=com.docker.swarm.service.name={service}"
    names = subprocess.run(
        ["docker", "ps", "--filter", label, "--filter", "status=running", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout.split()
    if len(names) != 1:
        raise OSError(f"expected one running {service} task here, found {names or 'none'}")
    return names[0]


def container_audience(container):
    """The backend container's own IDENTITY_AUDIENCE, or the generic one."""
    result = subprocess.run(
        ["docker", "exec", container, "printenv", "IDENTITY_AUDIENCE"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    value = result.stdout.strip() if result.returncode == 0 else ""
    return value or GENERIC_AUDIENCE


def get(url, assertion):
    # The operator's own --backend-url: only http(s), never file: or ftp:,
    # so the assertion goes to a listener and nowhere else.
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("--backend-url must be http:// or https://")
    request = urllib.request.Request(url)  # noqa: S310 - scheme checked above
    if assertion:
        request.add_header("X-Service-Assertion", assertion)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        raise HTTPStatusError(error.code) from error


def exec_curl_command(container):
    """argv for one source-health request inside the backend container.

    The address is the container's own LISTEN_ADDR (since #4129 the backend
    binds only its honeynet address, so 127.0.0.1 is refused; a wildcard
    bind is asked on loopback), and the header arrives on stdin as a curl
    config line, so the assertion is never in this argv or the container's.
    """
    script = (
        'host=${LISTEN_ADDR%:*}; case "$host" in ""|0.0.0.0|"[::]") host=127.0.0.1 ;; esac; '
        'curl -sS --max-time 30 -K - -w "\\n%{http_code}" '
        '"http://$host:${LISTEN_ADDR##*:}' + SOURCE_HEALTH_PATH + '"'
    )
    return ["docker", "exec", "-i", container, "sh", "-c", script]


def parse_exec_output(stdout):
    """Split curl's body from the trailing status line written by -w."""
    body, _, code = stdout.rstrip("\n").rpartition("\n")
    if not code.isdigit():
        raise ValueError(f"no HTTP status in backend response: {stdout[-200:]!r}")
    if int(code) != 200:
        raise HTTPStatusError(int(code))
    return json.loads(body)


def get_via_exec(container, assertion):
    config = f'header = "X-Service-Assertion: {assertion}"\n' if assertion else ""
    result = subprocess.run(
        exec_curl_command(container), input=config, capture_output=True, text=True, timeout=60
    )
    if result.returncode != 0 and not result.stdout:
        raise OSError(f"docker exec {container} failed: {result.stderr.strip()[-300:]}")
    return parse_exec_output(result.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--backend-container",
        default="",
        help=f"backend container to query through docker exec (default: the running {BACKEND_SERVICE} task)",
    )
    parser.add_argument(
        "--backend-url",
        default="",
        help="reachable backend base URL instead of docker exec, e.g. over the overlay",
    )
    parser.add_argument(
        "--require",
        default=DEFAULT_REQUIRE,
        help="comma-separated event.sensor names that must have fed recently",
    )
    parser.add_argument(
        "--minter",
        default=DEFAULT_MINTER,
        help="mint-service-assertion.sh to sign the diagnostics identity with (run as root)",
    )
    parser.add_argument(
        "--audience",
        default="",
        help="the backend instance's IDENTITY_AUDIENCE (default: read from --backend-container; "
        "required with --backend-url)",
    )
    args = parser.parse_args()

    if args.backend_url and not args.audience:
        # A strict backend refuses the generic audience (#4424), and a URL
        # does not say which instance it is: the operator names it.
        print(
            json.dumps(
                {
                    "failures": [
                        "--backend-url needs --audience (the instance's IDENTITY_AUDIENCE, e.g. apiary-backend:api)"
                    ]
                },
                indent=2,
            )
        )
        return 2
    failures = []
    try:
        if not args.backend_url and not args.backend_container:
            args.backend_container = running_task(BACKEND_SERVICE)
        audience = args.audience or (
            GENERIC_AUDIENCE if args.backend_url else container_audience(args.backend_container)
        )
        assertion = mint(args.minter, audience)
        if args.backend_url:
            health = get(args.backend_url.rstrip("/") + SOURCE_HEALTH_PATH, assertion)
        else:
            health = get_via_exec(args.backend_container, assertion)
    except HTTPStatusError as error:
        detail = f"source-health unreachable: HTTP {error.code}"
        if error.code == 401:
            detail += " (the diagnostics service identity is missing, revoked or for another instance, #4424)"
        print(json.dumps({"failures": [detail]}, indent=2))
        return 1
    except (urllib.error.URLError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(json.dumps({"failures": [f"source-health unreachable: {error}"]}, indent=2))
        return 1

    sensors = {row["sensor"]: row for row in health.get("sensors", [])}
    for name in [value.strip() for value in args.require.split(",") if value.strip()]:
        if name not in sensors:
            failures.append(f"dashboard sensor has never logged: {name}")
            continue
        row = sensors[name]
        if row.get("documents", 0) <= 0:
            failures.append(f"dashboard sensor has no documents: {name}")
        elif row.get("state") == "STALE":
            failures.append(
                f"dashboard sensor feed stale: {name} (last {row.get('last_seen', '?')})"
            )

    cluster_status = health.get("cluster_status")
    if cluster_status not in ("green", "yellow"):
        failures.append(f"Elasticsearch state: {cluster_status}")

    pipeline = health.get("pipeline", {})
    if pipeline.get("state") != "healthy":
        failures.append(f"Filebeat state: {pipeline.get('state')}")

    ingest = health.get("ingest", {})
    # delayed is the amber run-up, not a gate failure -- same verdict split
    # elastic.go made, and a just-restored stack legitimately spends time in it.
    if ingest.get("state") == "stale":
        failures.append(f"Elasticsearch ingestion stale: age {ingest.get('age_seconds')}s")

    yara = health.get("yara", {})
    if not yara.get("enabled") or yara.get("errors", 0):
        failures.append(f"YARA state: {yara}")

    print(
        json.dumps(
            {
                "events": health.get("total_documents"),
                "sensors": sensors,
                "elasticsearch": {
                    "cluster_status": cluster_status,
                    "ingest": ingest,
                    "dead_letters": health.get("dead_letters"),
                    "recent_dead_letters": health.get("recent_dead_letters"),
                },
                "filebeat": pipeline,
                "yara": yara,
                "failures": failures,
            },
            indent=2,
        )
    )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
