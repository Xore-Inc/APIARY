#!/usr/bin/env python3
"""Narrow root-run helper for compose-drift-watch.py (#2764).

Both halves of the sweep have to read a project's `.env`: `docker compose
config` needs it to interpolate `${...}` values, and `docker compose ps`
needs it to even load the project. Four stacks under `/var/dockge/stacks/`
(honeypot-arcane, honeypot-galah, honeypot-keycloak, honeypot-wordpot) have
`.env` files the `github-ci-runner` system user can't read at all (owner
`root`/`github-deploy-runner`:`deploy-runner`, mode 600/640) -- confirmed
live, permission denied regardless of the 600/640 split, and for `ps` just
as much as for `config`.

The issue named two shapes to fix this: widen `github-ci-runner`'s group
membership (broadest, simplest, and a real blast-radius increase -- a
scheduled CI job would gain read access to Keycloak admin credentials, DB
passwords, every secret any of these `.env` files hold), or give the sweep
a narrower privilege that can never leak a secret value back to the
CI-runner-owned process. This is the second shape: root reads and resolves
the project (secrets included, transiently, in this short-lived root
process only), but the ONLY thing that ever leaves this process **on
stdout** is

    {"services":   {service_name: restart_policy, ...},
     "containers": [{"Service": ..., "State": ..., "Name": ...}, ...],
     "limits":     {service_name: {"cpus": ..., "memory": ...}, ...}}

-- structural metadata, and nothing else. Not one environment value, image
name, digest, label, command line or file path from inside the resolved
config or the `ps` output crosses the boundary, even though both raw
outputs are full of them (`ps --format json` alone carries Image, Command
and the whole `Labels` string). The container's own compose-assigned Name
(e.g. `technitium-dns-1`) is the one exception -- it is a resolved
identifier, not a secret, and compose-drift-watch.py's resource-limit
check (#3028) needs it to run `docker inspect` against the right
container. `limits` (declared `deploy.resources.limits.cpus`/`.memory` per
service, same #3028 check) is the other addition: values straight from
the compose file's own resource declarations, nothing interpolated from
`.env`. Anything this helper writes to *stderr* is
a diagnostic from a failed docker invocation, deliberately excluded from
that guarantee; compose-drift-watch.py captures and discards it.

Both halves are returned by a single invocation on purpose: one sudo call,
one output schema to audit, and no way for a future caller to pick up the
privileged path for one half and silently keep failing on the other (which
is exactly how #2764's first attempt left all four stacks unresolved).

The output-schema boundary is what keeps secrets in; the host's own
permissions are what keep a hostile compose file out. A compose file placed
under an allowed root with `restart: "${SOME_SECRET}"` could carry a value
out through the one field this helper does emit -- that is closed by the
fact that the stacks roots are not writable by the calling user
(`/var/dockge/stacks` is `drwxrwsr-x root:deploy-runner`, and
`github-ci-runner` is in neither), not by anything this script does. If a
stacks root ever becomes writable by the sweep's user, this guarantee has
to be re-derived.

Granted to `github-ci-runner` via a sudoers NOPASSWD entry restricted to
this exact script path (see scripts/github-ci-runner/install-ci-runner.sh),
not a general root shell or group membership -- the sudoers wildcard that
allows a trailing project-path argument is safe specifically because this
script's own validation (below), not sudoers, is the actual boundary: any
argument that isn't a clean absolute path under a known stacks root is
rejected before docker ever runs.

Usage (normally invoked by compose-drift-watch.py via `sudo -n`, not by
hand):
  sudo python3 scripts/compose-project-state.py <project-dir> [compose-file]
compose-file defaults to compose.yml. #3040: a handful of manifest-listed
stacks (llm-worker, auth-events-worker, ml-worker, ghidra) resolve under a
different filename (docker-compose.yml, docker-compose.ghidra.yml, ...) --
the sudoers grant already wildcards trailing arguments (install-ci-runner.sh),
so this script's own validation below, not sudoers, is what stops that
argument from being turned into an arbitrary path: it must be a bare
filename, no directory separators and no `..`.
Exit 0 on success, 1 on a docker/compose failure, 2 on a rejected argument.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

# Real deploy roots only -- matches compose-drift-watch.py's own
# --stacks-root default and the VPS/homeserver's actual layout. A path
# outside these is refused before touching the filesystem at all, so this
# root-run helper can't be pointed at an arbitrary root-owned file elsewhere
# on the host even though sudoers itself allows any trailing argument.
ALLOWED_ROOTS = (Path("/var/dockge/stacks"), Path("/opt/stacks"))

# Bare filename only -- no "/", no "..", nothing that could walk this
# argument outside of `project`. This is the entire boundary for the new
# argument: sudoers itself already allows any trailing text.
SAFE_COMPOSE_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml$")


def compose(project: Path, compose_file: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "compose", "-f", compose_file, *args],
        cwd=project,
        capture_output=True,
        text=True,
    )


def parse_ps(stdout: str) -> list[dict] | None:
    """`ps --format json` is newline-delimited objects on the fleet's compose
    (v5.5.0, verified live); some versions emit a single array instead.
    Accept either, and keep ONLY Service/State/Name -- the raw records also
    carry Image, Command and a flattened Labels blob, none of which may
    cross the privilege boundary."""
    stdout = stdout.strip()
    if not stdout:
        return []
    records: list[dict]
    if stdout.startswith("["):
        try:
            records = json.loads(stdout)
        except json.JSONDecodeError:
            return None
    else:
        records = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                return None
    return [
        {"Service": r.get("Service", ""), "State": r.get("State", ""), "Name": r.get("Name", "")}
        for r in records
    ]


def resource_limits(data: dict) -> dict[str, dict]:
    """service_name -> {"cpus": ..., "memory": ...} for every service with a
    declared deploy.resources.limits entry (#3028). Straight from the
    resolved compose config, same fields resource_limit_findings() already
    reads unprivileged for the readable stacks."""
    limits = {}
    for name, svc in data.get("services", {}).items():
        declared = ((svc.get("deploy") or {}).get("resources") or {}).get("limits") or {}
        cpus, memory = declared.get("cpus"), declared.get("memory")
        if cpus is not None or memory is not None:
            limits[name] = {"cpus": cpus, "memory": memory}
    return limits


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print("usage: compose-project-state.py <project-dir> [compose-file]", file=sys.stderr)
        return 2

    try:
        project = Path(sys.argv[1]).resolve(strict=True)
    except OSError as e:
        print(f"refusing: cannot resolve {sys.argv[1]!r}: {e}", file=sys.stderr)
        return 2

    if not any(root == project or root in project.parents for root in ALLOWED_ROOTS):
        print(
            f"refusing: {project} is outside the known stacks roots {ALLOWED_ROOTS}",
            file=sys.stderr,
        )
        return 2

    compose_filename = sys.argv[2] if len(sys.argv) == 3 else "compose.yml"
    if not SAFE_COMPOSE_FILENAME.match(compose_filename):
        print(f"refusing: {compose_filename!r} is not a bare compose filename", file=sys.stderr)
        return 2

    compose_path = project / compose_filename
    if not compose_path.is_file():
        print(f"refusing: no {compose_filename} under {project}", file=sys.stderr)
        return 2

    cfg = compose(project, compose_filename, "config", "--format", "json")
    if cfg.returncode != 0:
        print(cfg.stderr, file=sys.stderr)
        return 1
    try:
        data = json.loads(cfg.stdout)
    except json.JSONDecodeError as e:
        print(f"docker compose config produced non-JSON output: {e}", file=sys.stderr)
        return 1

    ps = compose(project, compose_filename, "ps", "-a", "--format", "json")
    if ps.returncode != 0:
        print(ps.stderr, file=sys.stderr)
        return 1
    containers = parse_ps(ps.stdout)
    if containers is None:
        print("docker compose ps produced non-JSON output", file=sys.stderr)
        return 1

    # The only line that leaves this root process: service names + restart
    # policies + declared resource limits, and container service
    # names/states/names. Nothing from `environment:`, `secrets:`, `build:`,
    # `image:`, `Labels` or any other key either command resolved along the
    # way.
    print(
        json.dumps(
            {
                "services": {
                    name: (svc.get("restart") or "")
                    for name, svc in data.get("services", {}).items()
                },
                "containers": containers,
                "limits": resource_limits(data),
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
