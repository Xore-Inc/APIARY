#!/usr/bin/env python3
"""Swarm stack conventions lint (#3590, epic #3587).

Every stack under swarm/stacks/<name>/stack.yml is deployed by its own Arcane
GitOps sync (targetType swarm_stack). This checks the conventions that make
those deploys safe to run unattended. It is the deploy-side companion of
scripts/check-swarm-images.py (#3597), which owns the image half (`build:` and
digest pinning) and is not repeated here.

Per stack:
  - the directory name is a valid Arcane/Docker stack name.
  - top-level `secrets:` are `external: true` with a versioned `name: <x>_vN`.
    Secret values never live in git; they are created on a manager
    (ops/swarm/stackctl.py secret create) and rotated by bumping N.
  - top-level `configs:` are `external: true` with a versioned `name: <x>_vN`
    and an `x-apiary-file:` inside the stack directory. stackctl.py creates the
    config from that file at the commit being deployed. Not `file:`: Arcane
    prunes the configs it manages right after a deploy, which breaks every
    rollback that needs a fresh task (proved in #3590).
  - a config's content never changes under one name: swarm/stacks/config-versions.json
    records the sha256 of every `<x>_vN` (#4993). After a change bump N and run
    this script with --record-configs; it only ever adds names.

Per service:
  - no `restart:` (swarm ignores it), no `container_name:`, no autoheal label.
    Swarm replaces unhealthy tasks itself; autoheal is the compose-era answer
    (#3585) and fights the orchestrator.
  - a `healthcheck:` with a `test:` (not disabled). Health is what makes
    `failure_action: rollback` mean anything.
  - deploy.restart_policy with a condition.
  - deploy.update_config: failure_action rollback, an explicit order and a
    monitor window; deploy.rollback_config: an explicit order and
    failure_action pause.
  - deploy.labels apiary.pause in safe|unit|never (default deny, as in
    scripts/honeypot-pause.sh), with apiary.pause.reason. safe/unit services
    must be replicated (a global service cannot be scaled to 0).
  - run-to-completion jobs (`mode: replicated-job` / `global-job`, #4806) are
    the exception to the three rules above: swarm has no rolling update or
    health-based rollback for a job, so a job has no update_config or
    rollback_config, needs no healthcheck, restarts `on-failure` (or `none`)
    and is `apiary.pause: never`. A job runs again only when its spec changes.
  - no plain secret-looking environment value: PASSWORD/TOKEN/SECRET/API_KEY
    variables use the `_FILE` form pointing into /run/secrets/.
  - an explicit homeserver placement (#3722). The homeserver (labels
    sensor=true gpu=true) is an `Active` node, because a non-Active node
    rejects the network-attachment tasks of its Compose containers. So
    "keep off the sensor/ES host" (#3583) is a constraint, not availability.
    Each service either excludes it (`node.labels.sensor == false`, or
    `node.labels.edge == true` for VPS edge stacks), pins to
    it (`node.labels.sensor == true`, `node.labels.gpu == true` or
    `node.hostname == supermicro`), or opts in with the deploy labels
    `apiary.homeserver: allow` and `apiary.homeserver.reason`.
  - sensor services (`node.labels.sensor == true`, #3593) publish only with
    `mode: host` (the ingress mesh would replace the attacker's source IP),
    and every published port is listed in
    ops/firewall/hosts/homeserver-swarm-host-ports.txt, so
    home-swarm-host-guard.sh keeps it off the LAN (a host-mode port binds
    every address of the node).
  - other homeserver-pinned services (#3596, phase 9: Kibana, Keycloak)
    follow the same port rules: `mode: host` only (an ingress port would be
    published on every node, the VPS public address included) and every
    published port in the guard list.
  - a port only host processes may use (127.0.0.1 in Compose, the ghidra
    stack, #3587) goes in ops/firewall/hosts/homeserver-swarm-loopback-ports.txt
    instead; the guard drops every DNATed flow to it, the hub path included.
    It counts as guarded, and no port may be in both lists.
  - a port only the BuildKit builders on docker0 may use (the CI mirror, #3587)
    goes in the host's builder list, ops/firewall/hosts/<host>-swarm-builder-ports.txt.
    A service pinned to precision (`node.hostname == precision`) publishes only
    with `mode: host` and only ports in precision's lists, for the same reason
    as on the homeserver.
  - edge services (`node.labels.edge == true`, #3595: Traefik's 80/443) publish
    only with `mode: host` too. An ingress port would open on every node and
    the mesh would replace the client's address that Traefik logs and the
    Cloudflare origin guard filters on.
  - homeserver-pinned services never publish tcp 5432, 6379 or 9200:
    portbridge forwards those public ports to 10.8.0.2 for the decoys (#3596).
  - no short-syntax `tmpfs:` (Arcane's stack deploy drops it, #3888); use a
    long-syntax `volumes: - {type: tmpfs, ...}` entry.
  - a service that publishes a port has at least one non-internal network:
    swarm silently leaves a host-mode port unpublished when all of a task's
    networks are internal (#3596 gate G1).
  - GPU services (#3594, Xore-Inc/apiary-analysis:docs/SWARM-GPU.md): swarm ignores
    `deploy.resources.reservations.devices`, so a GPU is reserved only as the
    generic resource `NVIDIA-GPU`. A service reserving it must pin to
    `node.labels.gpu == true` and use `stop-first` for update and rollback:
    there is one GPU, so a start-first replacement would wait forever for the
    unit its predecessor still holds.

Per network (#3763):
  - every overlay a stack defines pins one `ipam.config` subnet, a /24
    inside the fleet pool 10.200.0.0/16 other than 10.200.0.0/24 (ingress),
    and no two stacks share one. Since the 2026-10-19 force-new-cluster the
    allocator hands out 10.0.x despite the configured pool, and 10.0.0.0/8
    runs into the 10.8.x tunnels.
  - no overlay uses `driver_opts: com.docker.network.driver.overlay.encrypt`
    (#3890): Docker's overlay driver enables IPsec only for the key
    `encrypted` (moby daemon/libnetwork/drivers/overlay, `secureOption`), so
    the long key silently left every stack overlay unencrypted.

Usage:
  python3 scripts/check-swarm-stacks.py [--root DIR] [FILE...]

Needs PyYAML.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.stderr.write("check-swarm-stacks.py needs PyYAML: python3 -m pip install pyyaml\n")
    raise SystemExit(2) from None

ROOT = Path(__file__).resolve().parents[1]

# Must equal SWARM_STACK_GLOBS in scripts/check-swarm-images.py (#3597); the
# test suite asserts the two agree once both files exist.
SWARM_STACK_GLOBS = (
    "swarm/stacks/*/stack.yml",
    "swarm/stacks/*/stack.yaml",
)
# Linted like a stack, never deployed (not under swarm/stacks/).
TEMPLATE = "swarm/template/stack.yml"
CONFIG_VERSIONS = "swarm/stacks/config-versions.json"

STACK_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
VERSIONED = re.compile(r"^[a-z0-9][a-z0-9_.-]*_v[0-9]+$")
SECRETISH_ENV = re.compile(r"(^|_)(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY)$")
PAUSE_VERDICTS = {"safe", "unit", "never"}
RESTART_CONDITIONS = {"any", "on-failure", "none"}
UPDATE_ORDERS = {"start-first", "stop-first"}
JOB_MODES = {"replicated-job", "global-job"}
JOB_RESTART_CONDITIONS = {"on-failure", "none"}


def check_job(where: str, deploy: dict, dlabels: dict, err) -> None:
    """The per-service rules for a run-to-completion job (#4806)."""
    for key in ("update_config", "rollback_config"):
        if key in deploy:
            err(f"{where}: a job has no rolling update; drop deploy.{key}")
    rp = deploy.get("restart_policy") or {}
    if rp.get("condition") not in JOB_RESTART_CONDITIONS:
        err(
            f"{where}: a job's deploy.restart_policy.condition must be one of {sorted(JOB_RESTART_CONDITIONS)}"
        )
    if dlabels.get("apiary.pause") != "never":
        err(f"{where}: a job is apiary.pause: never (there is nothing to scale to 0)")
    elif not dlabels.get("apiary.pause.reason"):
        err(f"{where}: deploy.labels apiary.pause.reason must say why")


GPU_KIND = "NVIDIA-GPU"
GPU_PIN = re.compile(r"^node\.labels\.gpu\s*==\s*true$")
# Constraints that settle whether a task may run on the homeserver (#3722).
_WS = r"\s*"
HOMESERVER_EXCLUDE = re.compile(rf"^node\.labels\.(sensor{_WS}=={_WS}false|edge{_WS}=={_WS}true)$")
EDGE_PIN = re.compile(rf"^node\.labels\.edge{_WS}=={_WS}true$")
HOMESERVER_PIN = re.compile(
    rf"^(node\.labels\.sensor{_WS}=={_WS}true|node\.labels\.gpu{_WS}=={_WS}true|node\.hostname{_WS}=={_WS}supermicro)$"
)


# #3596: public ports portbridge forwards to 10.8.0.2 for the decoys (Redis,
# Elasticsearch, PostgreSQL). A homeserver stack never publishes them.
DECOY_FORWARDED_PORTS = {("tcp", 5432), ("tcp", 6379), ("tcp", 9200)}


def stack_files(root: Path) -> list[Path]:
    found: set[Path] = set()
    for pattern in SWARM_STACK_GLOBS:
        found.update(p for p in root.glob(pattern) if p.is_file())
    return sorted(found)


def _env_items(env) -> list[tuple[str, str | None]]:
    if not env:
        return []
    if isinstance(env, dict):
        return [(str(k), None if v is None else str(v)) for k, v in env.items()]
    out = []
    for item in env:
        key, sep, value = str(item).partition("=")
        out.append((key, value if sep else None))
    return out


def _labels(raw) -> dict[str, str]:
    if not raw:
        return {}
    if isinstance(raw, dict):
        return {str(k): str(v) for k, v in raw.items()}
    out = {}
    for item in raw:
        key, _, value = str(item).partition("=")
        out[key] = value
    return out


SWARM_HOST_PORTS = "ops/firewall/hosts/homeserver-swarm-host-ports.txt"
# #3587: ports only host processes may reach (127.0.0.1 through docker-proxy);
# home-swarm-host-guard.sh drops every DNAT flow to them, hub path included.
SWARM_LOOPBACK_PORTS = "ops/firewall/hosts/homeserver-swarm-loopback-ports.txt"
# #3587: ports only the BuildKit builders on docker0 (and host processes) may
# reach, one list per CI runner host.
SWARM_BUILDER_PORTS = "ops/firewall/hosts/homeserver-swarm-builder-ports.txt"
PRECISION_HOST_PORTS = "ops/firewall/hosts/precision-swarm-host-ports.txt"
PRECISION_BUILDER_PORTS = "ops/firewall/hosts/precision-swarm-builder-ports.txt"
PRECISION_PIN = re.compile(r"^node\.hostname\s*==\s*precision$")
SENSOR_PIN = re.compile(r"^node\.labels\.sensor\s*==\s*true$")


def _port_list(root: Path, rel: str) -> set[tuple[str, int]]:
    f = root / rel
    out: set[tuple[str, int]] = set()
    if f.is_file():
        for line in f.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 2 and not parts[0].startswith("#") and parts[1].isdigit():
                out.add((parts[0], int(parts[1])))
    return out


def _guard_ports(root: Path) -> set[tuple[str, int]]:
    """Every port the homeserver guard covers: hub-reachable, loopback-only or builder-only."""
    return (
        _port_list(root, SWARM_HOST_PORTS)
        | _port_list(root, SWARM_LOOPBACK_PORTS)
        | _port_list(root, SWARM_BUILDER_PORTS)
    )


def guard_list_overlap(root: Path) -> list[str]:
    """A port in two lists of one host would follow the stricter rule, but the
    other entry would read as reachable; refuse it."""
    errors = []
    for a, b in (
        (SWARM_HOST_PORTS, SWARM_LOOPBACK_PORTS),
        (SWARM_HOST_PORTS, SWARM_BUILDER_PORTS),
        (SWARM_LOOPBACK_PORTS, SWARM_BUILDER_PORTS),
        (PRECISION_HOST_PORTS, PRECISION_BUILDER_PORTS),
    ):
        both = _port_list(root, a) & _port_list(root, b)
        errors += [f"{proto} {port} is in both {a} and {b}" for proto, port in sorted(both)]
    return errors


HOST_GUARD = "ops/firewall/home-swarm-host-guard.sh"
HOMESERVER_INSTALLER = "scripts/install-homeserver.sh"
# Firewalld services that open a loopback-list port (Rocky's `public` zone
# ships `cockpit`, i.e. 9090/tcp, the ghidra stack's port).
FIREWALLD_SERVICE_PORTS = {"cockpit": ("tcp", 9090)}


def loopback_ipv6_cover(root: Path) -> list[str]:
    """#4977: docker-proxy listens on [::] too, and IPv6 never passes the IPv4
    DOCKER-USER rules. The guard must drop the loopback list in its IPv6 chain
    (hooked from INPUT), and the installer must take `cockpit` out of the
    firewalld `public` zone and never open a loopback-list port there.
    Skipped for a tree without the files (test fixtures)."""
    errors: list[str] = []
    loopback = _port_list(root, SWARM_LOOPBACK_PORTS)
    guard = root / HOST_GUARD
    if loopback and guard.is_file():
        text = guard.read_text(encoding="utf-8")
        for needle in (
            "chain6=APIARY-SWARM-HOST6",
            'ip6tables -w -I INPUT 1 -j "$chain6"',
            'local_only_ipv6 "$loopback"',
        ):
            if needle not in text:
                errors.append(
                    f"{HOST_GUARD}: no IPv6 drop for the loopback list ({needle!r} missing, #4977)"
                )
                break
        # #4990: a swarm task reaches docker-proxy through docker_gwbridge as
        # host INPUT, without DNAT, so DOCKER-USER alone does not cover it.
        for needle in (
            'iptables -w -I INPUT 1 -j "$chain_in"',
            'local_only_input "$loopback"',
        ):
            if needle not in text:
                errors.append(
                    f"{HOST_GUARD}: no INPUT drop for the loopback list ({needle!r} missing, #4990)"
                )
                break
    installer = root / HOMESERVER_INSTALLER
    if loopback and installer.is_file():
        text = installer.read_text(encoding="utf-8")
        if not re.search(
            r"firewall-cmd --permanent --zone=public --remove-service=cockpit\b", text
        ):
            errors.append(
                f"{HOMESERVER_INSTALLER}: must remove the cockpit service from firewalld "
                "`public` (permanent), it opens loopback-only 9090 over IPv6 (#4977)"
            )
        for svc, port in FIREWALLD_SERVICE_PORTS.items():
            if port in loopback and re.search(rf"--add-service={svc}\b", text):
                errors.append(
                    f"{HOMESERVER_INSTALLER}: adds firewalld service {svc} "
                    f"({port[0]} {port[1]} is loopback-only, #4977)"
                )
        for proto, port in sorted(loopback):
            if re.search(rf"--add-port={port}/{proto}\b", text):
                errors.append(
                    f"{HOMESERVER_INSTALLER}: opens loopback-only {proto} {port} in firewalld (#4977)"
                )
    return errors


def _published(ports) -> list[tuple[str, int | None, str]]:
    """(protocol, published, mode) for long-syntax ports; short syntax -> mode 'ingress'."""
    out = []
    for p in ports or []:
        if isinstance(p, dict):
            pub = p.get("published")
            out.append(
                (
                    str(p.get("protocol", "tcp")),
                    int(pub) if pub is not None else None,
                    str(p.get("mode", "ingress")),
                )
            )
        else:
            out.append(("tcp", None, "ingress"))
    return out


FLEET_POOL = ipaddress.ip_network("10.200.0.0/16")
INGRESS_SUBNET = ipaddress.ip_network("10.200.0.0/24")


def network_subnets(doc: dict) -> tuple[dict[str, str], list[str]]:
    """(network -> pinned subnet, problems) for the overlays a stack defines."""
    pinned: dict[str, str] = {}
    problems: list[str] = []
    for name, net in (doc.get("networks") or {}).items():
        net = net or {}
        if net.get("external") and str(net.get("name", "")) == "none":
            # #3595: `docker stack deploy` fails ("could not find the
            # corresponding predefined swarm network: network none not found").
            problems.append(
                f"network {name}: swarm services cannot join the predefined `none` network; "
                "use an `internal: true` overlay with a pinned subnet"
            )
            continue
        if net.get("external") or net.get("driver", "overlay") != "overlay":
            continue
        opts = net.get("driver_opts") or {}
        if "com.docker.network.driver.overlay.encrypt" in opts:
            problems.append(
                f"network {name}: `com.docker.network.driver.overlay.encrypt` is ignored by the overlay "
                'driver, which only reads `encrypted` (#3890); use `driver_opts: {encrypted: "true"}`'
            )
        subs = [
            c.get("subnet")
            for c in ((net.get("ipam") or {}).get("config") or [])
            if isinstance(c, dict)
        ]
        if len(subs) != 1 or not subs[0]:
            problems.append(
                f"network {name}: pin exactly one `ipam.config` subnet inside {FLEET_POOL} (#3763)"
            )
            continue
        try:
            sub = ipaddress.ip_network(str(subs[0]))
        except ValueError:
            problems.append(f"network {name}: subnet {subs[0]!r} is not a network address")
            continue
        if not sub.subnet_of(FLEET_POOL) or sub.prefixlen != 24 or sub == INGRESS_SUBNET:
            problems.append(
                f"network {name}: subnet {sub} must be a /24 inside {FLEET_POOL}, not {INGRESS_SUBNET} (ingress)"
            )
            continue
        pinned[name] = str(sub)
    return pinned, problems


def check_file(path: Path, root: Path, *, template: bool = False) -> list[str]:
    rel = path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
    errors: list[str] = []

    def err(msg: str) -> None:
        errors.append(f"{rel}: {msg}")

    if not template and not STACK_NAME.match(path.parent.name):
        err(
            f"stack directory {path.parent.name!r} is not a valid stack name (lowercase, digits, - and _)"
        )
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return [f"{rel}: unparseable YAML: {exc}"]
    if (
        not isinstance(doc, dict)
        or not isinstance(doc.get("services"), dict)
        or not doc["services"]
    ):
        return [f"{rel}: no services"]

    for problem in network_subnets(doc)[1]:
        err(problem)

    for name, sec in (doc.get("secrets") or {}).items():
        sec = sec or {}
        if not sec.get("external"):
            err(
                f"secret {name}: must be `external: true`; secret values never enter git (create it with stackctl.py secret create)"
            )
        if not VERSIONED.match(str(sec.get("name", ""))):
            err(f"secret {name}: needs a versioned `name: <base>_vN` (got {sec.get('name')!r})")
        for key in ("file", "environment", "content"):
            if key in sec:
                err(
                    f"secret {name}: `{key}:` would put the value in git or the sync; use an external secret"
                )

    stack_dir = path.parent.resolve()
    for name, cfg in (doc.get("configs") or {}).items():
        cfg = cfg or {}
        if not VERSIONED.match(str(cfg.get("name", ""))):
            err(
                f"config {name}: needs a versioned `name: <base>_vN` (got {cfg.get('name')!r}); bump N when the file changes"
            )
        for key in ("file", "content", "environment"):
            if key in cfg:
                err(
                    f"config {name}: `{key}:` makes Arcane manage and prune the config, which breaks rollback; "
                    "use `external: true` + `x-apiary-file:`"
                )
        if not cfg.get("external"):
            err(
                f"config {name}: must be `external: true` (stackctl.py creates it from `x-apiary-file:`)"
            )
        src = cfg.get("x-apiary-file")
        if not src:
            err(
                f"config {name}: needs `x-apiary-file:` naming its source inside the stack directory"
            )
            continue
        target = (path.parent / str(src)).resolve()
        if not target.is_relative_to(stack_dir):
            err(
                f"config {name}: file {src!r} leaves the stack directory; Arcane only reads files inside it"
            )
        elif not target.is_file():
            err(f"config {name}: file {src!r} does not exist")

    for svc_name, svc in doc["services"].items():
        svc = svc or {}
        where = f"service {svc_name}"
        for key in ("restart", "container_name"):
            if key in svc:
                err(
                    f"{where}: `{key}:` is ignored by swarm; use deploy.restart_policy / the service name"
                )
        labels = _labels(svc.get("labels"))
        deploy = svc.get("deploy") or {}
        dlabels = _labels(deploy.get("labels"))
        if any(k.startswith("autoheal") for k in (*labels, *dlabels)):
            err(
                f"{where}: autoheal labels do not belong in a swarm stack; swarm restart_policy + healthcheck replace it (#3585)"
            )

        if deploy.get("mode") in JOB_MODES:
            check_job(where, deploy, dlabels, err)
        else:
            hc = svc.get("healthcheck")
            if not isinstance(hc, dict) or hc.get("disable") or not hc.get("test"):
                err(
                    f"{where}: needs a healthcheck with `test:`; failure_action: rollback only works on health"
                )

            rp = deploy.get("restart_policy") or {}
            if rp.get("condition") not in RESTART_CONDITIONS:
                err(
                    f"{where}: deploy.restart_policy.condition must be one of {sorted(RESTART_CONDITIONS)}"
                )

            uc = deploy.get("update_config") or {}
            if uc.get("failure_action") != "rollback":
                err(f"{where}: deploy.update_config.failure_action must be `rollback`")
            if uc.get("order") not in UPDATE_ORDERS:
                err(
                    f"{where}: deploy.update_config.order must be start-first or stop-first (stop-first for host-mode ports)"
                )
            if not uc.get("monitor"):
                err(
                    f"{where}: deploy.update_config.monitor must be set (longer than healthcheck start_period + interval x retries)"
                )
            rc = deploy.get("rollback_config") or {}
            if rc.get("order") not in UPDATE_ORDERS:
                err(f"{where}: deploy.rollback_config.order must be start-first or stop-first")
            if rc.get("failure_action") != "pause":
                err(
                    f"{where}: deploy.rollback_config.failure_action must be `pause` (a failed rollback stops for a human)"
                )

            verdict = dlabels.get("apiary.pause")
            if verdict not in PAUSE_VERDICTS:
                err(
                    f"{where}: deploy.labels apiary.pause must be one of safe|unit|never (default deny)"
                )
            elif not dlabels.get("apiary.pause.reason"):
                err(f"{where}: deploy.labels apiary.pause.reason must say why")
            if verdict in {"safe", "unit"} and deploy.get("mode", "replicated") != "replicated":
                err(
                    f"{where}: apiary.pause={verdict} needs mode replicated; a global service cannot be scaled to 0"
                )
        constraints = [
            str(c).strip() for c in ((deploy.get("placement") or {}).get("constraints") or [])
        ]
        decided = any(HOMESERVER_EXCLUDE.match(c) or HOMESERVER_PIN.match(c) for c in constraints)
        allow = dlabels.get("apiary.homeserver")
        if allow is not None and allow != "allow":
            err(
                f"{where}: deploy.labels apiary.homeserver must be `allow` (or drop it and constrain placement)"
            )
        elif allow == "allow" and not dlabels.get("apiary.homeserver.reason"):
            err(
                f"{where}: deploy.labels apiary.homeserver.reason must say why this service may run on the homeserver"
            )
        elif not decided and allow != "allow":
            err(
                f"{where}: placement must decide the homeserver (#3722): add `node.labels.sensor == false` to keep "
                "off it, pin with `node.labels.sensor == true`, or set deploy.labels apiary.homeserver: allow + reason"
            )

        published = _published(svc.get("ports"))
        if any(SENSOR_PIN.match(c) for c in constraints):
            guarded = _guard_ports(root)
            for proto, pub, mode in published:
                if mode != "host":
                    err(
                        f"{where}: sensor ports must use long syntax with `mode: host`; the ingress mesh "
                        "hides the attacker's source IP (#3593)"
                    )
                elif pub is None:
                    err(f"{where}: sensor ports need an explicit `published:` port")
                elif (proto, pub) not in guarded:
                    err(
                        f"{where}: published {proto} {pub} is not in {SWARM_HOST_PORTS} "
                        f"(or {SWARM_LOOPBACK_PORTS}); home-swarm-host-guard.sh would leave it open on the LAN"
                    )
        elif any(HOMESERVER_PIN.match(c) for c in constraints):
            # #3596: every homeserver-pinned service, not only sensors. An
            # ingress port would publish on every node (the VPS public address
            # included); a host-mode port binds every homeserver address.
            guarded = _guard_ports(root)
            for proto, pub, mode in published:
                if mode != "host":
                    err(
                        f"{where}: a homeserver-pinned port must use long syntax with `mode: host`; "
                        "`mode: ingress` would publish it on every node, the VPS public address included (#3596)"
                    )
                elif pub is None:
                    err(f"{where}: host-mode ports need an explicit `published:` port")
                elif (proto, pub) not in guarded:
                    err(
                        f"{where}: published {proto} {pub} is not in {SWARM_HOST_PORTS} "
                        f"(or {SWARM_LOOPBACK_PORTS}); home-swarm-host-guard.sh would leave it open on the LAN"
                    )

        elif any(PRECISION_PIN.match(c) for c in constraints):
            # #3587: precision has a guard too since the CI mirror moved there.
            guarded = _port_list(root, PRECISION_HOST_PORTS) | _port_list(
                root, PRECISION_BUILDER_PORTS
            )
            for proto, pub, mode in published:
                if mode != "host" or pub is None:
                    err(
                        f"{where}: a precision-pinned port must use long syntax with `mode: host` and an "
                        "explicit `published:`; `mode: ingress` would open it on every node (#3587)"
                    )
                elif (proto, pub) not in guarded:
                    err(
                        f"{where}: published {proto} {pub} is not in {PRECISION_HOST_PORTS} or "
                        f"{PRECISION_BUILDER_PORTS}; the guard would leave it open on the LAN (#3587)"
                    )

        elif any(EDGE_PIN.match(c) for c in constraints):
            for _proto, pub, mode in published:
                if mode != "host" or pub is None:
                    err(
                        f"{where}: an edge port must use long syntax with `mode: host` and an explicit "
                        "`published:`; `mode: ingress` would open it on every node and hide the client's "
                        "address (#3595)"
                    )

        if published:
            nets = svc.get("networks") or []
            names = list(nets) if isinstance(nets, (dict, list)) else []
            defs = doc.get("networks") or {}
            if names and all((defs.get(n) or {}).get("internal") for n in names):
                err(
                    f"{where}: publishes a port but every network is internal; swarm does not publish a "
                    "task's host-mode port then (#3596 gate G1). Add a non-internal overlay"
                )

        if any(HOMESERVER_PIN.match(c) for c in constraints):
            for proto, pub, _mode in published:
                if (proto, pub) in DECOY_FORWARDED_PORTS:
                    err(
                        f"{where}: must not publish {proto} {pub}: portbridge forwards that public port to "
                        "10.8.0.2 for a decoy, so a data store published there would face the internet (#3596)"
                    )

        if "tmpfs" in svc:
            err(
                f"{where}: short-syntax `tmpfs:` is dropped by Arcane's stack deploy (#3888); use "
                "`volumes: - {type: tmpfs, target: ..., tmpfs: {size: ...}}`"
            )

        reservations = (deploy.get("resources") or {}).get("reservations") or {}
        if reservations.get("devices"):
            err(
                f"{where}: deploy.resources.reservations.devices is ignored by swarm; reserve the GPU as "
                f"generic_resources kind {GPU_KIND} (Xore-Inc/apiary-analysis:docs/SWARM-GPU.md)"
            )
        kinds = [
            ((g or {}).get("discrete_resource_spec") or {}).get("kind")
            for g in (reservations.get("generic_resources") or [])
        ]
        if GPU_KIND in kinds:
            if not any(GPU_PIN.match(c) for c in constraints):
                err(
                    f"{where}: a {GPU_KIND} reservation needs the constraint node.labels.gpu == true"
                )
            if uc.get("order") != "stop-first" or rc.get("order") != "stop-first":
                err(
                    f"{where}: a {GPU_KIND} reservation needs stop-first update_config and rollback_config "
                    "(one GPU: a start-first task waits for the unit its predecessor holds)"
                )

        probe = dlabels.get("apiary.probe")
        if probe and not re.match(r"^(tcp:\d+|http:\d+/\S*)$", probe):
            err(f"{where}: apiary.probe {probe!r} must be tcp:PORT or http:PORT/path")

        for key, value in _env_items(svc.get("environment")):
            if SECRETISH_ENV.search(key) and not key.endswith("_FILE"):
                err(
                    f"{where}: environment {key} looks like a secret; use {key}_FILE=/run/secrets/<name>"
                )
            if (
                key.endswith("_FILE")
                and value is not None
                and not value.startswith("/run/secrets/")
                and SECRETISH_ENV.search(key[: -len("_FILE")])
            ):
                err(f"{where}: {key} should point into /run/secrets/")
    return errors


def config_versions(root: Path) -> dict[str, str]:
    """`<base>_vN` -> sha256 of its x-apiary-file, for every stack's configs."""
    found: dict[str, str] = {}
    for path in stack_files(root):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
            continue
        for cfg in (doc.get("configs") or {}).values():
            cfg = cfg or {}
            src = path.parent / str(cfg.get("x-apiary-file") or "")
            if VERSIONED.match(str(cfg.get("name", ""))) and src.is_file():
                found[cfg["name"]] = hashlib.sha256(src.read_bytes()).hexdigest()
    return found


def _next_version(name: str, recorded: dict[str, str]) -> str:
    base = name.rpartition("_v")[0]
    taken = [int(n.rpartition("_v")[2]) for n in recorded if n.rpartition("_v")[0] == base]
    return f"{base}_v{max(taken) + 1}"


def config_problems(found: dict[str, str], recorded: dict[str, str]) -> list[str]:
    """A swarm config is immutable: a changed file needs a new name. stackctl.py
    refuses such a deploy; this says so before the merge."""
    problems = []
    for name, digest in sorted(found.items()):
        if name not in recorded:
            problems.append(
                f"config {name}: not in {CONFIG_VERSIONS}; run scripts/check-swarm-stacks.py --record-configs"
            )
        elif recorded[name] != digest:
            problems.append(
                f"config {name}: its file changed, but {name} already exists with the old content. "
                f"Rename it to {_next_version(name, recorded)} in stack.yml, then run "
                "scripts/check-swarm-stacks.py --record-configs"
            )
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument(
        "--record-configs",
        action="store_true",
        help=f"add new config names to {CONFIG_VERSIONS} (never changes a recorded one)",
    )
    ap.add_argument("files", nargs="*", type=Path)
    args = ap.parse_args(argv)
    root = args.root.resolve()
    versions = root / CONFIG_VERSIONS
    recorded = json.loads(versions.read_text(encoding="utf-8")) if versions.is_file() else {}
    if args.record_configs:
        known = len(recorded)
        recorded = config_versions(root) | recorded
        versions.write_text(json.dumps(recorded, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"{CONFIG_VERSIONS}: {len(recorded) - known} name(s) added")
    if args.files:
        targets = [(f.resolve(), False) for f in args.files]
    else:
        targets = [(p, False) for p in stack_files(root)]
        tpl = root / TEMPLATE
        if tpl.is_file():
            targets.append((tpl, True))
    errors: list[str] = guard_list_overlap(root) + loopback_ipv6_cover(root)
    if not args.files:
        errors += config_problems(config_versions(root), recorded)
    seen: dict[str, str] = {}
    for path, is_template in targets:
        errors += check_file(path, root, template=is_template)
        if is_template:
            continue
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
            continue
        for net, sub in network_subnets(doc)[0].items():
            where = f"{path.parent.name}/{net}"
            if sub in seen:
                errors.append(f"{where}: subnet {sub} is already pinned by {seen[sub]} (#3763)")
            else:
                seen[sub] = where
    if errors:
        sys.stderr.write(f"swarm stack conventions (#3590): {len(errors)} problem(s)\n")
        for e in errors:
            sys.stderr.write(f"  - {e}\n")
        return 1
    print(f"swarm stack conventions (#3590): {len(targets)} file(s) ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
