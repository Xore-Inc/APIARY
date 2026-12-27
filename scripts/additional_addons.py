#!/usr/bin/env python3
"""Run a sensor add-on of an additional source on this installation (docs/MODULES.md).

    additional_addons.py on     NAME --source DIR    switch on, or update
    additional_addons.py off    NAME --source DIR    close the public port, stop it
    additional_addons.py remove NAME --source DIR    also take it out of the hosts
    additional_addons.py status NAME --source DIR

DIR is a checkout of the source: the layout of apiary-sensors, with its generated platform.json
and stack files. Nothing is written into this repository. Recorded data stays in every case.
It runs over SSH; the accounts there need sudo without a password.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Numbers no public add-on may take.
HOST_PORTS = range(19700, 19750)
SUBNETS = ipaddress.ip_network("10.200.200.0/24"), ipaddress.ip_network("10.200.249.0/24")
LOG_PREFIX = "add-"

NAME = re.compile(r"^[a-z][a-z0-9-]{0,40}$")
IMAGE = re.compile(r"^ghcr\.io/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$")
ROWS = "/etc/apiary/additional-host-ports.txt"
LOGS = "/opt/stacks/apiary/logs"
CATALOG_INDEX = "dashboard-sensor-catalog"


class Problem(Exception):
    pass


def public_taken(root: Path) -> tuple[set[tuple[str, int]], set[int]]:
    """(public ports, homeserver ports) the platform already uses."""
    public, hosted = set(), set()
    for file in sorted((root / "modules").glob("*.json")):
        for port in json.loads(file.read_text(encoding="utf-8")).get("ports", []):
            hosted.add(port["port"])
            if port.get("public_port"):
                public.add((port.get("public_proto", port["proto"]), port["public_port"]))
    stack = (root / "swarm/stacks/vps-portbridge/stack.yml").read_text(encoding="utf-8")
    for proto, port, hub_port in re.findall(r"\b(tcp|udp):(\d+):[0-9.]+:(\d+)", stack):
        public.add((proto, int(port)))
        hosted.add(int(hub_port))
    return public, hosted


def forwarder_image(root: Path) -> str:
    stack = (root / "swarm/stacks/vps-portbridge/stack.yml").read_text(encoding="utf-8")
    found = re.search(r"image: (ghcr\.io/\S*honeypot-vps-portbridge@sha256:[0-9a-f]{64})", stack)
    if not found:
        raise Problem("no forwarder image in the platform's portbridge stack")
    return found[1]


def load(source: Path, name: str, root: Path = ROOT) -> dict:
    """Everything about one add-on, checked. Raises Problem with what is wrong."""
    if not NAME.match(name):
        raise Problem(f"{name!r} is not an add-on name")
    platform = json.loads((source / "platform.json").read_text(encoding="utf-8"))
    path = f"addons/{name}/stack.yml"
    stacks = [s["name"] for s in platform["stacks"] if s["path"] == path]
    if len(stacks) != 1 or stacks[0] != f"sensor-{name}":
        raise Problem(f"{source}: platform.json has no stack sensor-{name} at {path}")
    stack = stacks[0]
    text = (source / path).read_text(encoding="utf-8")

    images = re.findall(r"^\s+image: (\S+)$", text, re.M)
    if not images or not all(IMAGE.match(i) for i in images):
        raise Problem(f"{path}: every image must be named by its digest at ghcr.io")
    if any(i.endswith("0" * 64) for i in images):
        raise Problem(f"{path}: the image has no digest yet; build it and pin it first")

    public, hosted = public_taken(root)
    ports = [p for p in platform["ports"] if p["stack"] == stack]
    for p in ports:
        if p["proto"] not in ("tcp", "udp") or p["port"] not in HOST_PORTS or p["port"] in hosted:
            raise Problem(f"host port {p['proto']}/{p['port']} is not free in {HOST_PORTS}")
        if p.get("public_port"):
            proto = p.get("public_proto", p["proto"])
            if proto not in ("tcp", "udp") or not 0 < p["public_port"] < 65536:
                raise Problem(f"{proto}/{p['public_port']} is not a port")
            if (proto, p["public_port"]) in public:
                raise Problem(f"public {proto}/{p['public_port']} is taken by the platform")
            if not p.get("proxy_protocol"):
                raise Problem("only a port that takes a PROXY header can be made public here")
    for subnet in (s for s in platform["subnets"] if s["stack"] == stack):
        network = ipaddress.ip_network(subnet["cidr"])
        if not SUBNETS[0].network_address <= network.network_address <= SUBNETS[1].network_address:
            raise Problem(f"subnet {network} is outside the range for additional add-ons")

    logs = [s["dir"] for s in platform["sources"] if s["sensor"] == name]
    if len(logs) != 1 or not logs[0].startswith(LOG_PREFIX) or not NAME.match(logs[0]):
        raise Problem(f"the log folder of {name} must be {LOG_PREFIX}<name>")
    rows = [s for s in platform["sensors"] if s["id"] == name]
    if len(rows) != 1:
        raise Problem(f"platform.json describes {len(rows)} sensors named {name}")
    return {
        "name": name,
        "stack": stack,
        "stack_text": text,
        "ports": ports,
        "log_dir": logs[0],
        "row": rows[0],
    }


def with_rows(current: str, name: str, ports: list[dict]) -> str:
    """The extra port list with this add-on's rows replaced by these."""
    blocks: dict[str, list[str]] = {}
    owner = None
    for line in current.splitlines():
        if line.startswith("# addon "):
            owner = line[len("# addon ") :]
            blocks[owner] = []
        elif line and owner:
            blocks[owner].append(line)
    blocks.pop(name, None)
    if ports:
        blocks[name] = [f"{p['proto']} {p['port']}" for p in ports]
    return "".join(f"# addon {k}\n" + "".join(f"{r}\n" for r in v) for k, v in blocks.items())


def forwarder_stack(addon: dict, image: str, hub: str) -> str:
    """A second, small portbridge for this add-on's public ports only."""
    rules = " ".join(
        f"{p.get('public_proto', p['proto'])}:{p['public_port']}:{hub}:{p['port']}:pp"
        for p in addon["ports"]
        if p.get("public_port")
    )
    return f"""services:
  portbridge:
    image: {image}
    networks: [hostnet]
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    read_only: true
    environment:
      LISTEN_IP: 0.0.0.0
      RULES: "{rules}"
      BLACKHOLE_LIST: /blackhole/mass_scanner.txt
      BLACKHOLE_MANUAL_LIST: /blackhole/manual.txt
    volumes:
      - type: volume
        source: blackhole
        target: /blackhole
        read_only: true
    healthcheck:
      test: ["CMD", "/portbridge", "-healthcheck"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 20s
    deploy:
      replicas: 1
      placement:
        constraints: [node.labels.edge == true]
      resources:
        limits:
          cpus: "0.5"
          memory: 128M
      restart_policy: {{condition: any, delay: 5s}}
      update_config: {{order: stop-first, failure_action: rollback, monitor: 60s}}
networks:
  hostnet:
    external: true
    name: host
volumes:
  blackhole:
    external: true
    name: vps_portbridge-blackhole
"""


class Hosts:
    def __init__(self, manager: str, edge: str, dry_run: bool):
        self.manager, self.edge, self.dry_run = manager, edge, dry_run

    def run(self, host: str, script: str, change: str | None = None) -> str:
        """Run a shell script there. A change is logged there with the account that made it."""
        if change:
            note = shlex.quote(f"action={change}")
            script += f'\nlogger -t apiary-addons "account=$(id -un) "{note}\n'
        if self.dry_run:
            print(f"--- {host}\n{script.strip()}")
            return ""
        done = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", host, "bash", "-s"],
            input="set -euo pipefail\n" + script,
            capture_output=True,
            text=True,
        )
        if done.returncode:
            raise Problem(f"{host}: {(done.stderr or done.stdout).strip()[-600:]}")
        if change:
            print(f"{host}: {change}")
        return done.stdout


def piped(text: str, command: str) -> str:
    """Feed a text to a command without quoting it into the script."""
    encoded = base64.b64encode(text.encode()).decode()
    return f"base64 -d <<<{encoded} | {command}"


def curl_image(root: Path) -> str:
    """The curl image the installer uses to reach Elasticsearch."""
    script = (root / "scripts/install-homeserver.sh").read_text(encoding="utf-8")
    found = re.search(r"ghcr\.io/xore-inc/base-curl:[0-9.]+@sha256:[0-9a-f]{64}", script)
    if not found:
        raise Problem("no curl image in scripts/install-homeserver.sh")
    return found[0]


def check_host(hosts: Hosts) -> None:
    """The platform parts an additional add-on needs must be live before anything changes."""
    hosts.run(
        hosts.manager,
        r"""
for guard in apiary-home-swarm-host-guard apiary-home-wg-forward; do
  grep -q additional-host-ports /usr/local/libexec/$guard ||
    { echo "$guard is older than the platform; run ops/firewall/install-host-guards.sh" >&2; exit 1; }
done
config=$(sudo -n docker service inspect elk_filebeat --format \
  '{{range .Spec.TaskTemplate.ContainerSpec.Configs}}{{println .ConfigName}}{{end}}' | grep filebeat_config)
sudo -n docker config inspect "$config" --format '{{printf "%s" .Spec.Data}}' | grep -q '/logs/add-\*' ||
  { echo "the running log collector does not read add-on folders yet; deploy the elk stack" >&2; exit 1; }
""",
    )


def set_rows(hosts: Hosts, name: str, ports: list[dict]) -> None:
    current = hosts.run(hosts.manager, f"sudo -n cat {ROWS} 2>/dev/null || true")
    wanted = with_rows(current, name, ports)
    if wanted == current and not hosts.dry_run:
        return
    hosts.run(
        hosts.manager,
        piped(wanted, f"sudo -n tee {ROWS}.new >/dev/null")
        + f"\nsudo -n mv {ROWS}.new {ROWS}\n"
        + "sudo -n systemctl restart home-wg-forward home-swarm-host-guard\n"
        + "systemctl is-active home-wg-forward home-swarm-host-guard >/dev/null",
        f"port-rows addon={name}",
    )


def public(addon: dict) -> list[tuple[str, int]]:
    return [
        (p.get("public_proto", p["proto"]), p["public_port"])
        for p in addon["ports"]
        if p.get("public_port")
    ]


def firewall(ports: list[tuple[str, int]], action: str) -> str:
    """Open or close public ports without reloading the firewall."""
    lines = []
    for proto, port in ports:
        cmd = f"sudo -n firewall-cmd --zone=public --{action}-port={port}/{proto}"
        ufw = "allow" if action == "add" else "delete allow"
        lines.append(
            "if command -v firewall-cmd >/dev/null; then "
            f"{cmd} >/dev/null; {cmd} --permanent >/dev/null; "
            f"else sudo -n ufw {ufw} {port}/{proto} >/dev/null; fi"
        )
    return "\n".join(lines)


def close_public(hosts: Hosts, addon: dict) -> None:
    name, ports = addon["name"], public(addon)
    if not ports:
        return
    hosts.run(hosts.edge, firewall(ports, "remove"), f"close-port addon={name}")
    hosts.run(
        hosts.manager,
        f"! sudo -n docker stack ls --format '{{{{.Name}}}}' | grep -qx edge-add-{name} || "
        f"sudo -n docker stack rm edge-add-{name} >/dev/null",
        f"forwarder-removed addon={name}",
    )


def switch_on(hosts: Hosts, addon: dict, hub: str, open_port: bool, root: Path = ROOT) -> None:
    name, stack = addon["name"], addon["stack"]
    check_host(hosts)
    # The guards first: a published port is never open to the home network.
    set_rows(hosts, name, addon["ports"])
    hosts.run(
        hosts.manager,
        f"sudo -n install -d -o 65534 -g 65534 -m 0755 {LOGS}/{addon['log_dir']}",
        f"log-folder addon={name}",
    )
    deploy = f"sudo -n docker stack deploy --with-registry-auth --prune -c - {stack} >/dev/null"
    hosts.run(hosts.manager, piped(addon["stack_text"], deploy), f"deploy stack={stack}")
    hosts.run(
        hosts.manager,
        f"""
for attempt in $(seq 1 60); do
  sleep 3
  state=$(sudo -n docker service ls --filter label=com.docker.stack.namespace={stack} \\
    --format '{{{{.Replicas}}}}' | sort -u)
  [ "$state" != 1/1 ] || exit 0
done
echo "{stack} is not running: sudo docker service ps the services of the stack" >&2
exit 1
""",
    )
    es = (
        "sudo -n docker run --rm -i --network apiary-es --user 0:0 "
        "-v /etc/apiary/es-ca/ca.crt:/ca.crt:ro "
        "-v /etc/apiary/es-clients/apiary-admin.curlrc:/es.curlrc:ro "
        f"{curl_image(root)} -K /es.curlrc --cacert /ca.crt -sS -m 20 --fail-with-body "
        "-X PUT -H 'Content-Type: application/json' --data-binary @- "
        f"https://elasticsearch:9200/{CATALOG_INDEX}/_doc/{name} >/dev/null"
    )
    hosts.run(hosts.manager, piped(json.dumps(addon["row"]), es), f"catalogue addon={name}")
    if not (open_port and public(addon)):
        close_public(hosts, addon)
        return
    edge = f"sudo -n docker stack deploy --with-registry-auth -c - edge-add-{name} >/dev/null"
    hosts.run(
        hosts.manager,
        piped(forwarder_stack(addon, forwarder_image(root), hub), edge),
        f"deploy stack=edge-add-{name}",
    )
    hosts.run(hosts.edge, firewall(public(addon), "add"), f"open-port addon={name}")


def switch_off(hosts: Hosts, addon: dict) -> None:
    close_public(hosts, addon)
    stack = addon["stack"]
    hosts.run(
        hosts.manager,
        f"for s in $(sudo -n docker service ls -q --filter label=com.docker.stack.namespace={stack}); "
        'do sudo -n docker service scale "$s=0" >/dev/null; done',
        f"stop stack={stack}",
    )


def remove(hosts: Hosts, addon: dict) -> None:
    close_public(hosts, addon)
    stack = addon["stack"]
    hosts.run(
        hosts.manager,
        f"! sudo -n docker stack ls --format '{{{{.Name}}}}' | grep -qx {stack} || "
        f"sudo -n docker stack rm {stack} >/dev/null",
        f"remove stack={stack}",
    )
    set_rows(hosts, addon["name"], [])
    # The logs, the events and the catalogue row stay: old records keep their description.


def status(hosts: Hosts, addon: dict) -> None:
    name = addon["name"]
    print(
        hosts.run(
            hosts.manager,
            "sudo -n docker service ls --format '{{.Name}} {{.Replicas}}' "
            f"| grep -E '^(sensor-{name}|edge-add-{name})_' || echo 'no service'\n"
            f"sudo -n grep -A9 -x '# addon {name}' {ROWS} 2>/dev/null || echo 'no port rows'",
        ),
        end="",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("action", choices=["on", "off", "remove", "status"])
    parser.add_argument("name")
    parser.add_argument("--source", type=Path, required=True, help="checkout of the add-on source")
    parser.add_argument("--manager", default="homeserver", help="SSH name of the swarm manager")
    parser.add_argument("--edge", default="vps", help="SSH name of the public host")
    parser.add_argument("--hub", default="10.8.0.2", help="the manager's address in the tunnel")
    parser.add_argument("--no-public", action="store_true", help="on: keep the public port closed")
    parser.add_argument("--dry-run", action="store_true", help="print what would run")
    args = parser.parse_args(argv)
    hosts = Hosts(args.manager, args.edge, args.dry_run)
    try:
        ipaddress.IPv4Address(args.hub)
        addon = load(args.source, args.name)
        if args.action == "on":
            switch_on(hosts, addon, args.hub, not args.no_public)
        else:
            {"off": switch_off, "remove": remove, "status": status}[args.action](hosts, addon)
    except (Problem, ValueError, OSError, KeyError) as exc:
        print(f"::error::{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
