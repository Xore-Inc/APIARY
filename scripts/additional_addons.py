#!/usr/bin/env python3
"""Run a sensor add-on of an additional source on this installation (docs/MODULES.md).

    additional_addons.py on     NAME --source DIR    switch on, or update
    additional_addons.py off    NAME                 close the public port, stop it
    additional_addons.py remove NAME                 also take it out of the hosts
    additional_addons.py status NAME

DIR is a checkout of the source: the layout of apiary-sensors, with its generated platform.json
and stack files. Its stack runs under the name add-NAME. Nothing is written into this repository.
Recorded data stays in every case. The homeserver's list of extra ports also remembers which
public ports were opened, so off and remove need no source.
It runs over SSH; the accounts there need sudo without a password.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import ipaddress
import json
import re
import shlex
import socket
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

# Numbers no public add-on may take.
HOST_PORTS = range(19700, 19750)
SUBNETS = ipaddress.ip_network("10.200.200.0/24"), ipaddress.ip_network("10.200.249.0/24")
LOG_PREFIX = "add-"

NAME = re.compile(r"[a-z][a-z0-9-]{0,40}")
IMAGE = re.compile(r"ghcr\.io/xore-inc/[a-z0-9._/-]+@sha256:[0-9a-f]{64}")
# Names the platform gives to records of its own that come from no sensor.
RECORD_NAMES = {"suricata", "zeek", "traefik", "portbridge", "huginn"}
ROWS = "/etc/apiary/additional-host-ports.txt"
LOGS = "/opt/stacks/apiary/logs"
MARKERS = "/opt/stacks/apiary/state/init-markers"
CATALOG_INDEX = "dashboard-sensor-catalog-v1"

# Public ports the edge host needs for itself: SSH, web, WireGuard and the swarm's own.
EDGE_PORTS = {
    *(("tcp", p) for p in (80, 443, 2222, 2377, 7946)),
    *(("udp", p) for p in (443, 4789, 7946, 51820)),
}

# What a stack file of a source may say. Anything else is refused by name.
SERVICE_KEYS = {
    *("image", "command", "entrypoint", "ports", "volumes", "environment", "read_only", "user"),
    *("cap_drop", "security_opt", "networks", "healthcheck", "logging", "deploy", "init"),
    *("hostname", "stop_grace_period", "working_dir"),
}
DEPLOY_KEYS = {
    *("mode", "replicas", "placement", "resources", "restart_policy", "update_config"),
    *("rollback_config", "labels"),
}


class Problem(Exception):
    pass


def need(good: object, problem: str) -> None:
    if not good:
        raise Problem(problem)


def number(value: object) -> int:
    """A whole number. YAML and JSON also know 19700.0 and true."""
    if type(value) is not int:
        raise Problem(f"{value!r} is not a whole number")
    return value


def platform_names(root: Path) -> set[str]:
    """The names of the platform's own sensors, with and without a stack."""
    names = set()
    for file in sorted((root / "modules").glob("*.json")):
        module = json.loads(file.read_text(encoding="utf-8"))
        if isinstance(module, dict):
            names |= {s["id"] for s in module.get("sensors", [])}
            names |= {s["name"].removeprefix("sensor-") for s in module.get("stacks", [])}
    catalog = json.loads((root / "modules/sensor-catalog.json").read_text(encoding="utf-8"))
    rows = catalog.get("sensors", []) if isinstance(catalog, dict) else catalog
    return names | {row["id"] for row in rows}


def public_taken(root: Path) -> tuple[set[tuple[str, int]], set[int]]:
    """(public ports, homeserver ports) the platform already uses."""
    public, hosted = set(EDGE_PORTS), set()
    for file in sorted((root / "modules").glob("*.json")):
        module = json.loads(file.read_text(encoding="utf-8"))
        for port in module.get("ports", []) if isinstance(module, dict) else []:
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


def check_stack(doc: dict, name: str, ports: list[dict], cidrs: set[str], log_dir: str) -> None:
    """Hold a stack file against what the source's platform.json says and what a decoy needs."""
    need(isinstance(doc, dict), "the stack file is no mapping")
    unknown = set(doc) - {"services", "networks", "volumes"}
    need(not unknown, f"the stack file has {sorted(map(str, unknown))}")
    volumes = doc.get("volumes") or {}
    for key, volume in volumes.items():
        kept = {"external": True, "name": (volume or {}).get("name", key)}
        need(
            volume == kept
            and str(kept["name"]).startswith(f"{name}-")
            and NAME.fullmatch(kept["name"]),
            f"volume {key}: only an external volume named {name}-... may be used",
        )
    networks = doc.get("networks") or {}
    found = set()
    for key, network in networks.items():
        need(
            isinstance(network, dict)
            and set(network) <= {"driver", "ipam", "driver_opts", "internal"},
            f"network {key}: only a network of the stack's own may be used",
        )
        options = network.get("driver_opts") or {}
        need(
            network.get("driver") == "overlay"
            and set(options) <= {"com.docker.network.driver.mtu"},
            f"network {key} is no plain overlay",
        )
        config = (network.get("ipam") or {}).get("config") or []
        need(len(config) == 1 and set(config[0]) == {"subnet"}, f"network {key} needs one subnet")
        found.add(str(config[0]["subnet"]))
    need(found == cidrs, f"subnets {sorted(found)} are not those in platform.json {sorted(cidrs)}")

    services = doc.get("services")
    need(isinstance(services, dict) and services, "the stack file has no service")
    published = []
    for key, service in services.items():
        where = f"service {key}"
        need(isinstance(service, dict), f"{where} is no mapping")
        unknown = set(service) - SERVICE_KEYS
        need(not unknown, f"{where} has {sorted(map(str, unknown))}")
        image = service.get("image")
        need(
            isinstance(image, str) and IMAGE.fullmatch(image),
            f"{where}: every image must be named by its digest at ghcr.io/xore-inc",
        )
        need(
            not image.endswith("0" * 64),
            f"{where}: the image has no digest yet; build it and pin it",
        )
        need(service.get("read_only") is True, f"{where} must be read_only")
        need(service.get("cap_drop") == ["ALL"], f"{where} must drop ALL capabilities")
        need(
            service.get("security_opt", []) in ([], ["no-new-privileges:true"]),
            f"{where} may have no other security_opt than no-new-privileges",
        )
        need(
            re.fullmatch(r"[1-9][0-9]*(:[1-9][0-9]*)?", str(service.get("user"))),
            f"{where} must name its user by number, not root",
        )
        logging = service.get("logging", {"driver": "local"})
        need(
            isinstance(logging, dict)
            and set(logging) <= {"driver", "options"}
            and logging.get("driver") in ("local", "json-file")
            and set(logging.get("options") or {}) <= {"max-size", "max-file", "compress"},
            f"{where}: logging stays on the host: local or json-file, with sizes only",
        )
        used = service.get("networks")
        need(
            isinstance(used, list) and used and set(used) <= set(networks),
            f"{where} must use the networks of its stack",
        )
        for port in service.get("ports") or []:
            need(
                isinstance(port, dict)
                and set(port) == {"target", "published", "protocol", "mode"}
                and port["mode"] == "host",
                f"{where}: a port needs target, published, protocol and mode: host",
            )
            published.append((port["protocol"], number(port["published"])))
        for mount in service.get("volumes") or []:
            need(isinstance(mount, dict), f"{where}: mount {mount!r} must be written as a mapping")
            kind, source = mount.get("type"), mount.get("source")
            keys = set(mount) - {"type", "source", "target", "read_only"}
            allowed = (
                (kind == "bind" and source == f"{LOGS}/{log_dir}" and not keys)
                or (kind == "bind" and source == MARKERS and mount.get("read_only") and not keys)
                or (kind == "volume" and source in volumes and not keys)
                or (kind == "tmpfs" and source is None and keys <= {"tmpfs"})
            )
            need(allowed, f"{where} may not mount {kind} {source}")
        deploy = service.get("deploy") or {}
        unknown = set(deploy) - DEPLOY_KEYS
        need(not unknown, f"{where}: deploy has {sorted(map(str, unknown))}")
        need(
            deploy.get("mode", "replicated") == "replicated" and deploy.get("replicas", 1) == 1,
            f"{where} must run once",
        )
        need(
            (deploy.get("placement") or {}) == {"constraints": ["node.labels.sensor == true"]},
            f"{where} must be placed on the sensor node",
        )
        limits = (deploy.get("resources") or {}).get("limits") or {}
        need(
            limits.get("memory") and limits.get("cpus"), f"{where} needs limits for memory and cpus"
        )
    declared = [(p["proto"], p["port"]) for p in ports]
    need(
        sorted(published) == sorted(declared),
        f"published ports {sorted(published)} are not those in platform.json {sorted(declared)}",
    )


def load(source: Path, name: str, root: Path = ROOT) -> dict:
    """Everything about one add-on, checked. Raises Problem with what is wrong."""
    need(NAME.fullmatch(name), f"{name!r} is not an add-on name")
    need(name not in platform_names(root) | RECORD_NAMES, f"the platform has a sensor named {name}")
    platform = json.loads((source / "platform.json").read_text(encoding="utf-8"))
    path = f"addons/{name}/stack.yml"
    stacks = [s["name"] for s in platform["stacks"] if s["path"] == path]
    stack = f"sensor-{name}"
    need(stacks == [stack], f"{source}: platform.json has no stack {stack} at {path}")
    doc = yaml.safe_load((source / path).read_text(encoding="utf-8"))

    public, hosted = public_taken(root)
    ports = [p for p in platform["ports"] if p["stack"] == stack]
    for p in ports:
        need(
            p["proto"] in ("tcp", "udp")
            and number(p["port"]) in HOST_PORTS
            and p["port"] not in hosted,
            f"host port {p['proto']}/{p['port']} is not free in {HOST_PORTS}",
        )
        if p.get("public_port") is not None:
            proto = p.get("public_proto", p["proto"])
            need(
                proto in ("tcp", "udp") and 0 < number(p["public_port"]) < 65536,
                f"{proto}/{p['public_port']} is not a port",
            )
            need(
                (proto, p["public_port"]) not in public,
                f"public {proto}/{p['public_port']} is taken by the platform",
            )
            need(proto == p["proto"], f"public {proto} needs a host port of the same protocol")
            need(
                p.get("proxy_protocol"),
                "only a port that takes a PROXY header can be made public here",
            )
    cidrs = {s["cidr"] for s in platform["subnets"] if s["stack"] == stack}
    for cidr in cidrs:
        network = ipaddress.ip_network(cidr)
        need(
            network.prefixlen >= 24
            and SUBNETS[0].network_address <= network.network_address
            and network.broadcast_address <= SUBNETS[1].broadcast_address,
            f"subnet {network} is outside the range for additional add-ons",
        )
    log_dir = LOG_PREFIX + name
    logs = [s["dir"] for s in platform["sources"] if s["sensor"] == name]
    need(logs == [log_dir], f"the log folder of {name} must be {log_dir}")
    rows = [s for s in platform["sensors"] if s["id"] == name]
    need(len(rows) == 1, f"platform.json describes {len(rows)} sensors named {name}")
    check_stack(doc, name, ports, cidrs, log_dir)
    return {
        "name": name,
        "stack": LOG_PREFIX + name,
        # What was checked is what is deployed.
        "stack_text": yaml.safe_dump(doc, sort_keys=False),
        "volumes": [v["name"] for v in (doc.get("volumes") or {}).values()],
        "ports": ports,
        "log_dir": log_dir,
        "row": rows[0],
    }


Ports = list[tuple[str, int]]


def read_rows(text: str) -> dict[str, dict[str, Ports]]:
    """The list of extra ports: for each add-on its host ports and the public ones it opened."""
    found: dict[str, dict[str, Ports]] = {}
    owner = None
    for line in text.splitlines():
        words = line.split()
        if line.startswith("# addon ") and len(words) == 3 and NAME.fullmatch(words[2]):
            owner = found.setdefault(words[2], {"host": [], "public": []})
        elif owner is not None and len(words) == 4 and words[:2] == ["#", "public"]:
            owner["public"].append((words[2], int(words[3])))
        elif owner is not None and len(words) == 2:
            owner["host"].append((words[0], int(words[1])))
        elif words:
            raise Problem(f"{ROWS} has a line this tool did not write: {line!r}")
    return found


def write_rows(rows: dict[str, dict[str, Ports]]) -> str:
    text = ""
    for name, held in rows.items():
        text += f"# addon {name}\n"
        text += "".join(f"# public {proto} {port}\n" for proto, port in held["public"])
        text += "".join(f"{proto} {port}\n" for proto, port in held["host"])
    return text


def not_held_by_another(rows: dict[str, dict[str, Ports]], name: str, kind: str, ports: Ports):
    for other, held in rows.items():
        taken = set(held[kind]) & set(ports)
        need(other == name or not taken, f"{kind} port {sorted(taken)} is taken by add-on {other}")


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
            by = f"{getpass.getuser()}@{socket.gethostname()}"
            note = shlex.quote(f"by={by} action={change}")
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
    return f"base64 -d <<<'{encoded}' | {command}"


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
  grep -q ADDITIONAL_PORTS /usr/local/libexec/$guard ||
    { echo "$guard is older than the platform; run ops/firewall/install-host-guards.sh" >&2; exit 1; }
done
for unit in home-wg-forward home-swarm-host-guard; do
  systemctl is-active -q $unit || { echo "$unit is not running" >&2; exit 1; }
  systemctl cat $unit | grep ^ExecReload= >/dev/null ||
    { echo "$unit is older than the platform; run ops/firewall/install-host-guards.sh" >&2; exit 1; }
done
sudo -n test -s /etc/apiary/es-clients/apiary-addon-catalog.curlrc ||
  { echo "no account for the catalogue; run scripts/es-security-provision.py" >&2; exit 1; }
config=$(sudo -n docker service inspect elk_filebeat --format \
  '{{range .Spec.TaskTemplate.ContainerSpec.Configs}}{{println .ConfigName}}{{end}}' | grep filebeat_config)
sudo -n docker config inspect "$config" --format '{{printf "%s" .Spec.Data}}' | grep additional-sensor-name >/dev/null ||
  { echo "the running log collector does not read add-on folders yet; deploy the elk stack" >&2; exit 1; }
""",
    )


def current_rows(hosts: Hosts) -> dict[str, dict[str, Ports]]:
    return read_rows(hosts.run(hosts.manager, f"sudo -n cat {ROWS} 2>/dev/null || true"))


def set_rows(hosts: Hosts, name: str, held: dict[str, Ports] | None) -> None:
    """Replace this add-on's rows. The guards read the new list before it takes the old one's
    place, and hook their new rules in before the old ones go: they are never down. Done also when the rows
    are the same, in case the guards did not get that far the last time."""
    rows = current_rows(hosts)
    rows.pop(name, None)
    if held:
        not_held_by_another(rows, name, "host", held["host"])
        not_held_by_another(rows, name, "public", held["public"])
        rows[name] = held
    lib, etc = "/usr/local/libexec/apiary-home", "/etc/apiary/homeserver"
    lists = " ".join(f"{etc}-swarm-{n}.txt" for n in ("host-ports", "loopback-ports"))
    lists += f" {etc}-swarm-builder-ports.txt {etc}-swarm-task-hosts.txt"
    hosts.run(
        hosts.manager,
        piped(write_rows(rows), f"sudo -n tee {ROWS}.new >/dev/null")
        + f"""
sudo -n env ADDITIONAL_PORTS={ROWS}.new {lib}-wg-forward check {etc}-wg-ports.txt
sudo -n env ADDITIONAL_PORTS={ROWS}.new {lib}-swarm-host-guard check {lists}
sudo -n mv {ROWS}.new {ROWS}
for unit in home-wg-forward home-swarm-host-guard; do
  sudo -n systemctl reload $unit
  systemctl is-active -q $unit
done""",
        f"port-rows addon={name}",
    )


def public(addon: dict) -> Ports:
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


def deploy(hosts: Hosts, stack: str, text: str) -> None:
    """Deploy a stack and wait until it runs. A version that is rolled back is an error."""
    command = (
        "sudo -n timeout 600 docker stack deploy --with-registry-auth --prune --detach=false "
        f"-c - {stack} >/dev/null"
    )
    hosts.run(
        hosts.manager,
        piped(text, command)
        + f"""
state=$(sudo -n docker service ls --filter label=com.docker.stack.namespace={stack} \\
  --format '{{{{.Replicas}}}}' | sort -u)
[ "$state" = 1/1 ] || {{ echo "{stack} is not running ($state)" >&2; exit 1; }}""",
        f"deploy stack={stack}",
    )


def listening(ports: Ports) -> str:
    """Shell: print which of these ports something on the host listens on."""
    lines = []
    for proto, port in ports:
        flag = "t" if proto == "tcp" else "u"
        lines.append(f"[ -z \"$(ss -H -ln{flag} 'sport = :{port}')\" ] || echo {proto} {port}")
    return "\n".join(lines)


def close_public(hosts: Hosts, name: str, ports: Ports) -> None:
    """Close these ports, and take the forwarder away."""
    if ports:
        hosts.run(hosts.edge, firewall(ports, "remove"), f"close-port addon={name}")
    remove_stack(hosts, f"edge-add-{name}")


def remove_stack(hosts: Hosts, stack: str) -> None:
    hosts.run(
        hosts.manager,
        f"! sudo -n docker stack ls --format '{{{{.Name}}}}' | grep -x {stack} >/dev/null || "
        f"sudo -n docker stack rm {stack} >/dev/null",
        f"remove stack={stack}",
    )


def store_row(hosts: Hosts, addon: dict, root: Path) -> None:
    """The catalogue row, with an account that can write nothing else. The index takes a row of
    any shape: nothing in it is searched."""
    call = (
        "sudo -n docker run --rm -i --network apiary-es --user 0:0 "
        "--mount type=bind,src=/etc/apiary/es-ca/ca.crt,dst=/ca.crt,readonly "
        "--mount type=bind,src=/etc/apiary/es-clients/apiary-addon-catalog.curlrc,"
        "dst=/es.curlrc,readonly "
        f"{curl_image(root)} -K /es.curlrc --cacert /ca.crt -sS -m 20 "
        "-H 'Content-Type: application/json' "
    )
    index = f"https://elasticsearch:9200/{CATALOG_INDEX}"
    settings = {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {"dynamic": False},
    }
    hosts.run(
        hosts.manager,
        f'[ "$({call} -o /dev/null -w "%{{http_code}}" -I {index} </dev/null)" = 200 ] || '
        + piped(json.dumps(settings), f"{call} --fail-with-body -X PUT --data-binary @- {index}")
        + " >/dev/null\n"
        + piped(
            json.dumps(addon["row"]),
            f"{call} --fail-with-body -X PUT --data-binary @- {index}/_doc/{addon['name']} >/dev/null",
        ),
        f"catalogue addon={addon['name']}",
    )


def switch_on(hosts: Hosts, addon: dict, hub: str, open_port: bool, root: Path = ROOT) -> None:
    name, stack = addon["name"], addon["stack"]
    host_ports = [(p["proto"], p["port"]) for p in addon["ports"]]
    wanted = public(addon) if open_port else []
    check_host(hosts)
    rows = current_rows(hosts)
    opened = rows.get(name, {"public": []})["public"]
    not_held_by_another(rows, name, "public", wanted)
    new = [p for p in wanted if p not in opened]
    if new:
        busy = hosts.run(hosts.edge, listening(new)).split("\n")
        need(not any(busy), f"{hosts.edge} already uses {', '.join(filter(None, busy))}")
    # The guards first: a published port is never open to the home network. The rows of the
    # version that still runs stay until the new one does.
    held = rows.get(name, {"host": []})["host"]
    both = held + [p for p in host_ports if p not in held]
    set_rows(hosts, name, {"host": both, "public": opened})
    volumes = "".join(f"sudo -n docker volume create {v} >/dev/null\n" for v in addon["volumes"])
    hosts.run(
        hosts.manager,
        f"sudo -n install -d -o 65534 -g 65534 -m 0755 {LOGS}/{addon['log_dir']}\n{volumes}",
        f"folders addon={name}",
    )
    deploy(hosts, stack, addon["stack_text"])
    store_row(hosts, addon, root)
    gone = [p for p in opened if p not in wanted]
    if not wanted:
        close_public(hosts, name, gone)
    else:
        if gone:
            hosts.run(hosts.edge, firewall(gone, "remove"), f"close-port addon={name}")
        # Written down before it is opened, so that off always knows what to close.
        set_rows(hosts, name, {"host": both, "public": opened + new})
        deploy(hosts, f"edge-add-{name}", forwarder_stack(addon, forwarder_image(root), hub))
        up = hosts.run(hosts.edge, listening(wanted)).split("\n")
        missing = [f"{proto} {port}" for proto, port in wanted if f"{proto} {port}" not in up]
        need(hosts.dry_run or not missing, f"the forwarder does not hold {', '.join(missing)}")
        hosts.run(hosts.edge, firewall(wanted, "add"), f"open-port addon={name}")
    set_rows(hosts, name, {"host": host_ports, "public": wanted})


def switch_off(hosts: Hosts, name: str) -> None:
    held = current_rows(hosts).get(name)
    close_public(hosts, name, held["public"] if held else [])
    stack = LOG_PREFIX + name
    hosts.run(
        hosts.manager,
        f"for s in $(sudo -n docker service ls -q --filter label=com.docker.stack.namespace={stack}); "
        'do sudo -n docker service scale "$s=0" >/dev/null; done',
        f"stop stack={stack}",
    )
    if held:
        set_rows(hosts, name, {"host": held["host"], "public": []})


def remove(hosts: Hosts, name: str) -> None:
    switch_off(hosts, name)
    remove_stack(hosts, LOG_PREFIX + name)
    set_rows(hosts, name, None)
    # The logs, the events, the volumes and the catalogue row stay: old records keep their
    # description.


def status(hosts: Hosts, name: str) -> None:
    print(
        hosts.run(
            hosts.manager,
            "sudo -n docker service ls --format '{{.Name}} {{.Replicas}}' "
            f"| grep -E '^(edge-)?add-{name}_' || echo 'no service'\n",
        ),
        end="",
    )
    held = current_rows(hosts).get(name)
    print(f"ports {held}" if held else "no port rows")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("action", choices=["on", "off", "remove", "status"])
    parser.add_argument("name")
    parser.add_argument("--source", type=Path, help="on: checkout of the add-on source")
    parser.add_argument("--manager", default="homeserver", help="SSH name of the swarm manager")
    parser.add_argument("--edge", default="vps", help="SSH name of the public host")
    parser.add_argument("--hub", default="10.8.0.2", help="the manager's address in the tunnel")
    parser.add_argument("--no-public", action="store_true", help="on: keep the public port closed")
    parser.add_argument("--dry-run", action="store_true", help="print what would run")
    args = parser.parse_args(argv)
    hosts = Hosts(args.manager, args.edge, args.dry_run)
    try:
        ipaddress.IPv4Address(args.hub)
        need(NAME.fullmatch(args.name), f"{args.name!r} is not an add-on name")
        if args.action == "on":
            need(args.source, "on needs --source")
            switch_on(hosts, load(args.source, args.name), args.hub, not args.no_public)
        else:
            {"off": switch_off, "remove": remove, "status": status}[args.action](hosts, args.name)
    except (Problem, ValueError, OSError, KeyError, TypeError, yaml.YAMLError) as exc:
        print(f"::error::{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
