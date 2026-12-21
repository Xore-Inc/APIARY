#!/usr/bin/env python3
"""Compose misconfiguration lint (#3514).

compose-drift-watch.py asks "does the live stack match the committed file", and the
image scans ask "does a base layer have a known CVE". Neither asks whether the file
itself grants too much. This does, for every tracked compose file and swarm stack.

Why not `trivy config` for these: trivy reads Dockerfiles (see the `Dockerfile
misconfiguration` step in quality.yml) but has no docker-compose parser, so its run
over this repository reports Dockerfile findings only. This script is the compose half.

Rules (per service):
  C001 privileged: true
  C002 network_mode: host, or (a swarm stack) a network whose name is `host`
  C003 pid / ipc / userns_mode / uts: host
  C004 a bind mount of a host path that hands over the host: `/`, the Docker socket,
       /etc, /root, /proc, /sys, /dev, /boot, /var/lib/docker, /var/run
  C005 cap_add: SYS_ADMIN, SYS_MODULE, SYS_PTRACE, SYS_RAWIO, DAC_READ_SEARCH or ALL
  C006 security_opt that switches confinement off (seccomp/apparmor=unconfined,
       systempaths=unconfined, label=disable)
  C007 a literal secret: an environment variable named like PASSWORD, SECRET, TOKEN,
       API_KEY or PRIVATE_KEY whose value is a plain string (not `${...}`, not a
       `_FILE` pointer, not empty)
Not checked here: root inside an image. That is the Dockerfile scan's job.

A honeypot needs some of these on purpose (a sensor that owns a port range, the
sandbox host that drives libvirt, the deploy plane that talks to the Docker socket,
decoys that carry planted credentials). Each is listed in ALLOWED below with the file,
the service, the rule and WHY, the same explicit, commented, fail-closed idiom as
scripts/check-public-leaks.py's ALLOWED_DOTENV. Fail-closed both ways: a finding that is
not listed fails, and a listed entry that no longer matches anything fails too, so the
list cannot rot into a blanket exemption.

  scripts/check-compose-misconfig.py            check (CI)
  scripts/check-compose-misconfig.py --list     print every finding, listed or not
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]

COMPOSE_NAME = re.compile(r"(^|/)(docker-)?compose[^/]*\.ya?ml$|^swarm/stacks/[^/]+/stack\.ya?ml$")

HOST_PATHS = {
    "/": "the whole host filesystem",
    "/var/run/docker.sock": "the Docker socket (root on the host)",
    "/run/docker.sock": "the Docker socket (root on the host)",
    "/etc": "the host's /etc",
    "/root": "root's home",
    "/proc": "the host's /proc",
    "/sys": "the host's /sys",
    "/dev": "the host's devices",
    "/boot": "the boot partition",
    "/var/lib/docker": "Docker's own state",
    "/var/run": "the host's /var/run (sockets)",
    "/run": "the host's /run (sockets)",
}
DANGEROUS_CAPS = {"SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH", "ALL"}
SECRET_NAME = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY)", re.I)
# Fine as a value: an interpolation, a pointer to a mounted file, a flag word, a name.
SECRET_OK_SUFFIX = ("_FILE", "_PATH", "_URL", "_URI", "_ID", "_NAME", "_ENABLED", "_REQUIRED")

# (file, service, rule) -> why. Edit this list in the same change that adds the exposure.
ALLOWED: dict[tuple[str, str, str], str] = {
    # --- host networking: sensors that must see the host's interfaces or own its ports ---
    (
        "arcane/home/honeypot-elk/compose.yml",
        "zeek-proxy",
        "C002",
    ): "Zeek sniffs the host's capture interface",
    (
        "swarm/stacks/elk/stack.yml",
        "zeek-proxy",
        "C002",
    ): "the same Zeek as a stack (#4806): sniffs the host's capture interface",
    (
        "docker-compose.sandbox.yml",
        "zeek",
        "C002",
    ): "sandbox sniffers watch the sandbox bridge, which lives in the host's network namespace",
    (
        "docker-compose.sandbox.yml",
        "suricata",
        "C002",
    ): "sandbox sniffers watch the sandbox bridge, which lives in the host's network namespace",
    (
        "docker-compose.sandbox.yml",
        "tcpdump",
        "C002",
    ): "sandbox sniffers watch the sandbox bridge, which lives in the host's network namespace",
    ("vps/docker-compose.yml", "zeek", "C002"): "the VPS sensor captures the public interface",
    ("swarm/stacks/vps-capture/stack.yml", "zeek", "C002"): (
        "the VPS sensor captures the public interface (#3595)"
    ),
    ("swarm/stacks/vps-capture/stack.yml", "huginn-sidecar", "C002"): (
        "passive fingerprints of the public interface (#3595)"
    ),
    ("vps/docker-compose.yml", "suricata", "C002"): "the VPS sensor captures the public interface",
    ("swarm/stacks/vps-suricata/stack.yml", "suricata", "C002"): (
        "the VPS sensor captures the public interface (#3595)"
    ),
    ("swarm/stacks/vps-suricata/stack.yml", "rules-refresh", "C002"): (
        "fetches rule sources over the VPS's own network path, as the Compose service did (#3595)"
    ),
    ("swarm/stacks/vps-portbridge/stack.yml", "portbridge", "C002"): (
        "binds the public honeypot ports and dials the homeserver over wg0 (#3595)"
    ),
    ("swarm/stacks/vps-portbridge/stack.yml", "p0f", "C002"): (
        "passive OS fingerprints of the public interface (#3595)"
    ),
    ("swarm/stacks/vps-edge/stack.yml", "canarytokens-dns", "C002"): (
        "#4779/#3595: binds [::]:53/udp v6-only on the VPS's public IPv6 (the token zone's nameserver), "
        "which only the host namespace has, and relays to canarytokens over WireGuard"
    ),
    ("swarm/stacks/vps-portbridge/stack.yml", "blackhole-refresh", "C002"): (
        "fetches the mass-scanner list over the VPS's own network path, as the Compose service did (#3595)"
    ),
    (
        "vps/docker-compose.yml",
        "suricata-update",
        "C002",
    ): "one-shot job that fetches rule sources over the VPS's own network path (the sensor's side of the host network)",
    (
        "vps/docker-compose.yml",
        "suricata-rules-refresh",
        "C002",
    ): "signals Suricata (shared PID namespace) for a live rule reload without docker.sock",
    (
        "vps/docker-compose.yml",
        "p0f",
        "C002",
    ): "passive fingerprinting needs the public interface; capabilities cut to what the binary uses",
    (
        "vps/docker-compose.yml",
        "portbridge",
        "C002",
    ): "owns the public ports and forwards over WireGuard to the sensors",
    (
        "vps/docker-compose.yml",
        "socat-hp-canarytokens-dns",
        "C002",
    ): "#4779: the token zone's nameserver is the VPS's public IPv6 address, which only the host namespace has; binds [::]:53/udp v6-only beside portbridge's IPv4 :53 and relays to canarytokens over WireGuard",
    (
        "vps/docker-compose.yml",
        "huginn-sidecar",
        "C002",
    ): "reads the public-side traffic next to portbridge",
    (
        "ops/arcane-agent/compose.yml",
        "arcane-edge-agent",
        "C002",
    ): "the deploy agent of a remote host talks to that host's Docker and network",
    (
        "ops/arcane-agent/compose.yml",
        "arcane-edge-agent",
        "C006",
    ): "SELinux label disabled so the agent can use the host's Docker socket (the same trust as the socket mount)",
    # --- the Docker socket: only the deploy plane and its filter hold it ---
    (
        "docker-compose.arcane.yml",
        "arcane",
        "C004",
    ): "Arcane is the deploy control plane: it starts every other stack",
    (
        "ops/arcane-agent/compose.yml",
        "arcane-edge-agent",
        "C004",
    ): "the remote deploy agent is the control plane's hands on that host",
    (
        "arcane/home/honeypot-utilities/compose.yml",
        "docker-socket-proxy",
        "C004",
    ): "the one holder of the socket; clients get a filtered API through it",
    (
        "swarm/stacks/utilities/stack.yml",
        "docker-socket-proxy",
        "C004",
    ): "the same proxy as a stack (#4806): the one holder of the socket; clients get a filtered API through it",
    (
        "vps/docker-compose.yml",
        "docker-socket-proxy",
        "C004",
    ): "the one holder of the socket on the VPS; clients get a filtered API through it",
    (
        "arcane/home/honeypot-backend-workers/compose.yml",
        "services-adapter",
        "C004",
    ): "reads container state for the services page (docker.sock, read side)",
    (
        "swarm/stacks/backend-workers/stack.yml",
        "services-adapter",
        "C004",
    ): "the same adapter as a stack (#3592): container state for the services page (docker.sock, read side)",
    # --- DAC_READ_SEARCH: root-owned result directories, read only, no write capability ---
    (
        "arcane/home/honeypot-backend-workers/compose.yml",
        "backend-worker",
        "C005",
    ): "reads root-owned result directories; DAC_READ_SEARCH only, no write capability (comment in the file)",
    (
        "arcane/home/honeypot-backend-workers/compose.yml",
        "backend-worker-importer",
        "C005",
    ): "reads root-owned result directories; DAC_READ_SEARCH only, no write capability (comment in the file)",
    (
        "swarm/stacks/backend-workers/stack.yml",
        "worker",
        "C005",
    ): "the same worker as a stack (#3592): reads root-owned result directories, DAC_READ_SEARCH only",
    (
        "swarm/stacks/backend-workers/stack.yml",
        "importer",
        "C005",
    ): "the same importer as a stack (#3592): reads root-owned result directories, DAC_READ_SEARCH only",
    (
        "arcane/home/honeypot-payload-analysis/compose.yml",
        "yara-scanner",
        "C005",
    ): "reads root-owned captured payloads; DAC_READ_SEARCH only",
    (
        "swarm/stacks/payload-analysis/stack.yml",
        "yara-scanner",
        "C005",
    ): "the same scanner as a stack (#4806): reads root-owned captured payloads; DAC_READ_SEARCH only",
    (
        "arcane/home/honeypot-utilities/compose.yml",
        "reporter",
        "C005",
    ): "reads root-owned logs for the report; DAC_READ_SEARCH only",
    (
        "swarm/stacks/utilities/stack.yml",
        "reporter",
        "C005",
    ): "the same reporter as a stack (#4806): reads root-owned logs for the report; DAC_READ_SEARCH only",
    # --- privileged on purpose ---
    (
        "arcane/home/honeypot-tanner/compose.yml",
        "tanner_docker",
        "C001",
    ): "a disposable nested Docker daemon for the emulators; never replaced by a bind of the host socket (comment in the file)",
    # --- not secrets ---
    (
        "analysis/ghidra/docker-compose.ghidra.yml",
        "revdeck",
        "C007",
    ): "the placeholder 'ollama' an OpenAI-compatible client insists on; Ollama checks no key",
    (
        "swarm/stacks/llm-worker/stack.yml",
        "llm-worker",
        "C007",
    ): "LLM_OUTPUT_TOKENS is the model's output-length limit (512), not a credential",
}


def tracked_compose_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    return sorted(p for p in out if COMPOSE_NAME.search(p))


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _is_secret_literal(name: str, value) -> bool:
    if not SECRET_NAME.search(name) or name.endswith(SECRET_OK_SUFFIX):
        return False
    if value is None or isinstance(value, bool):
        return False
    text = str(value).strip()
    if text.lower() in ("true", "false", "0", "1", "yes", "no"):
        return False  # a flag that only has the word TOKEN in its name
    if not text or "${" in text or text.startswith(("/run/secrets/", "$")):
        return False
    return True


def _env_items(env) -> list[tuple[str, object]]:
    if isinstance(env, dict):
        return [(str(k), v) for k, v in env.items()]
    items = []
    for entry in _as_list(env):
        text = str(entry)
        if "=" in text:
            key, _, value = text.partition("=")
            items.append((key.strip(), value))
    return items


def _volume_source(volume) -> str | None:
    """The host side of a bind mount, or None for a named volume."""
    if isinstance(volume, dict):
        if volume.get("type") == "bind":
            return str(volume.get("source") or "")
        return None
    text = str(volume)
    source = text.split(":", 1)[0]
    return source if text.count(":") >= 1 and source.startswith("/") else None


def _host_network_keys(networks) -> set[str]:
    """Top-level network keys that are the host network (`name: host`).

    A swarm stack has no network_mode; it joins the host network as an
    external network named `host` (#4806).
    """
    if not isinstance(networks, dict):
        return set()
    return {
        str(key)
        for key, net in networks.items()
        if str((net or {}).get("name", "") if isinstance(net, dict) else "").lower() == "host"
    }


def service_findings(svc: dict, host_networks: set[str] | None = None) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if svc.get("privileged") in (True, "true", "True"):
        found.append(("C001", "privileged: true"))
    if str(svc.get("network_mode", "")).lower() == "host":
        found.append(("C002", "network_mode: host"))
    joined = svc.get("networks")
    joined = list(joined) if isinstance(joined, (dict, list)) else []
    if host_networks and any(str(n) in host_networks for n in joined):
        found.append(("C002", "joins the host network (a network named `host`)"))
    for key in ("pid", "ipc", "userns_mode", "uts"):
        if str(svc.get(key, "")).lower() == "host":
            found.append(("C003", f"{key}: host"))
    for volume in _as_list(svc.get("volumes")):
        source = _volume_source(volume)
        if source is None:
            continue
        norm = source.rstrip("/") or "/"
        if norm in HOST_PATHS:
            found.append(("C004", f"bind mount of {norm}: {HOST_PATHS[norm]}"))
    caps = {str(c).upper().removeprefix("CAP_") for c in _as_list(svc.get("cap_add"))}
    for cap in sorted(caps & DANGEROUS_CAPS):
        found.append(("C005", f"cap_add {cap}"))
    for opt in _as_list(svc.get("security_opt")):
        text = str(opt).replace(" ", "").lower()
        if text in (
            "seccomp=unconfined",
            "apparmor=unconfined",
            "systempaths=unconfined",
        ) or text in (
            "label=disable",
            "label:disable",
        ):
            found.append(("C006", f"security_opt {opt}"))
    for name, value in _env_items(svc.get("environment")):
        if _is_secret_literal(name, value):
            found.append(("C007", f"literal value for {name}"))
    return found


def scan() -> list[tuple[str, str, str, str]]:
    findings = []
    for rel in tracked_compose_files():
        try:
            doc = yaml.safe_load((ROOT / rel).read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError, UnicodeDecodeError) as exc:
            findings.append((rel, "-", "C000", f"does not parse: {str(exc).splitlines()[0][:120]}"))
            continue
        services = (doc or {}).get("services") if isinstance(doc, dict) else None
        if not isinstance(services, dict):
            continue
        host_networks = _host_network_keys(doc.get("networks"))
        for name, svc in services.items():
            if not isinstance(svc, dict):
                continue
            for rule, detail in service_findings(svc, host_networks):
                findings.append((rel, str(name), rule, detail))
    return findings


def main(argv: list[str]) -> int:
    findings = scan()
    if "--list" in argv:
        for rel, svc, rule, detail in findings:
            mark = "allowed" if (rel, svc, rule) in ALLOWED else "FINDING"
            print(f"{mark}\t{rule}\t{rel}\t{svc}\t{detail}")
        print(
            f"{len(findings)} finding(s), {sum((f[0], f[1], f[2]) in ALLOWED for f in findings)} listed"
        )
        return 0
    seen = {(f[0], f[1], f[2]) for f in findings}
    bad = [f for f in findings if (f[0], f[1], f[2]) not in ALLOWED]
    stale = sorted(k for k in ALLOWED if k not in seen)
    for rel, svc, rule, detail in bad:
        print(f"{rel}: service {svc}: {rule} {detail}", file=sys.stderr)
    for rel, svc, rule in stale:
        print(
            f"{rel}: service {svc}: ALLOWED entry for {rule} matches nothing; remove it",
            file=sys.stderr,
        )
    if bad or stale:
        print(
            f"check-compose-misconfig: {len(bad)} unlisted finding(s), {len(stale)} stale entr(y/ies). "
            "Fix the file, or list the exposure in ALLOWED with the reason.",
            file=sys.stderr,
        )
        return 1
    print(
        f"check-compose-misconfig: {len(findings)} finding(s), all listed; {len(tracked_compose_files())} compose files"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
