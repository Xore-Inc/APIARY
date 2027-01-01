#!/usr/bin/env python3
"""Helper for docs/start/quick-start.md: run a few of the swarm stacks on one empty host.

  sudo python3 -I scripts/quickstart.py prepare
      directories, a throwaway Elasticsearch CA and node certificate, generated
      passwords, the swarm secrets, network and volume those stacks expect.
      Run it once: it keeps what already exists.

  python3 scripts/quickstart.py render STACK --keep SERVICE... [--image SERVICE=REF]
      print swarm/stacks/STACK/stack.yml reduced to the named services, for
      `docker stack deploy -c - STACK`. Creates the stack's configs on the way.

  sudo python3 -I scripts/quickstart.py es-setup
      templates, pipelines and lifecycle policies
      (arcane/home/honeypot-init/analysis/elasticsearch-setup.sh).

  sudo python3 -I scripts/quickstart.py find ID
      the indexed event whose request was `/?id=ID`. With --wait SECONDS it is a
      check: exit 0 only once exactly one such event is there, from the decoy of
      the quick start and from the address given with --source.

The passwords stay in /etc/apiary/es-security/users (root, 0600), where
scripts/es-security-provision.py expects them. Nothing here is meant for a host
that already runs APIARY.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops/swarm"))
import module_pins  # noqa: E402

DATA = Path("/opt/stacks/apiary")
ETC = Path("/etc/apiary")
USERS = ETC / "es-security/users"
SETUP = ROOT / "arcane/home/honeypot-init/analysis/elasticsearch-setup.sh"

# path below /opt/stacks/apiary -> (uid, gid)
DIRS = {
    "analysis/geoip": (0, 0),
    "state/elasticsearch-snapshots": (1000, 1000),
    "state/filebeat": (0, 0),
    "state/init-markers": (0, 0),
    "state/ip-enrichment-worker": (65534, 977),
    "logs/http-honeypot": (65534, 65534),
    "logs/enriched": (65534, 977),
    "logs/suricata": (0, 0),
}


def run(*cmd: str, data: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=data, text=True, capture_output=True, check=check)


def exists(kind: str, name: str) -> bool:
    return run("docker", kind, "inspect", name, check=False).returncode == 0


def password(user: str) -> str:
    path = USERS / f"{user}.pass"
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_urlsafe(32))
    return path.read_text().strip()


def secret(name: str, value: str) -> None:
    if not exists("secret", name):
        run("docker", "secret", "create", name, "-", data=value)


def certificates() -> Path:
    pki = ETC / "es-security"
    ca_dir, node_dir = pki / "ca", pki / "node"
    for path in (ca_dir, node_dir):
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    ca_key, ca_crt = ca_dir / "ca.key", ca_dir / "ca.crt"
    if not ca_crt.exists():
        run("openssl", "req", "-x509", "-newkey", "rsa:4096", "-nodes", "-days", "3650",
            "-subj", "/CN=APIARY quick-start CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", str(ca_key), "-out", str(ca_crt))  # fmt: skip
    if not (node_dir / "node.crt").exists():
        ext = node_dir / "node.ext"
        ext.write_text(
            "subjectAltName=DNS:elasticsearch,DNS:elasticsearch_es,DNS:tasks.elasticsearch_es,"
            "DNS:es,DNS:localhost,IP:127.0.0.1\n"
            "extendedKeyUsage=serverAuth,clientAuth\n"
        )
        csr = node_dir / "node.csr"
        run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=elasticsearch",
            "-keyout", str(node_dir / "node.key"), "-out", str(csr))  # fmt: skip
        run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
            "-CAcreateserial", "-days", "825", "-extfile", str(ext),
            "-out", str(node_dir / "node.crt"))  # fmt: skip
    public = ETC / "es-ca"
    public.mkdir(mode=0o755, parents=True, exist_ok=True)
    for target in (public / "ca.crt", ETC / "es-ca.crt"):
        target.write_bytes(ca_crt.read_bytes())
        target.chmod(0o644)
    public.chmod(0o755)
    return pki


def prepare(_args: argparse.Namespace) -> None:
    for rel, (uid, gid) in DIRS.items():
        path = DATA / rel
        path.mkdir(mode=0o755, parents=True, exist_ok=True)
        os.chown(path, uid, gid)
    for path in (ETC, ETC / "es-security", USERS):
        path.mkdir(mode=0o755 if path == ETC else 0o700, parents=True, exist_ok=True)
    # The sensors wait for this file; on a full install honeypot-init writes it.
    (DATA / "state/init-markers/log-init.done").touch()
    pki = certificates()
    secret("es_node_key_v1", (pki / "node/node.key").read_text())
    secret("es_node_crt_v1", (pki / "node/node.crt").read_text())
    secret("es_ca_crt_v1", (pki / "ca/ca.crt").read_text())
    secret("es_monitor_password_v1", password("apiary-monitor"))
    secret("es_elastic_password_v1", password("elastic"))
    secret("elk_filebeat_es_username_v1", "apiary-filebeat")
    secret("elk_filebeat_es_password_v1", password("apiary-filebeat"))
    if not exists("network", "apiary-es"):
        # ops/swarm/README.md, "D2"
        run("docker", "network", "create", "--driver", "overlay", "--attachable", "--internal",
            "--opt", "encrypted", "--opt", "com.docker.network.driver.mtu=1310",
            "--subnet", "10.200.101.0/24", "apiary-es")  # fmt: skip
    if not exists("volume", "honeypot-elk_es-data"):
        run("docker", "volume", "create", "honeypot-elk_es-data")
    print("prepared: directories, certificates, secrets, network apiary-es, volume")


def render(args: argparse.Namespace) -> None:
    if (text := module_pins.stack_text(ROOT, args.stack)) is None:
        sys.exit(f"{args.stack}: no stack under swarm/stacks or in modules/")
    doc = yaml.safe_load(text)
    unknown = [s for s in args.keep if s not in doc["services"]]
    if unknown:
        sys.exit(f"{args.stack} has no service {', '.join(unknown)}")
    services = {name: doc["services"][name] for name in args.keep}
    for item in args.image or []:
        name, _, ref = item.partition("=")
        services[name]["image"] = ref
    for service in services.values():
        # Swarm rejects a CPU limit above the host's CPU count; the stack files
        # are sized for a bigger machine.
        limits = service.get("deploy", {}).get("resources", {}).get("limits", {})
        if "cpus" in limits and float(limits["cpus"]) > os.cpu_count():
            limits["cpus"] = str(os.cpu_count())
    if args.stack == "elasticsearch":
        # A first start has no user at all; the image reads this one.
        es = services["es"]
        es["environment"].update(ELASTIC_PASSWORD_FILE="/run/secrets/elastic_password")  # noqa: S106 -- a path
        es["secrets"].append(
            {"source": "elastic_password", "target": "elastic_password",
             "uid": "1000", "gid": "0", "mode": 0o400}
        )  # fmt: skip
        doc["secrets"]["elastic_password"] = {"external": True, "name": "es_elastic_password_v1"}

    def used(key: str) -> set[str]:
        found: set[str] = set()
        for service in services.values():
            entries = service.get(key) or []
            for entry in entries:
                if isinstance(entry, str):
                    found.add(entry.split(":")[0])
                elif entry.get("type", "volume") != "bind":
                    found.add(entry["source"])
        return found

    out: dict = {"services": services}
    nets: set[str] = set()
    for service in services.values():
        nets.update(service.get("networks") or [])
    for key, names in (
        ("networks", nets),
        ("volumes", used("volumes")),
        ("secrets", used("secrets")),
        ("configs", used("configs")),
    ):
        picked = {n: v for n, v in (doc.get(key) or {}).items() if n in names}
        if picked:
            out[key] = picked
    for name, entry in out.get("configs", {}).items():
        data = module_pins.beside_stack(ROOT, args.stack, entry["x-apiary-file"])
        full = f"{args.stack}_{name}_{hashlib.sha256(data).hexdigest()[:12]}"
        if not exists("config", full):
            run("docker", "config", "create", full, "-", data=data.decode())
        out["configs"][name] = {"external": True, "name": full}
    yaml.safe_dump(out, sys.stdout, sort_keys=False)


def es_setup(_args: argparse.Namespace) -> None:
    image = yaml.safe_load((ROOT / "swarm/stacks/elasticsearch/stack.yml").read_text())
    image = image["services"]["es"]["image"]
    with tempfile.NamedTemporaryFile("w", dir=USERS) as env:
        env.write(
            "ELASTICSEARCH_URL=https://elasticsearch:9200\n"
            "ES_USERNAME=apiary-es-setup\n"
            f"ES_PASSWORD={password('apiary-es-setup')}\n"
            "ES_CA_CERT=/etc/apiary/es-ca/ca.crt\n"
            "HONEYPOT_RETENTION_DAYS=30\n"
        )
        env.flush()
        subprocess.run(
            ["docker", "run", "--rm", "--network", "apiary-es", "--cap-drop", "ALL",
             "--env-file", env.name,
             "-v", f"{SETUP}:/usr/local/bin/elasticsearch-setup.sh:ro",
             "-v", f"{ETC}/es-ca:/etc/apiary/es-ca:ro",
             "--entrypoint", "sh", image, "/usr/local/bin/elasticsearch-setup.sh"],
            check=True,
        )  # fmt: skip
    (DATA / "state/init-markers/elasticsearch-setup.done").touch()
    print("elasticsearch-setup done")


def search(ident: str) -> dict:
    """The complete answer for the request `?id=<ident>`; anything less ends the script."""
    image = yaml.safe_load((ROOT / "swarm/stacks/elasticsearch/stack.yml").read_text())
    image = image["services"]["es"]["image"]
    query = {
        "track_total_hits": True,
        "query": {"term": {"honeypot.query": f"id={ident}"}},
        "_source": [
            "@timestamp",
            "source.ip",
            "honeypot.sensor",
            "honeypot.path",
            "honeypot.query",
        ],
    }
    out = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "apiary-es", "--user", "0",
         "-v", f"{ETC}/es-clients:/c:ro", "-v", f"{ETC}/es-ca:/ca:ro",
         "--entrypoint", "curl", image,
         "-sS", "-K", "/c/apiary-admin.curlrc", "--cacert", "/ca/ca.crt",
         "-H", "Content-Type: application/json", "--data-binary", "@-",
         "https://elasticsearch:9200/honeypot-v2-*/_search?allow_partial_search_results=false"],
        input=json.dumps(query), text=True, check=True, stdout=subprocess.PIPE,
    ).stdout  # fmt: skip
    try:
        doc = json.loads(out)
    except ValueError:
        raise SystemExit(f"the search gave no JSON: {out[:300]}") from None
    if "hits" not in doc or doc.get("timed_out") or doc.get("_shards", {}).get("failed"):
        raise SystemExit(f"the search failed: {out[:300]}")
    return doc


def field(doc: dict, name: str):
    """`a.b` of a stored event, written nested or with the dot in the key."""
    if name in doc:
        return doc[name]
    head, _, rest = name.partition(".")
    return field(doc[head], rest) if rest and isinstance(doc.get(head), dict) else None


def find(args: argparse.Namespace) -> None:
    """Print the indexed event whose request was `?id=<ID>`; with --wait, insist on it."""
    start = time.monotonic()
    polls = 1
    doc = search(args.id)
    while args.wait is not None and not doc["hits"]["total"]["value"]:
        if time.monotonic() - start >= args.wait:
            raise SystemExit(f"no event with id={args.id} after {args.wait:g} s, {polls} searches")
        time.sleep(2)
        doc = search(args.id)
        polls += 1
    print(json.dumps(doc, indent=2))
    if args.wait is None:
        return
    total = doc["hits"]["total"]["value"]
    if total != 1:
        raise SystemExit(f"{total} events with id={args.id}, expected exactly one")
    event = doc["hits"]["hits"][0]["_source"]
    expected = {
        "honeypot.query": f"id={args.id}",
        "honeypot.sensor": "http-honeypot",
        "source.ip": args.source,
    }
    for name, value in expected.items():
        if field(event, name) != value:
            raise SystemExit(f"{name} is {field(event, name)!r}, expected {value!r}")
    print(
        f"found after {time.monotonic() - start:.0f} s, {polls} searches: "
        f"id={args.id}, http-honeypot, {args.source}",
        file=sys.stderr,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("prepare").set_defaults(func=prepare)
    sub.add_parser("es-setup").set_defaults(func=es_setup)
    p = sub.add_parser("find")
    p.add_argument("id")
    p.add_argument("--wait", type=float, metavar="SECONDS", help="check, and wait this long")
    p.add_argument("--source", default="192.0.2.5", help="address the event must have")
    p.set_defaults(func=find)
    p = sub.add_parser("render")
    p.add_argument("stack")
    p.add_argument("--keep", nargs="+", required=True)
    p.add_argument("--image", action="append")
    p.set_defaults(func=render)
    args = ap.parse_args()
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
