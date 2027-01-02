#!/usr/bin/env python3
"""What the platform takes from the module repositories (docs/MODULES.md).

  check                     the pins match, nothing clashes, the shared files are current
  render                    write the shared files from the pinned modules
  update REPO [--ref REF]   pin REPO's platform.json at REF (default: main), then render
  marks [--push]            the branches a new installation follows, one per repository and
                            release: say which are missing. --push sets them (never moves one);
                            only as one step of a release, never for each approved commit

Each module repository publishes platform.json: its stacks, ports, subnets, images, Filebeat
entries and sensors. modules/<repo>.json is a copy, modules/lock.json its commit and hash.
From these come the homeserver guard's two port lists, portbridge's RULES, the VPS firewall's
public ports, two regions of filebeat.yml, the backend's sensor catalog and the commit
whose files honeypot-init uses.
The clash check is apiary-build's tools/platform_file.py at the commit in the lock.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import types
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ops/swarm"))
import module_pins  # noqa: E402

HUB = "10.8.0.2"
GUARD = "ops/firewall/hosts/homeserver-swarm-host-ports.txt"
LOOPBACK = "ops/firewall/hosts/homeserver-swarm-loopback-ports.txt"
FIREWALL = "vps/honeypot-firewall.sh"
PORTBRIDGE = ("swarm/stacks/vps-portbridge/stack.yml", "vps/docker-compose.yml")
FILEBEAT = (
    "swarm/stacks/elk/configs/filebeat.yml",
    "arcane/home/honeypot-elk/analysis/filebeat.yml",
)
ELK_STACK = "swarm/stacks/elk/stack.yml"
INIT_COMMIT = "arcane/home/honeypot-init/apiary-sensors.commit"
CATALOG = "modules/sensor-catalog.json"
RULES = re.compile(r'^(\s*-\s*"RULES=)([^"]*)(")', re.M)
CONFIG_VERSION = re.compile(r"^(\s*name: elk_filebeat_config_v)(\d+)\s*$", re.M)


class Problem(Exception):
    pass


def rules_of(docs: dict[str, dict]) -> list[str]:
    return [
        f"{p.get('public_proto', p['proto'])}:{p['public_port']}:{HUB}:{p['port']}"
        + (":pp" if p.get("proxy_protocol") else "")
        for doc in docs.values()
        for p in doc["ports"]
        if p.get("public_port")
    ]


def public_ports(docs: dict[str, dict]) -> set[tuple[str, str]]:
    return {(r.split(":")[0], r.split(":")[1]) for r in rules_of(docs)}


def edit_rules(text: str, old: dict, new: dict) -> str:
    """Tokens keep their order, so an unchanged set of rules leaves the stack unchanged."""
    m = RULES.search(text)
    if not m:
        raise Problem("no RULES line")
    want = rules_of(new)
    keep = [t for t in m[2].split() if t in want or t not in rules_of(old)]
    tokens = keep + [t for t in want if t not in keep]
    return text[: m.start(2)] + " ".join(tokens) + text[m.end(2) :]


def edit_firewall(text: str, old: dict, new: dict) -> str:
    for proto, key in (("tcp", "TCP_PORTS"), ("udp", "UDP_PORTS")):
        m = re.search(rf'^{key}="([^"]*)"', text, re.M)
        if not m:
            raise Problem(f"{FIREWALL}: no {key}")
        want = {port for p, port in public_ports(new) if p == proto}
        gone = {port for p, port in public_ports(old) if p == proto} - want
        ports = [x for x in m[1].split() if x not in gone]
        for port in sorted(want - set(ports), key=int):
            at = next((i for i, x in enumerate(ports) if int(x) > int(port)), len(ports))
            ports.insert(at, port)
        text = text[: m.start(1)] + " ".join(ports) + text[m.end(1) :]
    return text


def set_region(text: str, region: str, body: list[str]) -> str:
    """Replace what stands between a region's BEGIN and END lines."""
    pattern = re.compile(
        rf"(?ms)^([ ]*)(# BEGIN GENERATED apiary-addon:{region} [^\n]*\n).*?"
        rf"(^[ ]*# END GENERATED apiary-addon:{region}$)"
    )
    found = pattern.findall(text)
    if len(found) != 1:
        raise Problem(f"region {region}: found {len(found)} times, expected once")
    return pattern.sub(
        lambda m: m[1] + m[2] + "".join(f"{m[1]}{line}\n" for line in body) + m[3], text
    )


def hosts_of(where: str, nodes: dict[str, list[str]]) -> set[str]:
    """The hosts of a port's `node` (apiary-build's platform_file.py): a name, or rules with "=",
    which modules/nodes.json has to know. Guessing would leave a port out of the guard's list.
    Empty means a port that can be open on any host."""
    if not where:
        return {host for hosts in nodes.values() for host in hosts}
    found: list[set[str]] = []
    for part in where.split(" & "):
        if "=" in part and not nodes.get(part):
            raise Problem(f"modules/nodes.json does not say which hosts {part!r} means")
        found.append(set(nodes[part]) if "=" in part else {part})
    return set.intersection(*found)


def guard_rows(
    docs: dict[str, dict], nodes: dict[str, list[str]], loopback: bool = False
) -> list[str]:
    """The homeserver ports the VPS may reach, or those that only the host itself may."""
    out = []
    for doc in docs.values():
        for stack in doc["stacks"]:
            rows = [
                f"{p['proto']} {p['port']}"
                for p in doc["ports"]
                if p["stack"] == stack["name"]
                and "supermicro" in hosts_of(p["node"], nodes)
                and (f"{p['proto']} {p['port']}" in doc.get("loopback_only", [])) == loopback
            ]
            out += [f"# {stack['name']}", *rows] if rows else []
    return out


def edit_ports(text: str, region: str, docs: dict, nodes: dict, loopback: bool) -> str:
    """A row somebody wrote outside the region stays there and is not written twice."""
    by_hand = set(set_region(text, region, []).splitlines())
    rows = [row for row in guard_rows(docs, nodes, loopback) if row not in by_hand]
    # A stack's heading without a row below it says nothing.
    rows = [
        row
        for row, after in zip(rows, [*rows[1:], "#"], strict=True)
        if not (row.startswith("#") and after.startswith("#"))
    ]
    return set_region(text, region, rows)


def flow(fields: dict) -> str:
    text = yaml.safe_dump(
        fields, default_flow_style=True, sort_keys=False, width=10**6, allow_unicode=True
    )
    return text.strip()


def edit_filebeat(text: str, docs: dict[str, dict]) -> str:
    entries = [doc.get("filebeat") or {} for doc in docs.values()]
    paths = [f"- {p}" for e in entries for p in e.get("paths", [])]
    personas = [
        line
        for e in entries
        for p in e.get("personas", [])
        for line in (
            "- add_fields:",
            "    target: honeypot",
            f"    fields: {flow(p['fields'])}",
            f'    when.contains: {{log.file.path: "{p["path"]}"}}',
        )
    ]
    return set_region(set_region(text, "filebeat-paths", paths), "filebeat-personas", personas)


def catalog(docs: dict[str, dict]) -> str:
    doc = {
        "_generated": "GENERATED by scripts/apiary_modules.py from modules/. Do not edit.",
        "version": 1,
        "sensors": [s for d in docs.values() for s in d.get("sensors", [])],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def render(root: Path, old: dict[str, dict] | None = None) -> dict[str, str]:
    """{path: new text} of every shared file that is out of date."""
    docs = module_pins.documents(root)
    old = old or docs
    nodes = json.loads((root / "modules/nodes.json").read_text(encoding="utf-8"))
    out: dict[str, str] = {}

    def edit(path: str, change, must_exist: bool = True) -> None:
        file = root / path
        if not file.is_file() and not must_exist:
            return
        text = file.read_text(encoding="utf-8")
        if (new := change(text)) != text:
            out[path] = new

    edit(GUARD, lambda t: edit_ports(t, "guard-rows", docs, nodes, False))
    edit(LOOPBACK, lambda t: edit_ports(t, "loopback-rows", docs, nodes, True))
    edit(FIREWALL, lambda t: edit_firewall(t, old, docs))
    for path in PORTBRIDGE:
        file = root / path
        if file.is_file() and RULES.search(file.read_text(encoding="utf-8")):
            edit(path, lambda t: edit_rules(t, old, docs))
    for path in FILEBEAT:
        edit(path, lambda t: edit_filebeat(t, docs), must_exist=False)
    if FILEBEAT[0] in out:
        # Swarm configs are immutable: changed content needs a new name.
        edit(ELK_STACK, lambda t: CONFIG_VERSION.sub(lambda m: f"{m[1]}{int(m[2]) + 1}", t))
    edit(CATALOG, lambda _: catalog(docs), must_exist=False)
    if "apiary-sensors" in docs:
        commit = module_pins.lock(root)["apiary-sensors"]["commit"]
        edit(INIT_COMMIT, lambda _: commit + "\n", must_exist=False)
    return out


def platform_tool(root: Path) -> types.ModuleType:
    """apiary-build's platform_file.py at the locked commit."""
    commit = module_pins.lock(root)["apiary-build"]["commit"]
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder) / "platform_file.py"
        file.write_bytes(module_pins.show("apiary-build", commit, "tools/platform_file.py"))
        spec = importlib.util.spec_from_file_location("platform_file", file)
        assert spec and spec.loader
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
    return tool


def without_moved(own: dict, moved: set[str]) -> dict:
    """APIARY's own document without the stacks a module lists: during a move both have them."""
    out = dict(own)
    out["stacks"] = [s for s in own["stacks"] if s["name"] not in moved]
    for key in ("ports", "subnets"):
        out[key] = [r for r in own[key] if r["stack"] not in moved]
    kept = [{**i, "stacks": [s for s in i["stacks"] if s not in moved]} for i in own["images"]]
    out["images"] = [i for i in kept if i["stacks"]]
    out["configs"] = {}  # config names are per stack here; swarm refuses a second one
    return out


def moved_differently(own: dict, docs: dict[str, dict]) -> list[str]:
    """A stack that is in both repositories must claim the same ports and subnets in both."""
    out = []
    here = {s["name"] for s in own["stacks"]}
    for repo, doc in docs.items():
        for stack in sorted(here & {s["name"] for s in doc["stacks"]}):
            for key, fields in (("ports", ("port", "proto")), ("subnets", ("cidr",))):
                a, b = (
                    {tuple(r[f] for f in fields) for r in d[key] if r["stack"] == stack}
                    for d in (own, doc)
                )
                if a != b:
                    out.append(f"{stack}: {key} differ between APIARY and {repo}: {sorted(a ^ b)}")
    return out


def pin_problems(root: Path) -> list[str]:
    out = []
    for repo, pin in module_pins.lock(root).items():
        if not re.fullmatch(r"[0-9a-f]{40}", pin["commit"]):
            out.append(f"{repo}: the lock needs a full commit id")
        if "sha256" in pin:
            body = (root / "modules" / f"{repo}.json").read_bytes()
            if hashlib.sha256(body).hexdigest() != pin["sha256"]:
                out.append(f"modules/{repo}.json was edited: its hash is not the one in the lock")
    return out


def source_problems(root: Path) -> list[str]:
    """The locked commit must be on the module's main and really hold the pinned file."""
    out = []
    for repo, pin in module_pins.lock(root).items():
        if not module_pins.on_main(repo, pin["commit"]):
            out.append(f"{repo}: {pin['commit'][:12]} is not on its main branch")
        elif "sha256" in pin:
            body = module_pins.show(repo, pin["commit"], "platform.json")
            if hashlib.sha256(body).hexdigest() != pin["sha256"]:
                out.append(
                    f"{repo}: platform.json at {pin['commit'][:12]} is not modules/{repo}.json"
                )
    return out


def loopback_problems(docs: dict[str, dict]) -> list[str]:
    """A misspelt loopback row would leave its port open to the VPS."""
    return [
        f"{repo}: loopback_only names {row!r}, which is no port of this module"
        for repo, doc in docs.items()
        for row in doc.get("loopback_only", [])
        if row not in {f"{p['proto']} {p['port']}" for p in doc["ports"]}
    ]


def check(root: Path) -> list[str]:
    if found := pin_problems(root):
        return found
    docs = module_pins.documents(root)
    if out := source_problems(root):
        return out
    out = loopback_problems(docs)
    tool = platform_tool(root)
    own = tool.derive("APIARY", root)
    moved = {s["name"] for doc in docs.values() for s in doc["stacks"]}
    nodes = json.loads((root / "modules/nodes.json").read_text(encoding="utf-8"))
    out += moved_differently(own, docs)
    out += tool.problems([without_moved(own, moved), *docs.values()], nodes)
    out += [f"{path} is out of date: run scripts/apiary_modules.py render" for path in render(root)]
    return out


def write(root: Path, files: dict[str, str]) -> None:
    for path, text in files.items():
        (root / path).write_text(text, encoding="utf-8")
        print(f"wrote {path}")


def update(root: Path, repo: str, ref: str) -> None:
    old = module_pins.documents(root)
    clone = module_pins.clone(repo)
    module_pins.git(clone, f"fetch {ref}", "fetch", "-q", "origin", ref)
    head = module_pins.git(clone, f"read {ref}", "rev-parse", "FETCH_HEAD^{commit}")
    commit = head.decode().strip()
    lock = module_pins.lock(root)
    lock[repo] = {"commit": commit}
    if repo != "apiary-build":
        body = module_pins.show(repo, commit, "platform.json")
        (root / "modules" / f"{repo}.json").write_bytes(body)
        lock[repo]["sha256"] = hashlib.sha256(body).hexdigest()
    (root / module_pins.LOCK).write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
    print(f"{repo} pinned at {commit}")
    write(root, render(root, old))
    # The reference pages of the documentation read the same pins (#5071).
    if (pages := root / "site/scripts/reference.py").is_file():
        subprocess.run([sys.executable, str(pages)], check=True)


def marks(root: Path, push: bool) -> list[str]:
    """One branch per commit this checkout approves: its own, and each module's with stacks.

    Only a merged commit gets one, and one that exists is never moved.
    """
    out = []
    own = module_pins.git(root, "read its commit", "rev-parse", "HEAD").decode().strip()
    pins = {r: p["commit"] for r, p in module_pins.lock(root).items() if "sha256" in p}
    for repo, commit in [("APIARY", own), *pins.items()]:
        clone = root if repo == "APIARY" else module_pins.clone(repo)
        name, main_head = module_pins.mark(commit), module_pins.branch_head(clone, "main")
        merged = ["git", "-C", str(clone), "merge-base", "--is-ancestor", commit, str(main_head)]
        if subprocess.run(merged, capture_output=True).returncode:
            out.append(f"{repo}: {commit[:12]} is not on main, so it gets no mark")
            continue
        head = module_pins.branch_head(clone, name)
        if head not in (None, commit):
            out.append(f"{repo}: {name} was moved to {head[:12]}")
        elif head:
            print(f"{repo}: {name} is set")
        elif push:
            module_pins.git(
                clone, f"set {name}", "push", "-q", "origin", f"{commit}:refs/heads/{name}"
            )
            print(f"{repo}: {name} set now")
        else:
            out.append(f"{repo}: {name} is missing")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check")
    sub.add_parser("render")
    p = sub.add_parser("update")
    p.add_argument("repo")
    p.add_argument("--ref", default="main")
    p = sub.add_parser("marks")
    p.add_argument(
        "--push",
        action="store_true",
        help="set the missing ones; only as one step of a release, from the released commit",
    )
    args = parser.parse_args(argv)
    os.chdir(ROOT)  # platform_file.py lists the files of the current folder
    try:
        if args.command == "update":
            update(ROOT, args.repo, args.ref)
        elif args.command == "render":
            write(ROOT, render(ROOT))
        elif found := marks(ROOT, args.push) if args.command == "marks" else check(ROOT):
            print("\n".join(f"::error::{line}" for line in found))
            return 1
    except (Problem, module_pins.GitError) as exc:
        print(f"::error::{exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
