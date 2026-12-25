#!/usr/bin/env python3
"""Write the reference pages that come straight from the add-on and stack files.

The add-on manifests are read from apiary-sensors at the commit in modules/lock.json,
the stack files from swarm/stacks/ and, for stacks only a module has, from that module.

    reference.py            write docs/reference/{sensors/*,ports,stacks}.md
    reference.py --check    write nothing, fail if a page no longer matches

Needs PyYAML. Without an install: uvx --with pyyaml python site/scripts/reference.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ops/swarm"))
import module_pins  # noqa: E402

OUT = ROOT / "docs" / "reference"
SENSORS = "apiary-sensors"

# What each stack that isn't a sensor is for. A new stack needs a line here.
STACKS = {
    "auth-events-worker": "Counts failed sign-ins and raises alerts",
    "backend-api": "The backend: every read and write of the dashboard goes through it",
    "backend-workers": "Background jobs: alerts, reports, enrichment, list of captured files",
    "canary": "Test page without any rights, to check that a deployment works",
    "canarytokens-redis": "Storage for the bait links and files",
    "cape-mongo": "Database of the CAPE sandbox",
    "ci-mirror-homeserver": "Local copy of container images for CI",
    "ci-mirror-precision": "Local copy of container images for CI",
    "dashboard": "The website for analysts",
    "dashboard-sessions": "Who is signed in to the dashboard",
    "edge-arkime": "Sign-in in front of Arkime",
    "edge-evebox": "Sign-in in front of EveBox",
    "edge-kibana": "Sign-in in front of Kibana",
    "edge-tanner": "Sign-in in front of the TANNER website",
    "elasticsearch": "The database for all events and results",
    "elk": "Reads the log files into Elasticsearch, plus EveBox and Arkime",
    "galah-broker": "Lets the galah sensor ask the AI model, and nothing else",
    "ghidra": "Reads the code of captured files, without running them",
    "honeyfs-implant": "Puts bait accounts from the dashboard into the files of the SSH sensor",
    "host-gateway": "Gives other machines controlled access to captured files",
    "init": "Keeps the location database and the list of known scanners current",
    "keycloak": "Accounts and sign-in",
    "kibana": "Free search in the database",
    "llm": "Runs the AI models on the graphics card",
    "llm-bench": "Compares AI models. Off unless a comparison runs",
    "llm-worker": "Lets the AI describe sessions",
    "ml-worker": "Scores how unusual an event is",
    "payload-analysis": "Sorts captured files and checks them with YARA rules",
    "tanner-redis": "Storage for tanner",
    "utilities": "Watches disk space and containers, deletes old logs, reports addresses",
    "vps-capture": "Records network traffic on the public server",
    "vps-edge": "Passes web requests from the public server to the home server",
    "vps-portbridge": "Passes all other connections to the sensors",
    "vps-suricata": "Recognises known attacks in the network traffic",
    "vps-traefik": "Receives all web requests and sorts them by name",
    "website": "The public project website",
}

ADDRESS = {
    "tunnel-join": "Added later from the relay's log",
    "proxy-protocol": "Sent along by the relay",
}


def table(head: list[str], rows: list[list[str]]) -> str:
    lines = [head, ["---"] * len(head), *rows]
    return "\n".join("| " + " | ".join(cells) + " |" for cells in lines) + "\n"


def page(title: str, description: str, source: str, body: list[str]) -> str:
    front = yaml.safe_dump(
        {"title": title, "description": description, "editUrl": False, "generated": True},
        sort_keys=False,
        allow_unicode=True,
        width=1000,
    )
    note = f"> [!NOTE]\n> This page is generated from {source}. Change that, not this page.\n"
    return f"---\n{front}---\n\n" + "\n".join([note, *body])


def sentence(text: str) -> str:
    text = " ".join(text.split())
    return text if text.endswith(".") else text + "."


def counted(match: dict) -> str:
    (kind, value), *_ = match.items()
    if kind == "type_in":
        return "Events of type " + " or ".join(f"`{x}`" for x in value)
    if kind == "has":
        return f"Events with a value in `{value}`"
    field = f"`{value['field']}`"
    if kind == "contains":
        return f"{field} contains `{value['value']}`"
    if kind == "eq":
        return f"{field} is " + " or ".join(f"`{x}`" for x in value["values"])
    if kind in ("equals", "not_equals"):
        shown = value["value"]
        shown = str(shown).lower() if isinstance(shown, bool) else shown
        return f"{field} is {'not ' if kind == 'not_equals' else ''}`{shown}`"
    raise SystemExit(f"unknown measure {kind}: teach site/scripts/reference.py about it")


def fields(entry: dict) -> str:
    names = entry["field"] if isinstance(entry["field"], list) else [entry["field"]]
    return " or ".join(f"`{name}`" for name in names)


def title(addon: dict) -> str:
    """The dashboard's name, plus what sets it apart when several sensors share it."""
    kind = (addon.get("dashboard") or {}).get("kind") or addon["name"].capitalize()
    rest = addon["name"].removeprefix(kind.lower() + "-")
    if rest == addon["name"]:
        return kind
    return f"{kind} {rest.upper() if any(c.isdigit() for c in rest) else rest.capitalize()}"


def summary(addon: dict) -> str:
    what = (addon.get("dashboard") or {}).get("what") or addon["description"]
    return sentence(what)


def public(addon: dict) -> list[str]:
    return [f"{p['public']}/{p['proto']}" for p in addon.get("ports") or [] if p.get("public")]


def link(repo: str, path: str) -> str:
    return f"{module_pins.ORG}/{repo}/blob/main/{path}"


def pinned(repo: str, path: str) -> dict:
    """A YAML file of a module repository, at the commit APIARY pins."""
    return yaml.safe_load(module_pins.show(repo, module_pins.lock(ROOT)[repo]["commit"], path))


def manifests() -> list[dict]:
    commit = module_pins.lock(ROOT)[SENSORS]["commit"]
    module_pins.show(SENSORS, commit, "platform.json")  # fetches the commit if it is missing
    command = ["git", "-C", str(module_pins.clone(SENSORS)), "ls-tree", "-r", "--name-only"]
    files = subprocess.run(
        [*command, commit, "addons/"], check=True, capture_output=True, text=True
    ).stdout.split()
    return [
        pinned(SENSORS, path)
        for path in files
        if path.count("/") == 2 and path.endswith("/addon.yaml") and not path.startswith("addons/_")
    ]


def sensor(addon: dict, stack_file: str) -> str:
    name, stack, dash = addon["name"], addon["stack"], addon.get("dashboard")
    ingest = addon["ingest"]
    glance = []
    if dash:
        glance.append(
            [
                "Protocols",
                ", ".join(p.upper() if len(p) < 6 else p.capitalize() for p in dash["protocols"]),
            ]
        )
    glance.append(["Swarm stack", f"`{stack['name']}`"])
    if limits := stack.get("resources"):
        glance.append(["Limits", f"{limits['cpus']} CPU, {limits['memory']} memory"])
    own = ingest.get("read_from") != "none"
    glance.append(["Events are stored in", f"`{ingest['index']}-*`" if own else "None of its own"])
    ports = [
        [
            f"{p['public']}/{p['proto']}" if p.get("public") else "No port of its own",
            str(p["host"]),
            str(p["container"]),
            ADDRESS.get(p.get("attribution"), "Doesn't apply"),
        ]
        for p in addon.get("ports") or []
    ]
    body = [
        summary(addon) + "\n",
        "## At a glance\n",
        table(["Topic", "Value"], glance),
        "## Ports\n",
        table(["Public", "Home server", "Container", "Attacker's address"], ports),
    ]
    if dash:
        shown = [[x.get("header") or x["label"], fields(x)] for x in dash["columns"] + dash["tops"]]
        rows = [[a[0].upper() + a[1:], b] for a, b in shown]
        rows = [row for i, row in enumerate(rows) if row[1] not in [r[1] for r in rows[:i]]]
        body += [
            "## What it records\n",
            "The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.\n",
            table(["Shown as", "Field"], rows),
        ]
        if dash["measures"]:
            body += [
                "## What the dashboard counts\n",
                table(
                    ["Number", "Counts"],
                    [
                        [m["label"][0].upper() + m["label"][1:], counted(m["match"])]
                        for m in dash["measures"]
                    ],
                ),
            ]
    safe = []
    if stack.get("read_only"):
        safe.append("- Its file system can't be changed.")
    if stack.get("cap_drop") == ["ALL"]:
        extra = (
            f", except {', '.join(f'`{c}`' for c in stack['cap_add'])}"
            if stack.get("cap_add")
            else ""
        )
        safe.append(f"- It has no Linux capabilities{extra}.")
    if stack.get("no_new_privileges"):
        safe.append("- Programs in it can't gain more rights.")
    if stack.get("subnet"):
        safe.append("- It has a network of its own.")
    if safe:
        body += ["## Protection\n", "\n".join(safe) + "\n"]
    body += [
        "## Files\n",
        f"- [Description of the sensor]({link(SENSORS, f'addons/{name}/addon.yaml')})\n"
        f"- [Stack file]({stack_file})\n"
        f"- [Source code]({link(SENSORS, addon['image']['source'])})\n",
    ]
    source = (
        f"[`addons/{name}/addon.yaml`]({link(SENSORS, f'addons/{name}/addon.yaml')}) in {SENSORS}"
    )
    return page(title(addon), summary(addon), source, body)


def home_ports(stacks: dict[str, dict], sensors: set[str]) -> list[list[str]]:
    rows = []
    for name, doc in stacks.items():
        if name in sensors or place(doc) == "Public server":
            continue
        for service, spec in doc["services"].items():
            for port in spec.get("ports") or []:
                rows.append([port["published"], port.get("protocol", "tcp"), name, service])
    return [
        [f"{p}/{proto}", f"`{n}`", f"`{s}`"]
        for p, proto, n, s in sorted(rows, key=lambda r: (int(r[0]), r[1]))
    ]


def place(doc: dict) -> str:
    rules = " ".join(
        rule
        for spec in doc["services"].values()
        for rule in spec.get("deploy", {}).get("placement", {}).get("constraints", [])
    )
    if "edge == true" in rules:
        return "Public server"
    if "precision" in rules:
        return "Second server"
    if "supermicro" in rules or "sensor == true" in rules or "gpu == true" in rules:
        return "Home server"
    return "Any manager"


def render() -> dict[Path, str]:
    addons = sorted(
        (a for a in manifests() if a["status"] == "enabled"), key=lambda a: title(a).lower()
    )
    stacks, files = {}, {}
    for name, (repo, path) in module_pins.stacks(ROOT).items():
        stacks[name], files[name] = pinned(repo, path), link(repo, path)
    for p in ROOT.glob("swarm/stacks/*/stack.yml"):
        stacks[p.parent.name] = yaml.safe_load(p.read_text(encoding="utf-8"))
        files[p.parent.name] = f"../../{p.relative_to(ROOT).as_posix()}"
    stacks = dict(sorted(stacks.items()))
    owned = {a["stack"]["name"] for a in addons}
    modules = module_pins.stacks(ROOT)
    pages = {
        OUT / "sensors" / f"{a['name']}.md": sensor(a, link(*modules[a["stack"]["name"]]))
        for a in addons
    }
    pages[OUT / "sensors" / "index.md"] = page(
        "Sensors",
        "All sensors with the ports they answer on.",
        f"the files `addons/*/addon.yaml` in {SENSORS}",
        [
            f"{len(addons)} sensors are switched on. Each one has a page with its ports, fields and limits.\n",
            table(
                ["Sensor", "Public ports", "What it records"],
                [
                    [f"[{title(a)}]({a['name']}.md)", ", ".join(public(a)) or "None", summary(a)]
                    for a in addons
                ],
            ),
        ],
    )
    rows = [
        (p["public"], p["proto"], f"[{title(a)}](sensors/{a['name']}.md)", p["host"])
        for a in addons
        for p in a.get("ports") or []
        if p.get("public")
    ]
    pages[OUT / "ports.md"] = page(
        "Ports",
        "Which port leads to which sensor, and which ports the home server uses itself.",
        f"`addons/*/addon.yaml` in {SENSORS} and the stack files",
        [
            "## Public ports\n",
            "These ports of the public server lead through the tunnel to a sensor.\n",
            table(
                ["Public", "Sensor", "Home server"],
                [[f"{p}/{proto}", s, str(h)] for p, proto, s, h in sorted(rows)],
            ),
            "Web requests on 80 and 443 go to Traefik first, which sorts them by name. That is how the "
            "sensors without a port of their own are reached.\n",
            "## Other ports on the home server\n",
            "The internet can't open these directly. Some have a web page behind a sign-in on the public server.\n",
            table(["Port", "Stack", "Service"], home_ports(stacks, owned)),
        ],
    )
    others = [name for name in stacks if name not in owned]
    if missing := [n for n in others if n not in STACKS]:
        raise SystemExit(
            f"say in STACKS (site/scripts/reference.py) what these are for: {', '.join(missing)}"
        )
    if gone := [n for n in STACKS if n not in others]:
        raise SystemExit(
            f"remove from STACKS (site/scripts/reference.py), no such stack: {', '.join(gone)}"
        )
    pages[OUT / "stacks.md"] = page(
        "Stacks",
        "Every Docker Swarm stack, what it does and where it runs.",
        "the stack files in `swarm/stacks/` and in the module repositories",
        [
            f"{len(stacks)} stacks: {len(others)} for the system, and one for each of the "
            f"[{len(owned)} sensors](sensors/index.md).\n",
            table(
                ["Stack", "What it does", "Services", "Runs on"],
                [
                    [
                        f"[{n}]({files[n]})",
                        STACKS[n],
                        ", ".join(f"`{s}`" for s in stacks[n]["services"]),
                        place(stacks[n]),
                    ]
                    for n in others
                ],
            ),
        ],
    )
    return {path: text.rstrip("\n") + "\n" for path, text in pages.items()}


def main() -> None:
    pages = render()
    old = {
        path
        for path in OUT.rglob("*.md")
        if "\ngenerated: true\n" in path.read_text(encoding="utf-8")
    }
    stale = sorted(old - set(pages))
    changed = [
        p for p, text in pages.items() if not p.exists() or p.read_text(encoding="utf-8") != text
    ]
    if "--check" in sys.argv:
        for path in sorted(changed) + stale:
            print(f"{path.relative_to(ROOT)} is out of date")
        if changed or stale:
            raise SystemExit("run: uvx --with pyyaml python site/scripts/reference.py")
        return
    for path in changed:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(pages[path], encoding="utf-8")
    for path in stale:
        path.unlink()
    print(f"{len(changed)} pages written, {len(stale)} removed, {len(pages)} in total")


if __name__ == "__main__":
    main()
