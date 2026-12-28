"""Add-ons of an additional source: the checks, the generated parts and the guards (#5510)."""

import base64
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("additional", ROOT / "scripts/additional_addons.py")
additional = importlib.util.module_from_spec(spec)
spec.loader.exec_module(additional)

DIGEST = "ghcr.io/xore-inc/banner@sha256:" + "a" * 64
LOGS = "/opt/stacks/apiary/logs"


def stack(**service) -> dict:
    """The stack file of a small decoy, with parts of its service replaced."""
    whole = {
        "image": DIGEST,
        "ports": [{"target": 99, "published": 19700, "protocol": "tcp", "mode": "host"}],
        "volumes": [
            {"type": "bind", "source": f"{LOGS}/add-banner", "target": "/logs"},
            {"type": "volume", "source": "banner-state", "target": "/state"},
        ],
        "read_only": True,
        "user": "65534:65534",
        "cap_drop": ["ALL"],
        "networks": ["decoy"],
        "deploy": {
            "replicas": 1,
            "placement": {"constraints": ["node.labels.sensor == true"]},
            "resources": {"limits": {"cpus": "0.5", "memory": "64M"}},
        },
    }
    return {
        "services": {"banner": whole | service},
        "networks": {
            "decoy": {"driver": "overlay", "ipam": {"config": [{"subnet": "10.200.200.0/24"}]}}
        },
        "volumes": {"banner-state": {"external": True, "name": "banner-state"}},
    }


def source(folder: Path, name="banner", doc=None, **change) -> Path:
    """A source with one example add-on."""
    values = {"port": 19700, "public": 9999, "proto": "tcp", "cidr": "10.200.200.0/24"}
    values |= {"dir": f"add-{name}", "proxy": True} | change
    (folder / "addons" / name).mkdir(parents=True, exist_ok=True)
    (folder / "addons" / name / "stack.yml").write_text(yaml.safe_dump(doc or stack()))
    port = {"stack": f"sensor-{name}", "port": values["port"], "proto": "tcp"}
    if values["public"]:
        port |= {"public_port": values["public"], "public_proto": values["proto"]}
        port |= {"proxy_protocol": values["proxy"]}
    (folder / "platform.json").write_text(
        json.dumps(
            {
                "stacks": [{"name": f"sensor-{name}", "path": f"addons/{name}/stack.yml"}],
                "ports": [port],
                "subnets": [{"stack": f"sensor-{name}", "cidr": values["cidr"]}],
                "sources": [{"sensor": name, "dir": values["dir"]}],
                "sensors": [{"id": name, "kind": "Banner", "what": "A banner"}],
            }
        )
    )
    return folder


class Checks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def refused(self, part: str, **change):
        with self.subTest(part, **change), self.assertRaisesRegex(additional.Problem, part):
            name = change.get("name", "banner")
            additional.load(source(self.folder, **change), name)

    def test_a_good_add_on_is_taken(self):
        addon = additional.load(source(self.folder), "banner")
        self.assertEqual(addon["log_dir"], "add-banner")
        self.assertEqual(addon["stack"], "add-banner")
        self.assertEqual(addon["volumes"], ["banner-state"])
        self.assertEqual(additional.public(addon), [("tcp", 9999)])
        self.assertEqual(yaml.safe_load(addon["stack_text"]), stack())

    def test_what_is_refused(self):
        self.refused("host port", port=19099)
        self.refused("whole number", port=19700.0)
        self.refused("whole number", port=True)
        self.refused("whole number", public=9999.0)
        self.refused("subnet", cidr="10.200.48.0/24")
        self.refused("is taken", public=22)
        self.refused("PROXY", proxy=False)
        self.refused("same protocol", proto="udp")
        self.refused("log folder", dir="banner")
        with self.assertRaises(additional.Problem):
            additional.load(source(self.folder), "../banner")
        with self.assertRaises(additional.Problem):
            additional.load(source(self.folder), "banner\n")

    def test_the_edge_hosts_own_ports_are_refused(self):
        for proto, port in sorted(additional.EDGE_PORTS):
            self.refused("is taken by the platform", public=port, proto=proto)

    def test_a_platform_sensors_name_is_refused(self):
        for name in ("cowrie", "coap", "ipp-printer", "opcua", *additional.RECORD_NAMES):
            self.refused("the platform has a sensor", name=name)

    def test_what_a_service_may_not_have(self):
        def port(**change):
            return {"ports": [stack()["services"]["banner"]["ports"][0] | change]}

        def mount(**change):
            return {"volumes": [{"type": "bind", "target": "/x"} | change]}

        def placed(**change):
            return {"deploy": stack()["services"]["banner"]["deploy"] | change}

        for part, service in (
            ("digest", {"image": "ghcr.io/xore-inc/banner:latest"}),
            ("digest", {"image": DIGEST + "\n"}),
            ("digest", {"image": DIGEST.replace("xore-inc", "example")}),
            ("no digest yet", {"image": "ghcr.io/xore-inc/banner@sha256:" + "0" * 64}),
            ("cap_add", {"cap_add": ["ALL"]}),
            ("privileged", {"privileged": True}),
            ("secrets", {"secrets": ["x"]}),
            ("configs", {"configs": ["x"]}),
            ("network_mode", {"network_mode": "host"}),
            ("not root", {"user": None}),
            ("not root", {"user": "0"}),
            ("logging", {"logging": {"driver": "syslog"}}),
            ("logging", {"logging": {"options": {"max-size": "10m"}}}),
            ("logging", {"logging": {"driver": "local", "options": {"tag": "x"}}}),
            ("not root", {"user": "0:0"}),
            ("not root", {"user": "root"}),
            ("read_only", {"read_only": False}),
            ("capabilities", {"cap_drop": []}),
            ("security_opt", {"security_opt": ["apparmor:unconfined"]}),
            ("networks", {"networks": ["other"]}),
            ("networks", {"networks": {"decoy": {"aliases": ["elasticsearch"]}}}),
            ("published ports", port(published=19701)),
            ("mode: host", port(mode="ingress")),
            ("mapping", {"volumes": ["/:/host"]}),
            ("may not mount", mount(source="/")),
            ("may not mount", mount(source="/var/run/docker.sock")),
            ("may not mount", mount(source=f"{LOGS}/add-banner/../cowrie")),
            ("may not mount", mount(source=additional.MARKERS)),
            ("may not mount", mount(type="volume", source="es-data")),
            ("sensor node", placed(placement={})),
            ("sensor node", placed(placement={"constraints": ["node.role == manager"]})),
            ("run once", placed(mode="global")),
            ("limits", placed(resources={})),
        ):
            self.refused(part, doc=stack(**service))

    def test_every_service_is_checked(self):
        doc = stack()
        doc["services"]["second"] = doc["services"]["banner"] | {"image": "nginx:latest"}
        self.refused("service second", doc=doc)

    def test_foreign_networks_volumes_and_parts_are_refused(self):
        for part, change in (
            ("network", {"networks": {"decoy": {"external": True, "name": "apiary-es"}}}),
            ("volume", {"volumes": {"banner-state": {"external": True, "name": "es-data"}}}),
            ("volume", {"volumes": {"banner-state": {"driver_opts": {"device": "/"}}}}),
            ("secrets", {"secrets": {"x": {"external": True}}}),
        ):
            self.refused(part, doc=stack() | change)

    def test_the_reserved_numbers_are_free_in_the_platform(self):
        _, hosted = additional.public_taken(ROOT)
        self.assertFalse(hosted & set(additional.HOST_PORTS))

    def test_the_list_of_ports_is_read_back(self):
        rows = {
            "a": {"host": [("tcp", 19700)], "public": [("tcp", 9999)]},
            "b": {"host": [("udp", 19701)], "public": []},
        }
        text = additional.write_rows(rows)
        self.assertEqual(text, "# addon a\n# public tcp 9999\ntcp 19700\n# addon b\nudp 19701\n")
        self.assertEqual(additional.read_rows(text), rows)
        with self.assertRaises(additional.Problem):
            additional.read_rows("tcp 25\n")

    def test_the_forwarder_carries_only_this_add_on(self):
        addon = additional.load(source(self.folder), "banner")
        text = additional.forwarder_stack(addon, additional.forwarder_image(ROOT), "10.8.0.2")
        self.assertIn('RULES: "tcp:9999:10.8.0.2:19700:pp"', text)
        self.assertIn("honeypot-vps-portbridge@sha256:", text)

    def test_a_dry_run_touches_no_host(self):
        done = subprocess.run(
            [sys.executable, str(ROOT / "scripts/additional_addons.py"), "on", "banner"]
            + ["--source", str(source(self.folder)), "--dry-run"],
            capture_output=True,
            text=True,
            env={**os.environ, "PATH": "/nonexistent"},
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        for part in ("port-rows", "deploy stack=add-banner", "open-port", "catalogue"):
            self.assertIn(part, done.stdout)
        self.assertNotIn("firewall-cmd --reload", done.stdout)


class Fake(additional.Hosts):
    """Two hosts that remember what was run, the list of ports and what the edge listens on."""

    def __init__(self, busy=()):
        super().__init__("manager", "edge", False)
        self.text, self.busy, self.done, self.fail = "", set(busy), [], ""

    def run(self, host, script, change=None):
        if change:
            if self.fail and change.startswith(self.fail):
                raise additional.Problem(change)
            self.done.append(change)
        subprocess.run(["bash", "-n"], input=script, text=True, check=True)
        if (change or "").startswith("port-rows"):
            self.text = base64.b64decode(script.split("<<<'")[1].split("'")[0]).decode()
        if (change or "").startswith("deploy stack=edge-add-"):
            self.busy.add("tcp 9999")
        if "sudo -n cat" in script:
            return self.text
        if script.startswith("[ -z"):
            return "\n".join(p for p in sorted(self.busy) if f"echo {p}" in script)
        return ""

    def rows(self):
        return additional.read_rows(self.text)


class Order(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def on(self, hosts, open_port=True, **change):
        addon = additional.load(source(self.folder, **change), "banner")
        additional.switch_on(hosts, addon, "10.8.0.2", open_port)

    def test_the_port_opens_last_and_only_behind_the_forwarder(self):
        hosts = Fake()
        self.on(hosts)
        steps = ["port-rows addon=banner", "deploy stack=add-banner"]
        steps += ["deploy stack=edge-add-banner", "open-port addon=banner"]
        order = [hosts.done.index(step) for step in steps]
        self.assertEqual(order, sorted(order))
        self.assertEqual(
            hosts.rows(), {"banner": {"host": [("tcp", 19700)], "public": [("tcp", 9999)]}}
        )

    def test_a_port_in_use_on_the_edge_changes_nothing(self):
        hosts = Fake(busy=["tcp 9999"])
        with self.assertRaisesRegex(additional.Problem, "already uses tcp 9999"):
            self.on(hosts)
        self.assertEqual(hosts.done, [])

    def test_the_guards_are_asked_again_when_the_rows_are_the_same(self):
        hosts = Fake()
        self.on(hosts)
        hosts.done.clear()
        self.on(hosts)
        steps = [hosts.done.index(s) for s in ("port-rows addon=banner", "deploy stack=add-banner")]
        self.assertEqual(steps, sorted(steps))

    def test_a_forwarder_that_does_not_start_opens_nothing_and_off_still_closes(self):
        hosts = Fake()
        hosts.fail = "deploy stack=edge-add-"
        with self.assertRaises(additional.Problem):
            self.on(hosts)
        self.assertNotIn("open-port addon=banner", hosts.done)
        hosts.fail = ""
        additional.switch_off(hosts, "banner")
        self.assertIn("close-port addon=banner", hosts.done)

    def test_no_public_closes_an_open_port(self):
        hosts = Fake()
        self.on(hosts)
        hosts.done.clear()
        self.on(hosts, open_port=False)
        self.assertIn("close-port addon=banner", hosts.done)
        self.assertEqual(hosts.rows()["banner"]["public"], [])

    def test_another_add_ons_port_is_refused(self):
        hosts = Fake()
        for text in ("# addon other\ntcp 19700\n", "# addon other\n# public tcp 9999\n"):
            hosts.text = text
            with self.assertRaisesRegex(additional.Problem, "taken by add-on other"):
                self.on(hosts)
        self.assertFalse([d for d in hosts.done if d.startswith("deploy")])

    def test_off_and_remove_need_no_source(self):
        hosts = Fake()
        self.on(hosts)
        additional.switch_off(hosts, "banner")
        self.assertEqual(hosts.rows()["banner"], {"host": [("tcp", 19700)], "public": []})
        additional.remove(hosts, "banner")
        self.assertEqual(hosts.text, "")
        self.assertIn("remove stack=add-banner", hosts.done)

    def test_the_guards_are_never_stopped(self):
        text = (ROOT / "scripts/additional_addons.py").read_text()
        self.assertNotIn("systemctl restart", text)
        for unit in ("home-wg-forward", "home-swarm-host-guard", "precision-swarm-host-guard"):
            lines = (ROOT / f"ops/firewall/{unit}.service").read_text().splitlines()
            start = [x.removeprefix("ExecStart=") for x in lines if x.startswith("ExecStart=")]
            again = [x.removeprefix("ExecReload=") for x in lines if x.startswith("ExecReload=")]
            self.assertEqual(start, again)
            self.assertEqual(len(start), 1)


class Guards(unittest.TestCase):
    """Both guards read the extra list beside theirs, and only theirs without it."""

    def listed(self, script: str, extra: str | None, action: str = "apply"):
        text = (ROOT / "ops/firewall" / script).read_text()
        start = text.index("additional_rows() {")
        helper = text[start : text.index("\n}\n", text.index("with_additional() {")) + 3]
        with tempfile.TemporaryDirectory() as folder:
            ports = Path(folder) / "ports.txt"
            ports.write_text("tcp 25")  # no newline at the end
            if extra is not None:
                (Path(folder) / "additional-host-ports.txt").write_text(extra)
            return subprocess.run(
                ["sh", "-euc", helper + 'list=$(with_additional "$1" "$2"); cat "$list"']
                + ["sh", ports, Path(folder) / "merged"],
                capture_output=True,
                text=True,
                env={**os.environ, "action": action},
            )

    def test_both(self):
        for script in ("home-swarm-host-guard.sh", "home-wg-forward.sh"):
            with self.subTest(script):
                self.assertEqual(self.listed(script, None).stdout, "tcp 25")
                both = self.listed(script, "# addon banner\ntcp 19700").stdout
                self.assertEqual(both, "tcp 25\ntcp 19700\n")

    def test_a_row_outside_the_reserved_ports_never_stops_the_platforms_rows(self):
        for script in ("home-swarm-host-guard.sh", "home-wg-forward.sh"):
            for row in ("tcp 5601", "tcp 19700.0", "tcp 197000", "sctp 19700", "tcp 19700 x"):
                with self.subTest(script, row=row):
                    kept = self.listed(script, f"{row}\nudp 19749\n")
                    self.assertEqual(kept.stdout, "tcp 25\nudp 19749\n")
                    self.assertIn("left out", kept.stderr)
                    self.assertNotEqual(self.listed(script, f"{row}\n", "check").returncode, 0)

    def test_check_changes_nothing(self):
        lists = ROOT / "ops/firewall/hosts"
        for script, files in (
            ("home-wg-forward.sh", ["homeserver-wg-ports.txt"]),
            (
                "home-swarm-host-guard.sh",
                [f"homeserver-swarm-{n}.txt" for n in ("host-ports", "loopback-ports")]
                + [f"homeserver-swarm-{n}.txt" for n in ("builder-ports", "task-hosts")],
            ),
        ):
            with self.subTest(script), tempfile.TemporaryDirectory() as folder:
                for tool in ("iptables", "ip6tables", "iptables-restore"):
                    fake = Path(folder) / tool
                    fake.write_text(f'#!/bin/sh\necho "$*" >>{folder}/calls\n')
                    fake.chmod(0o755)
                done = subprocess.run(
                    ["sh", ROOT / "ops/firewall" / script, "check", *(lists / f for f in files)],
                    capture_output=True,
                    text=True,
                    env={**os.environ, "PATH": f"{folder}:{os.environ['PATH']}"},
                )
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertFalse((Path(folder) / "calls").exists())


if __name__ == "__main__":
    unittest.main()
