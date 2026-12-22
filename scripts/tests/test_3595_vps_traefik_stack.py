"""#3595 (#3587 phase H step 5): the vps-traefik stack does what the VPS
Compose traefik + traefik-log-rotate did, and the non-APIARY socats moved to
their own Compose project (vps/apps/compose.yml) on the overlay Traefik is on."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACKS = ROOT / "swarm/stacks"
COMPOSE = yaml.safe_load((ROOT / "vps/docker-compose.yml").read_text())
CS = COMPOSE["services"]
STACK = yaml.safe_load((STACKS / "vps-traefik/stack.yml").read_text())
T = STACK["services"]["traefik"]
APPS = yaml.safe_load((ROOT / "vps/apps/compose.yml").read_text())
DYNAMIC = yaml.safe_load((ROOT / "vps/traefik/dynamic.yml").read_text())
STATIC = yaml.safe_load((ROOT / "vps/traefik/traefik.yml").read_text())
ATTACH = (ROOT / "ops/swarm/hosts/vps-overlay-attach.txt").read_text()


def stack(name: str) -> dict:
    return yaml.safe_load((STACKS / name / "stack.yml").read_text())


def external_names(doc: dict) -> dict[str, str]:
    return {k: v["name"] for k, v in doc["networks"].items() if v.get("external")}


def aliases_on(doc: dict, network: str) -> set[str]:
    out: set[str] = set()
    for svc in doc["services"].values():
        nets = svc.get("networks") or {}
        if isinstance(nets, dict) and network in nets:
            out.update((nets[network] or {}).get("aliases") or [])
    return out


class VpsTraefikStackTest(unittest.TestCase):
    def test_compose_copies_are_legacy(self) -> None:
        for name in ("traefik", "traefik-log-rotate", "autoheal", "docker-socket-proxy"):
            self.assertEqual(CS[name].get("profiles"), ["legacy"], name)

    def test_no_default_profile_compose_service_wants_autoheal(self) -> None:
        """autoheal retired: nothing left in the default profile for it to watch."""
        for name, svc in CS.items():
            if svc.get("profiles"):
                continue
            self.assertNotIn("autoheal=true", svc.get("labels") or [], name)

    def test_same_image_health_and_limits(self) -> None:
        c = CS["traefik"]
        self.assertEqual(T["image"], c["image"])
        self.assertEqual(T["healthcheck"]["test"], c["healthcheck"]["test"])
        self.assertEqual(T["deploy"]["resources"], c["deploy"]["resources"])
        self.assertEqual(T["environment"], {"TZ": "Europe/Berlin"})
        self.assertIn("TZ=Europe/Berlin", c["environment"])

    def test_host_mode_80_443_stop_first(self) -> None:
        ports = {(p["published"], p["target"], p["protocol"], p["mode"]) for p in T["ports"]}
        self.assertEqual(ports, {(80, 80, "tcp", "host"), (443, 443, "tcp", "host")})
        self.assertEqual(T["deploy"]["placement"]["constraints"], ["node.labels.edge == true"])
        self.assertEqual(T["deploy"]["update_config"]["order"], "stop-first")
        self.assertEqual(T["deploy"]["rollback_config"]["order"], "stop-first")

    def test_same_bind_mounts(self) -> None:
        compose = {}
        for v in CS["traefik"]["volumes"]:
            src, dst, *mode = v.split(":")
            src = src.replace("./", "/root/vps/", 1) if src.startswith("./") else src
            compose[dst] = (src, mode == ["ro"])
        stacked = {
            v["target"]: (v["source"], bool(v.get("read_only")))
            for v in T["volumes"]
            if v["type"] == "bind"
        }
        self.assertEqual(stacked, compose)

    def test_log_rotation_runs_in_the_task(self) -> None:
        self.assertEqual(T["entrypoint"], ["/bin/sh", "-c"])
        script = T["command"][0]
        old = CS["traefik-log-rotate"]["command"][2]
        # Same threshold and the same rename-then-SIGUSR1 to PID 1 (#1776).
        self.assertIn("33554432", script)
        self.assertIn("33554432", old)
        self.assertRegex(script, r'mv "\$\$f" "\$\$f\.1" && kill -USR1 1')
        self.assertNotIn("truncate", script)
        # The path Traefik writes (traefik.yml accessLog) is the one rotated.
        self.assertIn(f"f={STATIC['accessLog']['filePath']}", script)
        # The loop goes to the background and the entrypoint replaces the shell,
        # so Traefik is PID 1.
        self.assertIn("rotate &", script)
        self.assertTrue(script.rstrip().endswith("exec /entrypoint.sh traefik"))

    def test_networks_are_the_overlays_compose_traefik_was_attached_to(self) -> None:
        connected = set(re.findall(r"^connect traefik (\S+)\s*$", ATTACH, re.M))
        nets = external_names(STACK)
        self.assertEqual(set(nets.values()), connected)
        self.assertEqual(set(T["networks"]), set(nets))
        # oidc-traefik's upstream is http://traefik:8081.
        self.assertEqual(T["networks"]["traefik-gw"]["aliases"], ["traefik"])

    def test_every_routed_upstream_resolves_on_a_traefik_network(self) -> None:
        nets = external_names(STACK)
        reachable: set[str] = set()
        for name in nets.values():
            st, _, net = name.partition("_")
            reachable |= aliases_on(stack(st), net)
            # Swarm answers tasks.<service> on every network of the service.
            reachable |= {
                f"tasks.{svc}"
                for svc, spec in stack(st)["services"].items()
                if net in spec.get("networks", [])
            }
        # The Compose socats answer on vps-edge_proxy under their container names.
        self.assertEqual(external_names(APPS), {"proxy": "vps-edge_proxy"})
        self.assertIn("vps-edge_proxy", nets.values())
        reachable |= {s["container_name"] for s in APPS["services"].values()}

        http = DYNAMIC["http"]
        used = {r["service"] for r in http["routers"].values()}
        for name in sorted(used):
            if name.endswith("@internal"):
                continue
            for server in http["services"][name]["loadBalancer"]["servers"]:
                host = re.match(r"http://([^:/]+)", server["url"]).group(1)
                self.assertIn(host, reachable, f"service {name}: {server['url']}")

    def test_apps_forward_what_dynamic_yml_routes(self) -> None:
        apps = APPS["services"]
        self.assertEqual(len(apps), 12)
        for name, svc in apps.items():
            self.assertEqual(svc["container_name"], name)
            self.assertNotIn(name, CS, f"{name} is still in vps/docker-compose.yml")
            listen, target = svc["command"].split()
            self.assertRegex(listen, r"^TCP4-LISTEN:\d+,fork,reuseaddr$")
            self.assertRegex(target, r"^TCP4:10\.8\.0\.2:\d+$")
            self.assertEqual(svc["restart"], "unless-stopped")
            self.assertEqual(svc["networks"], ["proxy"])
        port = {n: re.search(r"LISTEN:(\d+)", s["command"]).group(1) for n, s in apps.items()}
        for svc in DYNAMIC["http"]["services"].values():
            for server in svc.get("loadBalancer", {}).get("servers", []):
                m = re.match(r"http://(socat-[^:]+):(\d+)", server["url"])
                if m and m.group(1) in apps:
                    self.assertEqual(port[m.group(1)], m.group(2), server["url"])

    def test_apps_are_restored_by_overlay_attach(self) -> None:
        started = set(re.findall(r"^start (\S+) vps-edge_proxy\s*$", ATTACH, re.M))
        self.assertTrue(set(APPS["services"]) <= started)


if __name__ == "__main__":
    unittest.main()
