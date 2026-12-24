"""#3595 (#3587 phase H step 5): Traefik runs as the vps-traefik stack, and the non-APIARY socats moved to
their own Compose project (vps/apps/compose.yml) on the overlay Traefik is on."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACKS = ROOT / "swarm/stacks"
CS = yaml.safe_load((ROOT / "vps/docker-compose.yml").read_text())["services"]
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
    def test_no_default_profile_compose_service_wants_autoheal(self) -> None:
        """autoheal retired: nothing left in the default profile for it to watch."""
        for name, svc in CS.items():
            if svc.get("profiles"):
                continue
            self.assertNotIn("autoheal=true", svc.get("labels") or [], name)

    def test_pinned_image_health_and_limits(self) -> None:
        self.assertIn("@sha256:", T["image"])
        self.assertTrue(T["healthcheck"]["test"])
        self.assertIn("memory", T["deploy"]["resources"]["limits"])
        self.assertEqual(T["environment"], {"TZ": "Europe/Berlin"})

    def test_host_mode_80_443_stop_first(self) -> None:
        ports = {(p["published"], p["target"], p["protocol"], p["mode"]) for p in T["ports"]}
        self.assertEqual(ports, {(80, 80, "tcp", "host"), (443, 443, "tcp", "host")})
        self.assertEqual(T["deploy"]["placement"]["constraints"], ["node.labels.edge == true"])
        self.assertEqual(T["deploy"]["update_config"]["order"], "stop-first")
        self.assertEqual(T["deploy"]["rollback_config"]["order"], "stop-first")

    def test_same_bind_mounts(self) -> None:
        stacked = {
            v["target"]: (v["source"], bool(v.get("read_only")))
            for v in T["volumes"]
            if v["type"] == "bind"
        }
        etc, dyn = "/etc/traefik", "/root/vps/traefik"
        self.assertEqual(
            stacked,
            {
                f"{etc}/traefik.yml": (f"{dyn}/traefik.yml", True),
                f"{etc}/dynamic.yml": (f"{dyn}/dynamic.yml", True),
                f"{etc}/certs": (f"{dyn}/certs", True),
                "/var/log/traefik": ("/opt/stacks/apiary/logs/traefik", False),
            },
        )

    def test_log_rotation_runs_in_the_task(self) -> None:
        self.assertEqual(T["entrypoint"], ["/bin/sh", "-c"])
        script = T["command"][0]
        # Same threshold and the same rename-then-SIGUSR1 to PID 1 (#1776).
        self.assertIn("33554432", script)
        self.assertRegex(script, r'mv "\$\$f" "\$\$f\.1" && kill -USR1 1')
        self.assertNotIn("truncate", script)
        # The path Traefik writes (traefik.yml accessLog) is the one rotated.
        self.assertIn(f"f={STATIC['accessLog']['filePath']}", script)
        # The loop goes to the background and the entrypoint replaces the shell,
        # so Traefik is PID 1.
        self.assertIn("rotate &", script)
        self.assertTrue(script.rstrip().endswith("exec /entrypoint.sh traefik"))

    def test_networks_are_the_front_overlays_of_everything_it_routes_to(self) -> None:
        fronts = {
            "edge-arkime_front",
            "edge-evebox_front",
            "edge-kibana_front",
            "edge-tanner_front",
            "vps-edge_dashboard",
            "vps-edge_proxy",
            "vps-edge_traefik-gw",
        }
        nets = external_names(STACK)
        self.assertEqual(set(nets.values()), fronts)
        self.assertEqual(set(T["networks"]), set(nets))
        # oidc-traefik's upstream is http://traefik:8081.
        self.assertEqual(T["networks"]["traefik-gw"]["aliases"], ["traefik"])

    def test_every_routed_upstream_resolves_on_a_traefik_network(self) -> None:
        nets = external_names(STACK)
        reachable: set[str] = set()
        for name in nets.values():
            st, _, net = name.partition("_")
            aliases = aliases_on(stack(st), net)
            # Swarm answers tasks.<service> and tasks.<alias> on every network
            # of the service.
            reachable |= aliases | {f"tasks.{alias}" for alias in aliases}
            reachable |= {
                f"tasks.{svc}"
                for svc, spec in stack(st)["services"].items()
                if net in spec.get("networks", [])
            }
        # The Compose socats answer on vps-edge_proxy under their container names.
        self.assertEqual(external_names(APPS), {"proxy": "vps-edge_proxy"})
        self.assertIn("vps-edge_proxy", nets.values())
        reachable |= {s["container_name"] for s in APPS["services"].values()}
        # The front page's stack joins the same overlay from outside (#5167).
        site = stack("website")
        self.assertEqual(external_names(site), {"proxy": "vps-edge_proxy"})
        reachable |= aliases_on(site, "proxy")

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
