"""#3595 (#3587 phase H step 4): the vps-edge stack and the edge-* gateways do
what the VPS Compose socat-hp-* bridges and oidc-* gateways did."""

from __future__ import annotations

import re
import shlex
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACKS = ROOT / "swarm/stacks"
COMPOSE = yaml.safe_load((ROOT / "vps/docker-compose.yml").read_text())
CS = COMPOSE["services"]
EDGE = yaml.safe_load((STACKS / "vps-edge/stack.yml").read_text())
ES = EDGE["services"]

# Compose bridge -> (vps-edge service, network)
BRIDGES = {
    "socat-hp-http": ("http", "proxy"),
    "socat-hp-snare": ("snare", "proxy"),
    "socat-hp-canarytokens": ("canarytokens", "proxy"),
    "socat-hp-hellpot": ("hellpot", "proxy"),
    "socat-hp-galah": ("galah", "proxy"),
    "socat-hp-keycloak": ("keycloak", "proxy"),
    "socat-hp-arcane": ("arcane", "proxy"),
    "socat-hp-dashboard-next": ("dashboard-next", "dashboard"),
}
# Compose gateway -> (stack, service, network Traefik reaches it on, client dir)
GATEWAYS = {
    "oidc-kibana": ("edge-kibana", "oidc", "front", "kibana"),
    "oidc-evebox": ("edge-evebox", "oidc", "front", "evebox"),
    "oidc-arkime": ("edge-arkime", "oidc", "front", "arkime"),
    "oidc-tanner": ("edge-tanner", "oidc", "front", "tanner"),
    "oidc-traefik": ("vps-edge", "oidc-traefik", "traefik-gw", "traefik-dashboard"),
}
# Settings the stacks take from gateway.cfg (they name the public domain),
# the secret-file paths that moved, and the default the linter makes us drop.
CFG_KEYS = {
    "OAUTH2_PROXY_OIDC_ISSUER_URL": "oidc_issuer_url",
    "OAUTH2_PROXY_BACKEND_LOGOUT_URL": "backend_logout_url",
    "OAUTH2_PROXY_REDIRECT_URL": "redirect_url",
}
MOVED_FILES = {
    "OAUTH2_PROXY_CLIENT_SECRET_FILE": "/run/secrets/oidc/client-secret",
    "OAUTH2_PROXY_COOKIE_SECRET_FILE": "/run/secrets/oidc/cookie-secret",
}


def stack(name: str) -> dict:
    return yaml.safe_load((STACKS / name / "stack.yml").read_text())


def env(svc: dict) -> dict[str, str]:
    raw = svc.get("environment") or {}
    if isinstance(raw, dict):
        return {k: str(v) for k, v in raw.items()}
    return dict(item.split("=", 1) for item in raw)


def words(cmd) -> list[str]:
    return shlex.split(cmd) if isinstance(cmd, str) else list(cmd)


class VpsEdgeStackTest(unittest.TestCase):
    def test_compose_copies_are_legacy(self) -> None:
        for name in [*BRIDGES, *GATEWAYS, "socat-hp-canarytokens-dns"]:
            self.assertEqual(CS[name].get("profiles"), ["legacy"], name)

    def test_bridges_forward_the_same_ports_under_the_old_names(self) -> None:
        for name, (svc, net) in BRIDGES.items():
            compose = words(CS[name]["command"])
            # dashboard-next's target came from .env with these defaults.
            compose = [
                w.replace("${DASHBOARD_CANDIDATE_HOST:-10.8.0.2}", "10.8.0.2").replace(
                    "${DASHBOARD_CANDIDATE_PORT:-19092}", "19092"
                )
                for w in compose
            ]
            self.assertEqual(words(ES[svc]["command"]), compose, name)
            self.assertEqual(ES[svc]["networks"][net]["aliases"], [name])
            self.assertEqual(ES[svc]["image"], CS[name]["image"], name)
            listen = re.search(r"LISTEN:(\d+)", compose[0]).group(1)
            check = " ".join(ES[svc]["healthcheck"]["test"])
            # Reads the listening socket, never connects (a fake honeypot hit).
            self.assertIn(f"00000000:{int(listen):04X} ", check)
            self.assertIn("/proc/net/tcp", check)
            self.assertNotIn("TCP4:", check)

    def test_dashboard_url_bypasses_the_service_vip(self) -> None:
        """The alias of a dnsrr service can still resolve to a dead VIP (#4998)."""
        self.assertEqual(ES["dashboard-next"]["deploy"]["endpoint_mode"], "dnsrr")
        dynamic = yaml.safe_load((ROOT / "vps/traefik/dynamic.yml").read_text())
        servers = dynamic["http"]["services"]["honeypot-dashboard"]["loadBalancer"]["servers"]
        self.assertEqual(servers, [{"url": "http://tasks.dashboard-next:8092"}])

    def test_canarytokens_dns_keeps_host_network_and_caps(self) -> None:
        c, s = CS["socat-hp-canarytokens-dns"], ES["canarytokens-dns"]
        self.assertEqual(words(s["command"]), words(c["command"]))
        self.assertEqual(s["networks"], ["hostnet"])
        self.assertEqual(EDGE["networks"]["hostnet"], {"external": True, "name": "host"})
        for key in ("user", "cap_drop", "cap_add", "read_only"):
            self.assertEqual(s[key], c[key], key)
        self.assertEqual(s["deploy"]["update_config"]["order"], "stop-first")
        # The health check never sends a datagram (that would be a fake query).
        self.assertIn("/proc/net/udp6", " ".join(s["healthcheck"]["test"]))

    def test_gateways_keep_their_settings(self) -> None:
        for name, (stack_name, svc, net, client) in GATEWAYS.items():
            s = stack(stack_name)["services"][svc]
            compose, stacked = env(CS[name]), env(s)
            for key in CFG_KEYS:
                compose.pop(key)
            for key, path in MOVED_FILES.items():
                self.assertEqual(
                    compose.pop(key), f"/run/oidc-secrets/{key.split('_')[2].lower()}-secret"
                )
                self.assertEqual(stacked.pop(key), path)
            self.assertEqual(compose.pop("OAUTH2_PROXY_PASS_ACCESS_TOKEN"), "false")
            self.assertEqual(stacked, compose, name)
            self.assertEqual(s["command"], ["--config=/run/secrets/oidc/gateway.cfg"])
            self.assertEqual(s["image"], CS[name]["image"])
            mount = s["volumes"][0]
            self.assertEqual(mount["source"], f"/root/vps/secrets/oidc/{client}")
            self.assertEqual(mount["target"], "/run/secrets/oidc")
            self.assertTrue(mount["read_only"])
            self.assertEqual(s["networks"][net]["aliases"], [name])

    def test_gateway_config_script_writes_the_domain_settings(self) -> None:
        script = (ROOT / "vps/oidc-gateway-config.sh").read_text()
        for key in CFG_KEYS.values():
            self.assertIn(f"{key} = ", script)
        for _, _, _, client in GATEWAYS.values():
            self.assertIn(f"{client}:", script)
        self.assertIn("traefik-dashboard:traefik", script)

    def test_traefik_joins_every_new_overlay(self) -> None:
        """Via apiary-overlay-attach `connect` lines, not its compose file, so a
        dockerd restore of Traefik never depends on swarm (#3837)."""
        attach = (ROOT / "ops/swarm/hosts/vps-overlay-attach.txt").read_text()
        connected = set(re.findall(r"^connect traefik (\S+)\s*$", attach, re.M))
        wanted = {f"vps-edge_{n}" for n in ("proxy", "dashboard", "traefik-gw")} | {
            f"{st}_front" for st, *_ in GATEWAYS.values() if st != "vps-edge"
        }
        self.assertEqual(connected, wanted)
        nets = COMPOSE["networks"]
        for n in CS["traefik"]["networks"]:
            self.assertNotEqual(nets[n].get("driver"), "overlay", n)
            self.assertNotIn(nets[n].get("name"), wanted, n)
        for n in ("proxy", "dashboard", "traefik-gw"):
            self.assertTrue(EDGE["networks"][n]["attachable"], n)
        for st, *_ in GATEWAYS.values():
            if st != "vps-edge":
                front = stack(st)["networks"]["front"]
                self.assertTrue(front["attachable"] and front["internal"], st)

    def test_client_secret_sync_restarts_the_swarm_gateways(self) -> None:
        text = (ROOT / "arcane/home/honeypot-keycloak/keycloak/sync-client-secrets.sh").read_text()
        block = re.search(r"declare -A CLIENT_SERVICES=\(\n(.*?)\n\)", text, re.S).group(1)
        rows = dict(re.findall(r'^\s*\["?([^\]"]+)"?\]=(\S+)', block, re.M))
        expected = {client: f"{st}_{svc}" for st, svc, _, client in GATEWAYS.values()}
        self.assertEqual(rows, expected)
        self.assertIn("docker service update --force", text)


if __name__ == "__main__":
    unittest.main()
