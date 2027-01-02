"""#3595 (#3587 phase H step 4): the vps-edge stack and the edge-* gateways do
what the socat-hp-* bridges and oidc-* gateways do for the public routes."""

from __future__ import annotations

import re
import shlex
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACKS = ROOT / "swarm/stacks"
EDGE = yaml.safe_load((STACKS / "vps-edge/stack.yml").read_text())
ES = EDGE["services"]

# Compose bridge -> (vps-edge service, network)
BRIDGES = {
    # alias Traefik routes to: (service, network, listen port, homeserver port)
    "socat-hp-http": ("http", "proxy", 8081, 19081),
    "socat-hp-snare": ("snare", "proxy", 8082, 19082),
    "socat-hp-canarytokens": ("canarytokens", "proxy", 8083, 19427),
    "socat-hp-galah": ("galah", "proxy", 8085, 8890),
    # Traefik reaches this one as tasks.dashboard, so it has no alias (#3869).
    "dashboard": ("dashboard", "dashboard", 8092, 19092),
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


ROLE = {"traefik-dashboard": "admin"}  # every other gateway: <client>:access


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
    def test_bridges_forward_the_same_ports_under_the_old_names(self) -> None:
        for name, (svc, net, listen, target) in BRIDGES.items():
            self.assertEqual(
                words(ES[svc]["command"]),
                [f"TCP4-LISTEN:{listen},fork,reuseaddr", f"TCP4:10.8.0.2:{target}"],
                name,
            )
            aliases = ES[svc]["networks"][net].get("aliases", [])
            self.assertEqual(aliases, [] if name == "dashboard" else [name])
            check = " ".join(ES[svc]["healthcheck"]["test"])
            # Reads the listening socket, never connects (a fake honeypot hit).
            self.assertIn(f"00000000:{listen:04X} ", check)
            self.assertIn("/proc/net/tcp", check)
            self.assertNotIn("TCP4:", check)

    def test_the_relay_with_limits_keeps_name_and_ports(self) -> None:
        svc = ES["hellpot"]
        self.assertEqual(env(svc)["RULES"], "tcp:8084:10.8.0.2:8090")
        self.assertEqual(svc["networks"]["proxy"]["aliases"], ["socat-hp-hellpot"])
        # Reads the listening sockets, never connects (a fake honeypot hit).
        self.assertEqual(svc["healthcheck"]["test"], ["CMD", "/portbridge", "-healthcheck"])

    def test_keycloak_relay_keeps_name_way_out_and_limits(self) -> None:
        svc = ES["keycloak"]
        self.assertIn("/honeypot-keycloak-relay@sha256:", svc["image"])
        self.assertEqual(svc["networks"]["proxy"]["aliases"], ["socat-hp-keycloak"])
        self.assertIn("keycloak-egress", svc["networks"])
        self.assertTrue(svc["read_only"])
        self.assertEqual(svc["cap_drop"], ["ALL"])
        self.assertEqual(svc["volumes"][0]["target"], "/tmp")
        self.assertEqual(svc["deploy"]["update_config"]["order"], "start-first")
        # Never Keycloak itself: its restart must not take the relay down.
        self.assertIn("http://127.0.0.1:8081/", svc["healthcheck"]["test"])

    def test_dashboard_url_bypasses_the_service_vip(self) -> None:
        """The alias of a dnsrr service can still resolve to a dead VIP (#4998)."""
        self.assertEqual(ES["dashboard"]["deploy"]["endpoint_mode"], "dnsrr")
        dynamic = yaml.safe_load((ROOT / "vps/traefik/dynamic.yml").read_text())
        servers = dynamic["http"]["services"]["honeypot-dashboard"]["loadBalancer"]["servers"]
        self.assertEqual(servers, [{"url": "http://tasks.dashboard:8092"}])

    def test_sign_in_url_bypasses_the_service_vip(self) -> None:
        """A VIP the cluster no longer records can be given to another container."""
        dynamic = yaml.safe_load((ROOT / "vps/traefik/dynamic.yml").read_text())
        servers = dynamic["http"]["services"]["keycloak-candidate"]["loadBalancer"]["servers"]
        self.assertEqual(servers, [{"url": "http://tasks.socat-hp-keycloak:8080"}])

    def test_gateways_keep_their_login_rules(self) -> None:
        for name, (stack_name, svc, net, client) in GATEWAYS.items():
            s = stack(stack_name)["services"][svc]
            settings = env(s)
            want = {
                "PROVIDER": "keycloak-oidc",
                "CLIENT_ID": client,
                "ALLOWED_ROLES": f"{client}:{ROLE.get(client, 'access')}",
                "CODE_CHALLENGE_METHOD": "S256",
                "COOKIE_SECURE": "true",
                "COOKIE_HTTPONLY": "true",
                "COOKIE_EXPIRE": "30m",
                "SKIP_AUTH_STRIP_HEADERS": "true",
                "PASS_AUTHORIZATION_HEADER": "false",
                "CLIENT_SECRET_FILE": "/run/secrets/oidc/client-secret",
                "COOKIE_SECRET_FILE": "/run/secrets/oidc/cookie-secret",
            }
            for key, value in want.items():
                self.assertEqual(settings[f"OAUTH2_PROXY_{key}"], value, f"{name} {key}")
            self.assertEqual(s["command"], ["--config=/run/secrets/oidc/gateway.cfg"])
            mount = s["volumes"][0]
            self.assertEqual(mount["source"], f"/root/vps/secrets/oidc/{client}")
            self.assertEqual(mount["target"], "/run/secrets/oidc")
            self.assertTrue(mount["read_only"])
            self.assertEqual(s["networks"][net]["aliases"], [name])

    def test_gateway_networks_are_attachable(self) -> None:
        for n in ("proxy", "dashboard", "traefik-gw"):
            self.assertTrue(EDGE["networks"][n]["attachable"], n)
        for st, *_ in GATEWAYS.values():
            if st != "vps-edge":
                front = stack(st)["networks"]["front"]
                self.assertTrue(front["attachable"] and front["internal"], st)

    def test_canarytokens_dns_keeps_host_network_and_caps(self) -> None:
        s = ES["canarytokens-dns"]
        self.assertEqual(
            words(s["command"]),
            ["-T", "5", "UDP6-RECVFROM:53,ipv6only=1,reuseaddr,fork", "UDP4:10.8.0.2:19354"],
        )
        self.assertEqual(s["networks"], ["hostnet"])
        self.assertEqual(EDGE["networks"]["hostnet"], {"external": True, "name": "host"})
        self.assertEqual(s["cap_drop"], ["ALL"])
        self.assertEqual(s["cap_add"], ["NET_BIND_SERVICE"])
        self.assertTrue(s["read_only"])
        self.assertEqual(s["deploy"]["update_config"]["order"], "stop-first")
        # The health check never sends a datagram (that would be a fake query).
        self.assertIn("/proc/net/udp6", " ".join(s["healthcheck"]["test"]))

    def test_gateway_config_script_writes_the_domain_settings(self) -> None:
        script = (ROOT / "vps/oidc-gateway-config.sh").read_text()
        for key in ("oidc_issuer_url", "backend_logout_url", "redirect_url"):
            self.assertIn(f"{key} = ", script)
        for _, _, _, client in GATEWAYS.values():
            self.assertIn(f"{client}:", script)
        self.assertIn("traefik-dashboard:traefik", script)

    def test_client_secret_sync_restarts_the_swarm_gateways(self) -> None:
        text = (ROOT / "arcane/home/honeypot-keycloak/keycloak/sync-client-secrets.sh").read_text()
        block = re.search(r"declare -A CLIENT_SERVICES=\(\n(.*?)\n\)", text, re.S).group(1)
        rows = dict(re.findall(r'^\s*\["?([^\]"]+)"?\]=(\S+)', block, re.M))
        expected = {client: f"{st}_{svc}" for st, svc, _, client in GATEWAYS.values()}
        self.assertEqual(rows, expected)
        self.assertIn("docker service update --force", text)


if __name__ == "__main__":
    unittest.main()
