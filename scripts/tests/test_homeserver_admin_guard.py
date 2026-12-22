"""vps/homeserver-admin-guard.sh: who on the VPS may open the homeserver's admin ports."""

import subprocess
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "vps/homeserver-admin-guard.sh"
INSTALLER = ROOT / "vps/install-homeserver-admin-guard.sh"
EDGE = ROOT / "swarm/stacks/vps-edge/stack.yml"


class HomeserverAdminGuard(unittest.TestCase):
    def setUp(self):
        out = subprocess.run(["sh", GUARD, "render"], capture_output=True, text=True, check=True)
        self.lines = out.stdout.splitlines()

    def rules(self, chain):
        return [line for line in self.lines if line.startswith(f"-A {chain} ")]

    def test_each_chain_has_one_exception_and_ends_with_the_drop(self):
        for chain, exception in (
            ("APIARY-ADMIN-FWD", "-i br-kc-egress -d 10.8.0.2/32 -p tcp --dport 18080"),
            (
                "APIARY-ADMIN-OUT",
                "-d 10.8.0.2/32 -p tcp --dport 3552 -m owner --uid-owner 65532",
            ),
        ):
            rules = self.rules(chain)
            allowed = [rule for rule in rules if rule.endswith("-j RETURN")]
            self.assertEqual(allowed, [f"-A {chain} {exception} -j RETURN"])
            self.assertTrue(rules[-1].endswith("-j DROP"))
            self.assertIn("--dports 3552,9443,18080,18090", rules[-1])

    def test_only_the_keycloak_relay_is_on_the_allowed_bridge(self):
        stack = yaml.safe_load(EDGE.read_text())
        key = next(
            name
            for name, net in stack["networks"].items()
            if net.get("name") == "vps-keycloak-egress"
        )
        users = [
            name
            for name, service in stack["services"].items()
            if key in service.get("networks", {})
        ]
        self.assertEqual(users, ["keycloak"])
        installer = INSTALLER.read_text()
        self.assertIn("network=vps-keycloak-egress\n", installer)
        self.assertIn("bridge.name=br-kc-egress", installer)

    def test_every_docker_user_guard_is_ordered_before_dockerd(self):
        for name in (
            "ops/firewall/home-wg-forward.service",
            "ops/firewall/home-backend-tls-guard.service",
            "ops/firewall/home-swarm-host-guard.service",
            "ops/firewall/precision-swarm-host-guard.service",
            "vps/apiary-homeserver-admin-guard.service",
        ):
            unit = (ROOT / name).read_text()
            self.assertIn("\nBefore=docker.service\n", unit, name)
            self.assertIn("\nWantedBy=docker.service\n", unit, name)
            self.assertNotRegex(unit, r"(?m)^(Requires|PartOf|After)=.*docker\.service", name)


if __name__ == "__main__":
    unittest.main()
