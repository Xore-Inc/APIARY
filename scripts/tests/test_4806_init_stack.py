"""#4806 (#3587 phase D step 3): the init stack runs honeypot-init's two updaters.

The bootstrap one-shots stay Compose while swarm jobs loop on this cluster (#4910).
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover
    HAVE_YAML = False

ROOT = Path(__file__).resolve().parents[2]
STACK = ROOT / "swarm/stacks/init"
COMPOSE = ROOT / "arcane/home/honeypot-init"
INSTALLER = ROOT / "scripts/install-homeserver.sh"
UPDATERS = ("geoipupdate", "threat-cidrs-refresh")
ONE_SHOTS = (
    "persona-apply",
    "log-init",
    "elasticsearch-setup",
    "honeypot-kibana-setup",
    "arkime-init",
    "snare-clone",
    "init-complete",
)


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class InitStackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = yaml.safe_load((STACK / "stack.yml").read_text())
        self.compose = yaml.safe_load((COMPOSE / "compose.yml").read_text())
        self.cs = self.compose["services"]

    def test_stack_runs_only_the_updaters(self) -> None:
        self.assertEqual(sorted(self.stack["services"]), sorted(UPDATERS))
        self.assertFalse((STACK / "configs").exists())

    def test_no_swarm_jobs_anywhere(self) -> None:
        # #4910: replicated-job services re-run forever on this cluster.
        for stack_file in sorted((ROOT / "swarm/stacks").glob("*/stack.yml")):
            doc = yaml.safe_load(stack_file.read_text()) or {}
            for name, svc in (doc.get("services") or {}).items():
                mode = ((svc or {}).get("deploy") or {}).get("mode", "replicated")
                self.assertNotIn(mode, ("replicated-job", "global-job"), f"{stack_file}: {name}")

    def test_one_shots_are_default_compose_services(self) -> None:
        self.assertEqual(sorted(self.cs), sorted(ONE_SHOTS + UPDATERS))
        for name in ONE_SHOTS:
            self.assertNotIn("profiles", self.cs[name], name)
        for name in UPDATERS:
            self.assertEqual(self.cs[name].get("profiles"), ["legacy"], name)

    def test_updaters_match_compose(self) -> None:
        # Compose builds ./geoipupdate; the stack runs CI's build of it.
        geo = self.stack["services"]["geoipupdate"]
        self.assertEqual(self.cs["geoipupdate"]["build"], "./geoipupdate")
        self.assertTrue(geo["image"].startswith("ghcr.io/xore-inc/honeypot-geoipupdate@sha256:"))
        threat = self.stack["services"]["threat-cidrs-refresh"]
        self.assertEqual(threat["image"], self.cs["threat-cidrs-refresh"]["image"])
        compose_cmd = self.cs["threat-cidrs-refresh"]["command"]
        for cmd in (" ".join(threat["command"]), compose_cmd):
            self.assertIn("bash /geoip/refresh-threat-cidrs.sh", cmd)

    def test_credentials_only_as_secrets(self) -> None:
        env = self.stack["services"]["geoipupdate"]["environment"]
        self.assertNotIn("GEOIPUPDATE_ACCOUNT_ID", env)
        self.assertNotIn("GEOIPUPDATE_LICENSE_KEY", env)
        self.assertEqual(env["GEOIPUPDATE_ACCOUNT_ID_FILE"], "/run/secrets/maxmind_account_id")
        self.assertEqual(env["GEOIPUPDATE_LICENSE_KEY_FILE"], "/run/secrets/maxmind_license_key")
        for secret in self.stack["secrets"].values():
            self.assertIs(secret["external"], True)


class InstallerTest(unittest.TestCase):
    def setUp(self) -> None:
        text = INSTALLER.read_text()
        start = text.index("step_start_init() {")
        self.body = text[start : text.index("\n}\n", start)]

    def test_one_shots_always_start(self) -> None:
        # No early return when the init stack exists: the bootstrap still runs.
        self.assertNotIn("return 0\n  fi\n  # #1255", self.body)
        self.assertIn("docker compose -f compose.yml config --services", self.body)
        self.assertIn('docker compose -f compose.yml up -d "${services[@]}"', self.body)

    def test_legacy_updaters_only_without_the_stack(self) -> None:
        self.assertIn("docker service inspect init_threat-cidrs-refresh", self.body)
        added = re.findall(r"services\+=\(([^)]*)\)", self.body)
        self.assertEqual(added, ["threat-cidrs-refresh geoipupdate", "threat-cidrs-refresh"])
        self.assertRegex(self.body, r"if \(\(init_stack\)\); then\n\s+echo")


if __name__ == "__main__":
    unittest.main()
