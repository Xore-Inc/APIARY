"""#4806 (#3587 phase D step 3): the init stack runs honeypot-init's two updaters.

The bootstrap one-shots stay Compose while swarm jobs loop on this cluster (#4910).
"""

from __future__ import annotations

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
        self.assertEqual(sorted(self.cs), sorted(ONE_SHOTS))
        for name in ONE_SHOTS:
            self.assertNotIn("profiles", self.cs[name], name)

    def test_geoipupdate_runs_as_the_folder_owner(self) -> None:
        svc = self.stack["services"]["geoipupdate"]
        self.assertEqual(svc["user"], "980:977")
        self.assertNotIn("cap_add", svc)
        for secret in svc["secrets"]:
            self.assertEqual((secret["uid"], secret["gid"]), ("980", "977"))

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
        self.assertLess(
            self.body.index("docker compose -f compose.yml up -d"), self.body.index("return 0")
        )


if __name__ == "__main__":
    unittest.main()
