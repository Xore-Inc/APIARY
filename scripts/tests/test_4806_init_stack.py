"""#4806 (#3587 phase D step 3): the init stack does what honeypot-init does."""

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
JOBS = (
    "persona-log-init",
    "elasticsearch-setup",
    "honeypot-kibana-setup",
    "arkime-init",
    "snare-clone",
)
COMPOSE_SERVICES = (
    "persona-apply",
    "log-init",
    "elasticsearch-setup",
    "honeypot-kibana-setup",
    "arkime-init",
    "snare-clone",
    "init-complete",
    "geoipupdate",
    "threat-cidrs-refresh",
)
COPIES = {
    "elasticsearch-setup.sh": COMPOSE / "analysis/elasticsearch-setup.sh",
    "honeypot-kibana-setup.sh": COMPOSE / "analysis/honeypot-kibana-setup.sh",
    "config.ini": COMPOSE / "arkime/config.ini",
    "composable-templates.js": COMPOSE / "arkime/composable-templates.js",
}
# The Compose comment that only explains Compose's `$$` escape.
DOLLAR_COMMENT = (
    "  # A doubled dollar sign is compose's escape for a literal one; a bare\n"
    "  # reference would be interpolated by compose instead, warning that the\n"
    "  # variable is not set (this is a shell counter, not an .env one) --\n"
    "  # including here in the comment, which is interpolated too.\n"
)


def arkime_from_compose(text: str) -> str:
    """The Compose arkime-init command as the shell runs it, password from a secret."""
    text = text.replace(DOLLAR_COMMENT, "").replace("$$", "$")
    return text.replace(
        '"${ARKIME_ADMIN_PASSWORD:-change-me-arkime}"',
        '"${ARKIME_ADMIN_PASSWORD:?ARKIME_ADMIN_PASSWORD is required}"',
    )


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class InitStackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = yaml.safe_load((STACK / "stack.yml").read_text())
        self.compose = yaml.safe_load((COMPOSE / "compose.yml").read_text())
        self.cs = self.compose["services"]

    def test_config_copies_match_compose(self) -> None:
        for name, source in COPIES.items():
            self.assertEqual(
                (STACK / "configs" / name).read_bytes(),
                source.read_bytes(),
                f"{name}: bump its init_*_vN config and copy it again",
            )

    def test_inline_commands_match_compose(self) -> None:
        self.assertEqual(
            (STACK / "configs/log-init.sh").read_text(), self.cs["log-init"]["command"][2]
        )
        compose_arkime = self.cs["arkime-init"]["command"][2]
        self.assertIn(DOLLAR_COMMENT, compose_arkime)
        self.assertEqual(
            (STACK / "configs/arkime-init.cmd").read_text(), arkime_from_compose(compose_arkime)
        )
        self.assertEqual(
            self.stack["services"]["snare-clone"]["command"], self.cs["snare-clone"]["command"]
        )

    def test_persona_apply_gates_log_init(self) -> None:
        # An invalid persona manifest must keep log-init.done from being written.
        cmd = self.stack["services"]["persona-log-init"]["command"][2]
        self.assertTrue(cmd.startswith(" ".join(self.cs["persona-apply"]["command"]) + " && "))
        self.assertIn(" && exec sh /usr/local/bin/log-init.sh", cmd)

    def test_jobs_are_jobs_with_markers_where_compose_had_them(self) -> None:
        for name, svc in self.stack["services"].items():
            mode = svc["deploy"]["mode"]
            self.assertEqual(mode == "replicated-job", name in JOBS, name)
        for name in ("persona-log-init", "elasticsearch-setup", "arkime-init", "snare-clone"):
            targets = [v["target"] for v in self.stack["services"][name]["volumes"]]
            self.assertIn("/markers", targets, name)

    def test_compose_services_are_legacy(self) -> None:
        self.assertEqual(sorted(self.cs), sorted(COMPOSE_SERVICES))
        for name in COMPOSE_SERVICES:
            self.assertEqual(self.cs[name].get("profiles"), ["legacy"], name)

    def test_credentials_only_as_secrets(self) -> None:
        names = (
            "ES_USERNAME",
            "ES_PASSWORD",
            "ES_HOME_NET",
            "PUBLIC_IP",
            "KIBANA_USERNAME",
            "KIBANA_PASSWORD",
            "ARKIME_ADMIN_PASSWORD",
            "ARKIME__elasticsearchBasicAuth",
            "ARKIME__passwordSecret",
            "GEOIPUPDATE_ACCOUNT_ID",
            "GEOIPUPDATE_LICENSE_KEY",
        )
        for svc_name, svc in self.stack["services"].items():
            env = svc.get("environment") or {}
            for name in names:
                self.assertNotIn(name, env, svc_name)
        for secret in self.stack["secrets"].values():
            self.assertIs(secret["external"], True)
        self.assertEqual(
            self.stack["secrets"]["arkime_password_secret"]["name"], "arkime_password_secret_v1"
        )

    def test_secret_files_readable_by_the_image_user(self) -> None:
        uids = {"elasticsearch-setup": "1000", "honeypot-kibana-setup": "100"}
        for name, uid in uids.items():
            for secret in self.stack["services"][name]["secrets"]:
                self.assertEqual(secret["uid"], uid, (name, secret["source"]))

    def test_volumes_are_reused_not_created(self) -> None:
        for name, vol in self.stack["volumes"].items():
            self.assertIs(vol["external"], True, name)
            self.assertEqual(vol["name"], name)


if __name__ == "__main__":
    unittest.main()
