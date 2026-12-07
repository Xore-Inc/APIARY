"""#3887: the stopped Compose Kibana and Elasticsearch rollback copies.

The Kibana copy used to default its saved-objects encryption key to a value
that is public in this repo, and neither copy had security while the data
volume they would mount belongs to the secured cluster (#3981). The copies are
kept stopped as the rollback, so what is pinned here is that they cannot start
that way: the placeholder is gone everywhere, and the entrypoint wrapper in the
compose file refuses (exit 78) unless a real key, a credential and security are
present or the break-glass value was set on purpose. The wrapper is run for
real, with the final `exec` replaced by an echo.
"""

from __future__ import annotations

import os
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "arcane/home/honeypot-elk/compose.yml"
PLACEHOLDER = "CHANGE_ME_32_CHAR_MINIMUM_KEY_1234"
BREAK_GLASS = "expose-without-security"

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover - CI installs PyYAML
    HAVE_YAML = False


def wrapper(service: str) -> str:
    spec = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"][service]
    entrypoint = spec["entrypoint"]
    assert entrypoint[:2] == ["/bin/bash", "-c"], entrypoint
    # Compose turns `$$` into `$` before the shell sees the script.
    return entrypoint[2].replace("$$", "$")


def run(service: str, env: dict[str, str]) -> subprocess.CompletedProcess:
    script = wrapper(service)
    # The wrapper ends in `exec <real server>`; show what it would have run.
    script = re.sub(r"^exec (.*)$", r'echo "WOULD EXEC: \1"', script, flags=re.M)
    base = {"PATH": os.environ["PATH"]}
    return subprocess.run(
        ["/bin/bash", "-c", script], env={**base, **env}, capture_output=True, text=True
    )


class NoPlaceholderTest(unittest.TestCase):
    def test_the_public_key_is_in_no_tracked_default(self) -> None:
        offenders = []
        for path in [
            COMPOSE,
            ROOT / ".env.example",
            ROOT / "arcane/home/honeypot-elk/.env.example",
        ]:
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if PLACEHOLDER in line and not line.lstrip().startswith("#"):
                    offenders.append(f"{path.relative_to(ROOT)}:{number}")
        self.assertEqual(offenders, [])

    def test_the_example_key_lines_are_empty(self) -> None:
        for rel in (".env.example", "arcane/home/honeypot-elk/.env.example"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertRegex(text, r"(?m)^KIBANA_ENCRYPTION_KEY=$", rel)


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class KibanaGuardTest(unittest.TestCase):
    KEY = "k" * 40
    GOOD = {
        "XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY": KEY,
        "ELASTICSEARCH_SERVICEACCOUNTTOKEN": "AAEAAWVsYXN0aWM",
    }

    def test_compose_interpolates_no_default_key(self) -> None:
        env = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]["kibana"][
            "environment"
        ]
        self.assertIn("XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY=${KIBANA_ENCRYPTION_KEY:-}", env)

    def test_an_unset_key_refuses(self) -> None:
        result = run("kibana", {"ELASTICSEARCH_SERVICEACCOUNTTOKEN": "t"})
        self.assertEqual(result.returncode, 78)
        self.assertIn("REFUSING TO START", result.stderr)
        self.assertNotIn("WOULD EXEC", result.stdout)

    def test_the_old_placeholder_refuses(self) -> None:
        result = run(
            "kibana", {**self.GOOD, "XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY": PLACEHOLDER}
        )
        self.assertEqual(result.returncode, 78)

    def test_a_short_key_refuses(self) -> None:
        result = run("kibana", {**self.GOOD, "XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY": "k" * 31})
        self.assertEqual(result.returncode, 78)

    def test_no_credential_for_the_secured_cluster_refuses(self) -> None:
        result = run("kibana", {"XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY": self.KEY})
        self.assertEqual(result.returncode, 78)
        self.assertIn("service-account token", result.stderr)

    def test_a_real_key_and_a_token_start(self) -> None:
        result = run("kibana", self.GOOD)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("WOULD EXEC: /bin/tini -- /usr/local/bin/kibana-docker", result.stdout)

    def test_break_glass_waives_the_token_but_never_the_key(self) -> None:
        env = {
            "XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY": self.KEY,
            "APIARY_LEGACY_ALLOW_INSECURE": BREAK_GLASS,
        }
        self.assertEqual(run("kibana", env).returncode, 0)
        self.assertEqual(
            run("kibana", {"APIARY_LEGACY_ALLOW_INSECURE": BREAK_GLASS}).returncode, 78
        )
        self.assertEqual(
            run("kibana", {**env, "APIARY_LEGACY_ALLOW_INSECURE": "yes"}).returncode, 78
        )


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class ElasticsearchGuardTest(unittest.TestCase):
    def test_security_off_refuses(self) -> None:
        result = run("elasticsearch", {"xpack.security.enabled": "false"})
        self.assertEqual(result.returncode, 78)
        self.assertIn("REFUSING TO START", result.stderr)
        self.assertNotIn("WOULD EXEC", result.stdout)

    def test_no_setting_at_all_refuses(self) -> None:
        self.assertEqual(run("elasticsearch", {}).returncode, 78)

    def test_security_on_starts(self) -> None:
        result = run("elasticsearch", {"xpack.security.enabled": "true"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("docker-entrypoint.sh eswrapper", result.stdout)

    def test_break_glass_starts_it_but_only_with_the_exact_value(self) -> None:
        env = {"xpack.security.enabled": "false"}
        self.assertEqual(
            run("elasticsearch", {**env, "APIARY_LEGACY_ALLOW_INSECURE": BREAK_GLASS}).returncode, 0
        )
        self.assertEqual(
            run("elasticsearch", {**env, "APIARY_LEGACY_ALLOW_INSECURE": "true"}).returncode, 78
        )

    def test_both_copies_stay_legacy_only_and_pass_the_break_glass_through(self) -> None:
        services = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]
        for name in ("elasticsearch", "kibana"):
            self.assertEqual(services[name]["profiles"], ["legacy"], name)
            self.assertIn(
                "APIARY_LEGACY_ALLOW_INSECURE=${LEGACY_ROLLBACK_ALLOW_INSECURE:-}",
                services[name]["environment"],
                name,
            )


if __name__ == "__main__":
    unittest.main()
