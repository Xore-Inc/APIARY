"""#4424: the swarm backend stack keeps the identity boundary, and the manual
health gate signs with the diagnostics identity instead of the BFF token.

No Docker and no network: the stack file is parsed, and verify-stack.py's
minter and docker calls are replaced by fakes.
"""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover - CI installs PyYAML
    HAVE_YAML = False


def load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class SwarmBackendStackIdentities(unittest.TestCase):
    def setUp(self):
        self.stack = yaml.safe_load((ROOT / "swarm/stacks/backend-api/stack.yml").read_text())

    def test_both_services_enforce_strict_identities_with_their_own_audience(self):
        audiences = set()
        for name in ("api", "mounted"):
            env = self.stack["services"][name]["environment"]
            self.assertEqual(env["ACTOR_ASSERTION_MODE"], "enforce", name)
            self.assertEqual(env["IDENTITY_MODE"], "strict", name)
            self.assertEqual(
                env["SERVICE_IDENTITIES_FILE"], "/etc/apiary/backend-identities/registry", name
            )
            self.assertEqual(
                env["IDENTITY_DENYLIST_FILE"], "/etc/apiary/backend-identities/denylist", name
            )
            self.assertRegex(env["IDENTITY_AUDIENCE"], r"^[A-Za-z0-9._:-]{1,64}$", name)
            self.assertNotEqual(env["IDENTITY_AUDIENCE"], "apiary-backend", name)
            audiences.add(env["IDENTITY_AUDIENCE"])
            for retired in (
                "EXPORT_TOKEN",
                "EXPORT_TOKEN_FILE",
                "DIAGNOSTICS_TOKEN",
                "DIAGNOSTICS_TOKEN_FILE",
            ):
                self.assertNotIn(retired, env, f"{name}: {retired}")
        self.assertEqual(len(audiences), 2, "each instance needs its own audience")

    def test_the_identity_files_are_mounted_read_only_and_no_private_key_is(self):
        for name in ("api", "mounted"):
            mounts = [
                v
                for v in self.stack["services"][name]["volumes"]
                if isinstance(v, dict) and v.get("type") == "bind"
            ]
            identity = [v for v in mounts if v["target"] == "/etc/apiary/backend-identities"]
            self.assertEqual(len(identity), 1, name)
            self.assertEqual(identity[0]["source"], "/etc/apiary/backend-identities", name)
            self.assertIs(identity[0].get("read_only"), True, name)
            for v in mounts:
                self.assertNotIn(
                    "service-identities", v["source"], f"{name}: a private key directory is mounted"
                )

    def test_one_replica_per_service_while_replay_is_per_process(self):
        # A second replica shares the audience; the README says a shared
        # replay store comes first.
        self.assertEqual(self.stack["x-deploy-common"]["replicas"], 1)


class VerifyStackSignsWithTheDiagnosticsIdentity(unittest.TestCase):
    def setUp(self):
        self.mod = load("verify_stack_4424", "analysis/verify-stack.py")
        self.source = (ROOT / "analysis/verify-stack.py").read_text()

    def test_the_bff_token_is_gone(self):
        for name in ("DASHBOARD_SERVICE_TOKEN", "SERVICE_TOKEN", "X-Service-Token", "--token"):
            self.assertNotIn(name, self.source, name)

    def test_the_exec_path_asks_listen_addr_and_carries_the_assertion_on_stdin(self):
        argv = self.mod.exec_curl_command("hp-apiary-backend")
        script = argv[-1]
        self.assertIn("${LISTEN_ADDR%:*}", script)
        self.assertNotIn("127.0.0.1:${LISTEN_ADDR", script)
        with mock.patch.object(self.mod.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess(
                argv, 0, stdout='{"sensors": []}\n200', stderr=""
            )
            self.mod.get_via_exec("hp-apiary-backend", "h.c.s")
        sent = run.call_args.kwargs["input"]
        self.assertEqual(sent, 'header = "X-Service-Assertion: h.c.s"\n')
        self.assertNotIn("h.c.s", " ".join(run.call_args.args[0]))

    def test_mint_calls_the_minter_for_source_health_at_the_audience(self):
        with tempfile.TemporaryDirectory() as tmp:
            minter = Path(tmp) / "mint.sh"
            record = Path(tmp) / "argv"
            minter.write_text(
                textwrap.dedent(f"""\
                #!/bin/sh
                printf '%s\\n' "$@" > {record}
                echo header.claims.signature
                """)
            )
            minter.chmod(minter.stat().st_mode | stat.S_IXUSR)
            self.assertEqual(
                self.mod.mint(str(minter), "apiary-backend:api"), "header.claims.signature"
            )
            self.assertEqual(
                record.read_text().split(),
                ["diagnostics", "GET", "/api/v1/source-health", "--aud", "apiary-backend:api"],
            )
            with self.assertRaises(ValueError):
                self.mod.mint(str(minter), "bad audience")

    def test_a_backend_url_needs_an_audience(self):
        with (
            mock.patch.object(
                sys, "argv", ["verify-stack.py", "--backend-url", "http://backend-api:8081"]
            ),
            mock.patch.object(self.mod, "mint") as mint,
            mock.patch("sys.stdout"),
        ):
            self.assertEqual(self.mod.main(), 2)
        mint.assert_not_called()

    def test_a_backend_url_must_be_http(self):
        with self.assertRaises(ValueError):
            self.mod.get("file:///etc/passwd", "h.c.s")

    def test_the_audience_comes_from_the_container(self):
        with mock.patch.object(self.mod.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess(
                [], 0, stdout="apiary-backend:api\n", stderr=""
            )
            self.assertEqual(self.mod.container_audience("hp-apiary-backend"), "apiary-backend:api")
            run.return_value = subprocess.CompletedProcess([], 0, stdout="\n", stderr="")
            self.assertEqual(self.mod.container_audience("hp-apiary-backend"), "apiary-backend")


class TheMinterHonoursTheAudience(unittest.TestCase):
    def test_mint_service_assertion_puts_the_audience_in_the_claims(self):
        if subprocess.run(["sh", "-c", "command -v openssl"], capture_output=True).returncode != 0:
            self.skipTest("openssl not installed")
        script = ROOT / "scripts/service-identity/mint-service-assertion.sh"
        with tempfile.TemporaryDirectory() as tmp:
            kid = "diagnostics-20261206-abcdef"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ed25519", "-out", f"{tmp}/{kid}.key"],
                check=True,
                capture_output=True,
            )
            Path(f"{tmp}/diagnostics.kid").write_text(kid + "\n")
            env = {**os.environ, "SERVICE_IDENTITY_DIR": tmp}
            out = subprocess.run(
                [
                    "bash",
                    str(script),
                    "diagnostics",
                    "GET",
                    "/api/v1/source-health",
                    "--aud",
                    "apiary-backend:api",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            ).stdout.strip()
            import base64

            body = out.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
            self.assertEqual(claims["aud"], "apiary-backend:api")
            bad = subprocess.run(
                [
                    "bash",
                    str(script),
                    "diagnostics",
                    "GET",
                    "/api/v1/source-health",
                    "--aud",
                    "x y",
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(bad.returncode, 0)


if __name__ == "__main__":
    unittest.main()
