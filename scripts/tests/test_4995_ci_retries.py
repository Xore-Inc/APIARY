"""#4995: registry retries, and which workflow runs may cancel each other."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
RETRY = ROOT / "scripts" / "ci-retry.sh"
LOGIN = ROOT / "scripts" / "registry-login.sh"


def load(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


class RetryScripts(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.log = self.dir / "calls"
        # A docker that fails FAILURES times, then works; it records what it
        # was given, including the password it read from stdin.
        docker = self.dir / "docker"
        docker.write_text(
            "#!/bin/sh\n"
            'stdin=""; [ "$1" = login ] && stdin=$(cat)\n'
            f'echo "$* stdin=$stdin" >>"{self.log}"\n'
            f'[ "$(wc -l <"{self.log}")" -gt "$FAILURES" ] || exit 7\n',
            encoding="utf-8",
        )
        docker.chmod(0o755)

    def run_script(self, *cmd: str, failures: int = 0, **env: str):
        return subprocess.run(
            [str(c) for c in cmd],
            capture_output=True,
            text=True,
            env={
                "PATH": f"{self.dir}:{os.environ['PATH']}",
                "FAILURES": str(failures),
                "REGISTRY_RETRY_DELAY": "0",
                **env,
            },
        )

    def calls(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def test_a_flaky_command_succeeds_and_says_it_was_retried(self) -> None:
        out = self.run_script(RETRY, "--delay", "0", "--", "docker", "pull", "x", failures=2)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(len(self.calls()), 3)
        self.assertEqual(out.stderr.count("::warning::"), 2)

    def test_a_permanent_failure_keeps_its_exit_status(self) -> None:
        out = self.run_script(
            RETRY, "--attempts", "3", "--delay", "0", "--", "docker", "pull", "x", failures=99
        )
        self.assertEqual(out.returncode, 7)
        self.assertEqual(len(self.calls()), 3)
        self.assertIn("::error::", out.stderr)

    def test_usage_errors_are_not_retried(self) -> None:
        for args in ([], ["--"], ["docker"], ["--attempts", "0", "--", "docker"]):
            with self.subTest(args=args):
                self.assertEqual(self.run_script(RETRY, *args).returncode, 2)
        self.assertEqual(self.calls(), [])

    def test_every_login_try_gets_the_password_on_stdin(self) -> None:
        out = self.run_script(
            LOGIN, "login", "ghcr.io", failures=1, REGISTRY_USER="u", REGISTRY_PASSWORD="p w$1"
        )
        self.assertEqual(out.returncode, 0, out.stderr)
        want = "login --username u --password-stdin ghcr.io stdin=p w$1"
        self.assertEqual(self.calls(), [want, want])
        self.assertNotIn("p w$1", out.stdout + out.stderr)

    def test_login_without_credentials_fails(self) -> None:
        self.assertNotEqual(self.run_script(LOGIN, "login", "ghcr.io").returncode, 0)
        self.assertEqual(self.calls(), [])

    def test_logout_covers_every_registry_even_after_an_error(self) -> None:
        out = self.run_script(LOGIN, "logout", "docker.io", "ghcr.io", failures=99)
        self.assertEqual(out.returncode, 0)
        self.assertEqual(len(self.calls()), 2)


class WorkflowLayout(unittest.TestCase):
    def test_the_main_green_gate_never_cancels_itself(self) -> None:
        """One event per label arrives when a PR is opened. If those runs
        cancel each other, a cancelled suite can be the newest one and the PR
        stays BLOCKED with every check green."""
        self.assertNotIn("concurrency", load("main-green.yml"))

    def test_only_a_pull_request_run_can_be_cancelled(self) -> None:
        for name in ("containers.yml", "security.yml", "image-security-scan.yml"):
            with self.subTest(workflow=name):
                group = load(name)["concurrency"]
                self.assertEqual(
                    group["cancel-in-progress"], "${{ github.event_name == 'pull_request' }}"
                )
                # A run id is unique, so two commits on main never share a group.
                self.assertRegex(
                    group["group"],
                    r"-\$\{\{ github\.event_name == 'pull_request' && "
                    r"github\.event\.pull_request\.number \|\| github\.run_id \}\}$",
                )

    def test_groups_are_not_shared_between_workflows(self) -> None:
        groups = [
            load(n)["concurrency"]["group"]
            for n in ("quality.yml", "containers.yml", "security.yml", "image-security-scan.yml")
        ]
        self.assertEqual(len(set(groups)), len(groups))

    def test_no_workflow_logs_in_without_a_retry(self) -> None:
        for path in WORKFLOWS.glob("*.yml"):
            # Any change to this one rebuilds every base image, Zeek included
            # (two hours). Switch it over with its next real change.
            if path.name == "base-images.yml":
                continue
            self.assertNotIn("uses: docker/login-action@", path.read_text(encoding="utf-8"), path)

    def test_a_build_job_that_logs_in_also_logs_out(self) -> None:
        steps = load("containers.yml")["jobs"]["build"]["steps"]
        runs = [s.get("run", "") for s in steps]
        self.assertTrue(any("registry-login.sh login ghcr.io" in r for r in runs))
        last = steps[-1]
        self.assertIn("registry-login.sh logout docker.io ghcr.io", last["run"])
        self.assertIn("always()", last["if"])

    def test_both_build_tries_get_the_same_inputs(self) -> None:
        steps = load("containers.yml")["jobs"]["build"]["steps"]
        first, second = (
            s for s in steps if s.get("uses", "").startswith("docker/build-push-action@")
        )
        self.assertEqual(first["with"], second["with"])
        self.assertEqual(first["uses"], second["uses"])
        self.assertIs(first["continue-on-error"], True)
        self.assertNotIn("continue-on-error", second)
        self.assertEqual(second["if"], "steps.build_try.outcome == 'failure'")


if __name__ == "__main__":
    unittest.main()
