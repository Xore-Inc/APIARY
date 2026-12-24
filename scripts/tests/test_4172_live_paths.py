"""APIARY#4172: tests never touch live paths or the live job queue.

The CI guard (scripts/live_path_guard.py) fails a test that touches one. The
workers' own refusal under CI=true is tested in the module repositories.
"""

import importlib.util
import os
import subprocess
import tempfile
import unittest
import venv
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
GUARD = ROOT / "scripts" / "live_path_guard.py"
spec = importlib.util.spec_from_file_location("live_path_guard", GUARD)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

# Never a real file: if the guard were broken, the open would still find nothing.
TARGET = "/var/lib/honeypot-sandbox/test-4172-no-such-dir/x.request"


class GuardFailsABadTest(unittest.TestCase):
    """The guard, installed into its own venv, against deliberately bad tests."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        venv.create(Path(cls.tmp.name) / "venv", symlinks=True)
        cls.python = str(Path(cls.tmp.name) / "venv" / "bin" / "python")
        cls.run_python(str(GUARD), "install").check_returncode()

    @classmethod
    def run_python(cls, *args):
        return subprocess.run(
            [cls.python, *args], capture_output=True, text=True, timeout=60, check=False
        )

    def setUp(self):
        self.run_python(str(GUARD), "install").check_returncode()

    def bad_test(self, body, *flags):
        test = Path(self.tmp.name) / "test_bad.py"
        test.write_text(
            "import os, subprocess, sys, unittest\n\n"
            "class Bad(unittest.TestCase):\n"
            "    def test_bad(self):\n"
            + "".join(f"        {line}\n" for line in body.splitlines())
            + "\nunittest.main()\n"
        )
        return self.run_python(*flags, str(test))

    def assert_caught(self, result, what=TARGET):
        self.assertNotEqual(result.returncode, 0, result.stderr)
        check = self.run_python(str(GUARD), "check")
        self.assertEqual(check.returncode, 1, check.stdout + check.stderr)
        self.assertIn(what, check.stderr)

    def test_a_write_to_a_live_path_fails_the_test(self):
        self.assert_caught(self.bad_test(f"open({TARGET!r}, 'w')"))

    def test_also_under_isolated_mode(self):
        folder = os.path.dirname(TARGET)
        self.assert_caught(self.bad_test(f"os.listdir({folder!r})", "-I"), folder)

    def test_code_that_swallows_the_error_still_fails(self):
        self.assert_caught(
            self.bad_test(f"try:\n    open({TARGET!r}, 'w')\nexcept BaseException:\n    pass")
        )

    def test_a_child_whose_status_nobody_reads_still_fails_the_job(self):
        child = f"open({TARGET!r}, 'w')"
        self.bad_test(f"subprocess.run([sys.executable, '-c', {child!r}], check=False)")
        self.assertEqual(self.run_python(str(GUARD), "check").returncode, 1)

    def test_joining_the_live_queue_network_is_a_touch(self):
        self.assert_caught(
            self.bad_test("subprocess.run(['docker', 'run', '--network', 'apiary-es', 'x'])"),
            "--network apiary-es",
        )

    def test_looking_at_a_live_path_fails_whether_or_not_it_exists(self):
        # TARGET exists on no machine: exists() and friends only call stat,
        # which raises no audit event. The guard must not depend on the disk.
        calls = (
            "os.path.exists(P)",
            "os.path.isdir(P)",
            "os.path.isfile(P)",
            "os.path.islink(P)",
            "os.access(P, os.R_OK)",
            "__import__('pathlib').Path(P).is_dir()",
            "__import__('pathlib').Path(P).is_file()",
            "__import__('pathlib').Path(P).exists()",
            "os.stat(path=P)",
        )
        for call in calls:
            with self.subTest(call):
                self.setUp()
                body = f"P = {TARGET!r}\ntry:\n    {call}\nexcept OSError:\n    pass"
                self.assert_caught(self.bad_test(body))

    def test_an_installed_helper_is_live_too(self):
        # Present on the stack's hosts only: a test that looks for it behaves
        # differently there.
        for path in (
            "/usr/local/libexec/honeypot-sandbox/test-4172-none.py",
            "/opt/honeypot-ghidra/test-4172-none.py",
            "/etc/default/honeypot-test-4172-none",
        ):
            with self.subTest(path):
                self.setUp()
                self.assert_caught(self.bad_test(f"os.path.isfile({path!r})"), path)

    def test_the_wrapped_calls_still_do_their_work(self):
        result = self.bad_test(
            "import shutil, tempfile\n"
            "assert shutil.rmtree.avoids_symlink_attacks\n"
            "assert os.stat in os.supports_dir_fd and os.stat in os.supports_follow_symlinks\n"
            "with tempfile.TemporaryDirectory() as d:\n"
            "    os.mkdir(os.path.join(d, 'a'))\n"
            "    open(os.path.join(d, 'a', 'x'), 'w').close()\n"
            "    shutil.copytree(os.path.join(d, 'a'), os.path.join(d, 'b'))\n"
            "    self.assertTrue(os.path.isfile(os.path.join(d, 'b', 'x')))\n"
            "    shutil.rmtree(os.path.join(d, 'b'))\n"
            "    self.assertFalse(os.path.exists(os.path.join(d, 'b')))"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.run_python(str(GUARD), "check").returncode, 0)

    def test_report_only_lets_the_test_pass_and_warns_at_the_end(self):
        self.run_python(str(GUARD), "install", "--report-only").check_returncode()
        result = self.bad_test(f"os.path.isfile({TARGET!r})")
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = Path(self.tmp.name) / "summary.md"
        summary.write_text("")
        check = subprocess.run(
            [self.python, str(GUARD), "check"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env={**os.environ, "GITHUB_STEP_SUMMARY": str(summary)},
        )
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertIn("::warning title=Live path guard (report only)::1 live path", check.stdout)
        self.assertIn(f"os.stat {TARGET}", summary.read_text())

    def test_a_hermetic_test_passes(self):
        result = self.bad_test(
            "import tempfile\nwith tempfile.TemporaryDirectory() as d:\n"
            "    open(os.path.join(d, 'x'), 'w').close()"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.run_python(str(GUARD), "check").returncode, 0)


class QualityJobs(unittest.TestCase):
    def test_every_job_with_python_installs_the_guard_and_checks_at_its_end(self):
        jobs = yaml.safe_load((ROOT / ".github/workflows/quality.yml").read_text())["jobs"]
        with_python = {
            name: job["steps"]
            for name, job in jobs.items()
            if any(s.get("name", "").startswith("Install Python") for s in job.get("steps", []))
        }
        self.assertGreaterEqual(len(with_python), 6)
        for name, steps in with_python.items():
            with self.subTest(name):
                setup = next(s for s in steps if s.get("name", "").startswith("Install Python"))
                # Report only until every runner kind has run clean (#4172).
                self.assertIn("live_path_guard.py install --report-only", setup["run"])
                self.assertEqual(steps[-1]["run"], "python scripts/live_path_guard.py check")


class LivePathPattern(unittest.TestCase):
    """The workers that carry this pattern, and their tests, live in the module repositories."""

    def test_the_pattern(self):
        for path in (
            "/etc/honeypot-github.env",
            "/var/lib/honeypot-sandbox",
            "/windows-sandbox-requests",
            "/var/lib/honeypot-windows-sandbox",
            "/var/lib/honeypot-ghosts-sandbox",
        ):
            self.assertTrue(guard.is_live(path), path)
        for path in ("/tmp/x", "/var/lib/github-runner-data/_work/r", "/etc/apiary-ci/d.json"):
            self.assertFalse(guard.is_live(path), path)


if __name__ == "__main__":
    unittest.main()
