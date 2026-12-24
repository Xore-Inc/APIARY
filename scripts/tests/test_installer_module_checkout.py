"""step_module_checkout puts a module at the commit modules/lock.json pins (#4111)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "scripts" / "install-homeserver.sh"


def git(folder: Path, *args: str) -> str:
    identity = ["-c", "user.name=test", "-c", "user.email=test@example.org"]
    done = subprocess.run(
        ["git", "-C", str(folder), *identity, *args], capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


class ModuleCheckoutTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.source = self.root / "github" / "apiary-sandbox.git"
        self.source.mkdir(parents=True)
        git(self.source, "init", "-q")
        self.commits = [self.commit("one"), self.commit("two")]
        (self.root / "stacks" / "apiary" / "modules").mkdir(parents=True)

    def commit(self, text: str) -> str:
        (self.source / "file").write_text(text)
        git(self.source, "add", "file")
        git(self.source, "commit", "-qm", text)
        return git(self.source, "rev-parse", "HEAD")

    def run_step(self, lock: dict) -> subprocess.CompletedProcess[str]:
        repo_dir = self.root / "stacks" / "apiary"
        (repo_dir / "modules" / "lock.json").write_text(json.dumps(lock))
        step = re.search(
            r"^step_module_checkout\(\) \{\n.*?^\}\n", INSTALLER.read_text(), re.M | re.S
        )
        assert step
        script = (
            'set -euo pipefail\nwith_retry() { shift 2; "$@"; }\n'
            f"{step[0]}step_module_checkout apiary-sandbox\n"
        )
        env = {
            "PATH": os.environ["PATH"],
            "REPO_DIR": str(repo_dir),
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.{self.root}/github/.insteadOf",
            "GIT_CONFIG_VALUE_0": "https://github.com/Xore-Inc/",
        }
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env)

    def test_it_follows_the_lock_in_both_directions(self) -> None:
        checkout = self.root / "stacks" / "apiary-sandbox"
        for text, commit in (("two", self.commits[1]), ("one", self.commits[0])):
            done = self.run_step({"apiary-sandbox": {"commit": commit}})
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual((checkout / "file").read_text(), text)

    def test_a_module_without_a_pin_fails(self) -> None:
        done = self.run_step({})
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("does not pin apiary-sandbox", done.stderr)


if __name__ == "__main__":
    unittest.main()
