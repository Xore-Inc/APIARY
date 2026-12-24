"""install-homeserver.sh's module checkout stops when the commit isn't the pinned one."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / "scripts/install-homeserver.sh").read_text(encoding="utf-8")


def function(name: str) -> str:
    return re.search(rf"^{name}\(\) \{{.*?^\}}\n", SOURCE, re.M | re.S)[0]


# As run_step calls it: in a condition, where `set -e` does nothing.
SCRIPT = f"""set -euo pipefail
with_retry() {{ shift 2; "$@"; }}
{function("module_checkout_at")}
{function("step_module_checkout")}
if step_module_checkout apiary-analysis "${{FOLDER:-}}"; then echo STEP-OK; else echo STEP-FAILED; fi
"""


class ModuleCheckoutTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.origin = self.tmp / "org/apiary-analysis.git"
        self.origin.mkdir(parents=True)
        self.git("init", "-q", "-b", "main")
        self.pinned = self.commit("pinned")
        self.newer = self.commit("newer")
        self.dir = self.tmp / "stacks/apiary-analysis"
        (self.tmp / "stacks/apiary/modules").mkdir(parents=True)

    def git(self, *args: str) -> str:
        who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        return subprocess.check_output(
            ["git", *who, "-C", str(self.origin), *args], text=True
        ).strip()

    def commit(self, text: str) -> str:
        (self.origin / "install.sh").write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", text)
        return self.git("rev-parse", "HEAD")

    def step(self, pin: str, folder: str = "") -> tuple[bool, str]:
        lock = {"apiary-analysis": {"commit": pin}}
        (self.tmp / "stacks/apiary/modules/lock.json").write_text(json.dumps(lock))
        run = subprocess.run(
            ["bash", "-c", SCRIPT],
            env={
                "PATH": "/usr/bin:/bin",
                "HOME": str(self.tmp),
                "REPO_DIR": str(self.tmp / "stacks/apiary"),
                "MODULE_ORG": str(self.tmp / "org"),
                "FOLDER": folder,
            },
            capture_output=True,
            text=True,
            check=True,
        )
        left = [p.name for p in (self.tmp / "stacks").glob("*.new.*")]
        self.assertEqual(left, [], "a half-made checkout was left behind")
        return "STEP-OK" in run.stdout, run.stdout + run.stderr

    def content(self) -> str:
        return (self.dir / "install.sh").read_text()

    def test_the_pinned_commit_and_not_a_newer_one(self) -> None:
        ok, out = self.step(self.pinned)
        self.assertTrue(ok, out)
        self.assertEqual(self.content(), "pinned")
        self.assertEqual(self.dir.stat().st_mode & 0o777, 0o755)
        ok, out = self.step(self.newer)
        self.assertTrue(ok, out)
        self.assertEqual(self.content(), "newer")

    def test_changed_files_hooks_and_settings_do_not_survive(self) -> None:
        self.assertTrue(self.step(self.pinned)[0])
        ran = self.tmp / "ran"
        hook = self.dir / ".git/hooks/post-checkout"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text(f"#!/bin/sh\ntouch {ran}\n")
        hook.chmod(0o755)
        with (self.dir / ".git/config").open("a") as config:
            config.write(f'[core]\n\tfsmonitor = "touch {ran}; false"\n')
        (self.dir / "install.sh").write_text("changed on the host")
        (self.dir / "extra.sh").write_text("not in the commit")
        ok, out = self.step(self.pinned)
        self.assertTrue(ok, out)
        self.assertEqual(self.content(), "pinned")
        self.assertFalse((self.dir / "extra.sh").exists())
        self.assertFalse(ran.exists(), "something from the old checkout ran")
        kept = self.dir.with_name("apiary-analysis.previous") / "install.sh"
        self.assertEqual(kept.read_text(), "changed on the host")

    def test_anything_but_a_full_commit_stops_the_step(self) -> None:
        ran = self.tmp / "ran"
        for pin in (
            "main",
            self.pinned[:12],
            f"--upload-pack=touch {ran};",
            f"{self.pinned}\nmain",
            "",
        ):
            with self.subTest(pin=pin):
                self.assertFalse(self.step(pin)[0])
                self.assertFalse(self.dir.exists())
        self.assertFalse(ran.exists())

    def test_a_failed_checkout_leaves_nothing_a_later_step_could_run(self) -> None:
        self.assertTrue(self.step(self.pinned)[0])
        for pin in ("0" * 40, "main"):
            with self.subTest(pin=pin):
                self.assertFalse(self.step(pin)[0])
                self.assertFalse(self.dir.exists())
                kept = self.dir.with_name("apiary-analysis.previous") / "install.sh"
                self.assertEqual(kept.read_text(), "pinned")

    def test_a_given_folder_is_used_instead(self) -> None:
        folder = self.tmp / "stacks/apiary/.modules/apiary-analysis"
        ok, out = self.step(self.pinned, str(folder))
        self.assertTrue(ok, out)
        self.assertEqual((folder / "install.sh").read_text(), "pinned")
        self.assertFalse(self.dir.exists())

    def test_the_init_step_checks_out_what_its_container_reads(self) -> None:
        body = function("step_start_init")
        checkout = body.index(
            'step_module_checkout apiary-sensors "$REPO_DIR/.modules/apiary-sensors" || return 1'
        )
        self.assertLess(checkout, body.index("docker compose -f compose.yml up"))
        compose = (ROOT / "arcane/home/honeypot-init/compose.yml").read_text()
        self.assertIn("- /opt/stacks/apiary/.modules/apiary-sensors:/stack:ro", compose)

    def test_the_worker_step_checks_out_before_it_installs(self) -> None:
        body = function("step_ghidra_worker_install")
        checkout = body.index("step_module_checkout apiary-analysis || return 1")
        self.assertLess(checkout, body.index('install-analysis-host.sh" --stack-dir'))


if __name__ == "__main__":
    unittest.main()
