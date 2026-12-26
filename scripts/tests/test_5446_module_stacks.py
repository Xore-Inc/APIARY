#!/usr/bin/env python3
"""#5446: the quick start and the profile check also find the stacks of the module repositories.

The render test reads module stack files at the pinned commit, so it fetches from GitHub.
"""

from __future__ import annotations

import argparse
import importlib.util
import io
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
VALIDATOR = ROOT / "scripts/validate-deploy-profile.sh"

try:
    import yaml

    HAVE_YAML = True
except ImportError:
    HAVE_YAML = False


def validate(profile: Path) -> subprocess.CompletedProcess:
    command = ["bash", str(VALIDATOR), str(profile)]
    return subprocess.run(command, capture_output=True, text=True, check=False)


class ProfileCheckTest(unittest.TestCase):
    def test_every_profile_of_the_repository_passes(self):
        profiles = sorted((ROOT / "deploy-profiles").glob("*.txt"))
        self.assertTrue(profiles)
        for profile in profiles:
            done = validate(profile)
            self.assertEqual(done.returncode, 0, f"{profile.name}: {done.stderr}")

    def test_a_module_sensor_and_a_local_stack_pass_and_a_misspelled_name_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "probe.txt"
            profile.write_text("init\nelk\nutilities\npayload-analysis\nhttp\ncowire\n")
            done = validate(profile)
        self.assertEqual(done.returncode, 1, done.stdout)
        failed = [line for line in done.stderr.splitlines() if line.startswith("FAIL")]
        self.assertEqual(len(failed), 1, done.stderr)
        self.assertIn("'cowire'", failed[0])

    def test_a_sensor_of_the_module_needs_init_and_elk(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "probe.txt"
            profile.write_text("tanner\nutilities\npayload-analysis\n")
            done = validate(profile)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("'init' is not", done.stderr)
        self.assertIn("'elk' is not", done.stderr)


@unittest.skipUnless(HAVE_YAML, "PyYAML missing")
class QuickstartRenderTest(unittest.TestCase):
    def test_every_stack_the_page_renders_is_found(self):
        spec = importlib.util.spec_from_file_location("quickstart", ROOT / "scripts/quickstart.py")
        quickstart = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(quickstart)
        page = (ROOT / "docs/start/quick-start.md").read_text(encoding="utf-8").replace("\\\n", " ")
        renders = [
            line.split("quickstart.py render ", 1)[1].split("|")[0].split()
            for line in page.splitlines()
            if "quickstart.py render " in line
        ]
        self.assertEqual(len(renders), 4)
        for stack, *options in renders:
            keep = [
                value for flag, value in zip(options, options[1:], strict=False) if flag == "--keep"
            ]
            out = io.StringIO()
            with (
                mock.patch.object(quickstart, "exists", return_value=True),
                redirect_stdout(out),
            ):
                quickstart.render(argparse.Namespace(stack=stack, keep=keep, image=None))
            self.assertEqual(sorted(yaml.safe_load(out.getvalue())["services"]), sorted(keep))


if __name__ == "__main__":
    unittest.main()
