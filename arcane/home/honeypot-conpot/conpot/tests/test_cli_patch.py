#!/usr/bin/env python3
"""Test conpot/cli_patch.py (#4119) against a representative fixture."""

import ast
import importlib.util
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent.parent / "cli_patch.py"
SPEC = importlib.util.spec_from_file_location("cli_patch", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

FIXTURE = (
    "def main():\n"
    "    if os.getuid() == 0:\n"
    "        try:\n"
    "            conpot_user = config.get('daemon', 'user')\n"
    "        except NoSectionError, NoOptionError:\n"
    "            conpot_user = None\n"
    "        try:\n"
    "            conpot_group = config.get('daemon', 'group')\n"
    "        except NoSectionError, NoOptionError:\n"
    "            conpot_group = None\n"
)


class ApplyPatchTest(unittest.TestCase):
    def test_fixture_is_unparsable_before_the_patch(self):
        with self.assertRaises(SyntaxError):
            ast.parse(FIXTURE)

    def test_patches_a_pristine_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "cli.py"
            target.write_text(FIXTURE)
            msg = MODULE.apply_patch(target)
            self.assertIn("fixed 2 except-tuple", msg)
            patched = target.read_text()
            self.assertIn(MODULE.MARKER, patched)
            self.assertNotIn("except NoSectionError, NoOptionError:", patched)
            ast.parse(patched)  # the whole point: now valid Python

    def test_second_run_is_a_no_op(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "cli.py"
            target.write_text(FIXTURE)
            MODULE.apply_patch(target)
            once = target.read_text()
            msg = MODULE.apply_patch(target)
            self.assertIn("already patched", msg)
            self.assertEqual(target.read_text(), once)

    def test_refuses_a_fixture_with_the_wrong_occurrence_count(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "cli.py"
            target.write_text(
                FIXTURE.replace(
                    "except NoSectionError, NoOptionError:\n            conpot_user = None\n", ""
                )
            )
            with self.assertRaises(SystemExit):
                MODULE.apply_patch(target)


if __name__ == "__main__":
    unittest.main()
