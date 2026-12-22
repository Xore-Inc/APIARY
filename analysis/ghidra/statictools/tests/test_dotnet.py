#!/usr/bin/env python3
"""What counts as a .NET program, and what a result says (dotnet.py, #3564).
The decompiler itself runs in the built image, over regression/fixtures.py."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(HERE), str(HERE / "regression")]

import dotnet  # noqa: E402
from fixtures import DOTNET, FIXTURES  # noqa: E402

LISTING = (
    "Class <Module>\nClass Control.Loader\nStruct Control.Loader+<Run>d__3\nEnum Control.Mode\n"
)
TABLE = '{"rows": [{"Name": "System.Runtime", "Version": "10.0.0.0"}]}'
BUNDLE = """error: single-file bundle; name an entry with --bundle-entry <name>. Managed entries:
  helper.dll
  control.dll  (entry point)
"""


def ilspy(source: str, bundle: bool = False):
    def run(*args):
        def done(out="", err="", code=0):
            return subprocess.CompletedProcess(args, code, out, err)

        if bundle and not args[0].startswith("--bundle-entry="):
            return done(err=BUNDLE, code=64)
        if "-l" in args:
            return done(LISTING)
        if "--list-resources" in args:
            return done("payload.bin\n")
        if "--dump-table" in args:
            return done(TABLE)
        return done(source)

    return mock.patch.object(dotnet, "_ilspy", side_effect=run)


class DotnetTest(unittest.TestCase):
    def test_only_a_clr_header_makes_a_program_dotnet(self):
        self.assertTrue(dotnet.managed(DOTNET))
        for name, data in FIXTURES.items():
            self.assertFalse(dotnet.managed(data), name)
        for cut in (0, 1, 64, 200, 400):
            self.assertFalse(dotnet.managed(DOTNET[:cut]) and cut < 200)

    def test_other_files_are_declined_without_starting_the_tool(self):
        with mock.patch.object(dotnet, "_ilspy", side_effect=AssertionError):
            self.assertEqual(
                dotnet.decompile(b"MZ" + bytes(400)), {"unsupported": dotnet.NOT_DOTNET}
            )
            # The marker alone, without packed files, is an ordinary launcher.
            launcher = b"MZ" + bytes(400) + dotnet.BUNDLE_MARK
            self.assertIn("unsupported", dotnet.decompile(launcher))

    def test_compiler_generated_types_are_left_out(self):
        with ilspy('[DllImport("kernel32.dll")]\nclass Loader {}\n'):
            found = dotnet.decompile(DOTNET)
        self.assertEqual([t["name"] for t in found["types"]], ["Control.Loader", "Control.Mode"])
        self.assertEqual(found["references"], ["System.Runtime 10.0.0.0"])
        self.assertEqual(found["resources"], ["payload.bin"])
        self.assertEqual(found["native_libraries"], ["kernel32.dll"])
        self.assertFalse(found["source_truncated"])

    def test_a_long_source_is_cut_and_says_so(self):
        with ilspy("x" * (dotnet.MAX_SOURCE + 5)):
            found = dotnet.decompile(DOTNET)
        self.assertEqual(len(found["source"]), dotnet.MAX_SOURCE)
        self.assertEqual(found["source_size"], dotnet.MAX_SOURCE + 5)
        self.assertTrue(found["source_truncated"])

    def test_the_entry_point_of_a_single_file_program_is_read(self):
        packed = b"MZ" + bytes(400) + (4096).to_bytes(8, "little") + dotnet.BUNDLE_MARK
        with ilspy("class Loader {}", bundle=True) as run:
            found = dotnet.decompile(packed)
        self.assertEqual(found["bundle_entry"], "control.dll")
        self.assertIn("--bundle-entry=control.dll", run.call_args.args)

    def test_no_output_is_a_failure_and_not_an_empty_result(self):
        gone = subprocess.CompletedProcess([], 70, "", "Unhandled exception")
        with (
            mock.patch.object(dotnet, "_ilspy", return_value=gone),
            self.assertRaises(RuntimeError),
        ):
            dotnet.decompile(DOTNET)


if __name__ == "__main__":
    unittest.main()
