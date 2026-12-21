#!/usr/bin/env python3
"""No `( (...) )` arithmetic in a tracked script (#4969).

shfmt parses a `#!/bin/sh` script as POSIX, where `((x > 0))` is not
arithmetic, and rewrites it to `( (x > 0))`: two nested subshells that run
a command named `x` with a redirect. elasticsearch-setup.sh's Arkime wait
loop ran that way ("arkime_legacy_wait: command not found") and never
waited. POSIX scripts compare with `[ "$x" -gt 0 ]`."""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUBSHELL_ARITH = re.compile(r"^\s*(?:while|until|if|elif)\s+\(\s+\(")


def tracked_shell_scripts() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "*.sh"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.split()
    return [ROOT / p for p in out if "/vendor/" not in p]


class SubshellArithmeticTest(unittest.TestCase):
    def test_no_condition_is_a_nested_subshell(self):
        hits = []
        for path in tracked_shell_scripts():
            for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                if SUBSHELL_ARITH.match(line):
                    hits.append(f"{path.relative_to(ROOT)}:{n}: {line.strip()}")
        self.assertEqual(hits, [])

    def test_elasticsearch_setup_parses_under_sh(self):
        script = ROOT / "arcane/home/honeypot-init/analysis/elasticsearch-setup.sh"
        self.assertEqual(subprocess.run(["sh", "-n", str(script)]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
