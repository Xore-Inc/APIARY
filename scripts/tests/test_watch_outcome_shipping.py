#!/usr/bin/env python3
"""Every watch that loads scripts/lib/watch_outcome.py finds it in the places it
runs from: the checkout, and beside itself where it is installed or mounted,
under `python3 -I` from any directory."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
HELPER = SCRIPTS / "lib" / "watch_outcome.py"
# watch -> the file that installs or mounts the helper for it
SHIPPED_BY = {
    "sensor-freshness-watch.py": (
        "install-sensor-freshness-watch.sh",
        "sensor-freshness-watch.service",
    ),
    "live-file-drift-check.py": ("install-live-file-drift-check.sh",),
    "es-doc-count-watch.py": (
        "github-ci-runner/es-doc-count-watch.sh",
        "github-ci-runner/install-deploy-runner.sh",
        "../ops/alarms/install-watches.sh",
    ),
}


def load(script: Path, cwd: str) -> subprocess.CompletedProcess:
    # Imports the file under another name, so its main() does not run.
    code = (
        "import importlib.util, sys;"
        "s = importlib.util.spec_from_file_location('w', sys.argv[1]);"
        "m = importlib.util.module_from_spec(s); sys.modules['w'] = m; s.loader.exec_module(m);"
        "print(m.watch_outcome.OK)"
    )
    return subprocess.run(
        [sys.executable, "-I", "-c", code, str(script)], cwd=cwd, capture_output=True, text=True
    )


class Shipping(unittest.TestCase):
    def test_from_the_checkout_and_beside_the_installed_copy(self) -> None:
        for name in SHIPPED_BY:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                self.assertEqual(load(SCRIPTS / name, tmp).stdout.strip(), "ok")
                flat = Path(tmp) / "libexec"
                flat.mkdir()
                shutil.copy(SCRIPTS / name, flat / "watch.py")
                shutil.copy(HELPER, flat / "watch_outcome.py")
                got = load(flat / "watch.py", tmp)
                self.assertEqual(got.stdout.strip(), "ok", got.stderr[-400:])

    def test_the_installers_and_mounts_name_the_helper(self) -> None:
        for name, carriers in SHIPPED_BY.items():
            for carrier in carriers:
                with self.subTest(watch=name, carrier=carrier):
                    self.assertIn("watch_outcome.py", (SCRIPTS / carrier).read_text())


class Rule(unittest.TestCase):
    def test_only_a_complete_run_without_findings_is_ok(self) -> None:
        sys.path.insert(0, str(HELPER.parent))
        try:
            import watch_outcome as w
        finally:
            sys.path.pop(0)
        self.assertEqual(w.outcome([], []), w.OK)
        self.assertEqual(w.outcome([], ["gap"]), w.INCOMPLETE)
        self.assertEqual(w.outcome(["x"], []), w.FINDING)
        self.assertEqual(w.outcome(["x"], ["gap"]), w.FINDING)


if __name__ == "__main__":
    unittest.main()
