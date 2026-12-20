"""#4911: arkime-init runs the destructive `db.pl init` only on a fresh install."""

from __future__ import annotations

import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "arcane/home/honeypot-init/compose.yml"


def db_run_function() -> str:
    svc = yaml.safe_load(COMPOSE.read_text())["services"]["arkime-init"]
    script = svc["command"][2].replace("$$", "$")
    return re.search(r"arkime_db_run\(\) \{.*?\n\}\n", script, flags=re.S).group(0)


class ArkimeInitTest(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.tmp = self._dir.name

    def tearDown(self) -> None:
        self._dir.cleanup()

    def run_with_info(self, info_output: str) -> subprocess.CompletedProcess:
        # db.pl is replaced by a stub: `info` prints the given text, the other
        # verbs print their name, so the chosen branch is visible.
        func = (
            db_run_function()
            .replace("/opt/arkime/db/db.pl", "db_pl")
            .replace("/tmp/arkime-db-version", f"{self.tmp}/v")
        )
        stub = 'db_pl() { case "$2" in info) printf "%s" "$INFO";; *) echo "VERB $2";; esac; }\n'
        return subprocess.run(
            ["sh", "-c", stub + func + "arkime_db_run"],
            env={"INFO": info_output, "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            check=False,
        )

    def test_fresh_install_inits(self) -> None:
        r = self.run_with_info("DB Version:                         -1\n")
        self.assertEqual(r.returncode, 0)
        self.assertIn("VERB init", r.stdout)

    def test_existing_db_upgrades(self) -> None:
        r = self.run_with_info("ES Version: 9.6.0\nDB Version:                         86\n")
        self.assertIn("VERB upgradenoprompt", r.stdout)
        self.assertNotIn("VERB init", r.stdout)

    def test_failed_info_never_inits(self) -> None:
        for output in ("", "Couldn't GET ... the http status code is 503\n"):
            r = self.run_with_info(output)
            self.assertNotEqual(r.returncode, 0, output)
            self.assertNotIn("VERB", r.stdout, output)


if __name__ == "__main__":
    unittest.main()
