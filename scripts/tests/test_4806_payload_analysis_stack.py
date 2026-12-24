"""#4806 (#3587 phase D): the payload-analysis stack stays isolated."""

from __future__ import annotations

import unittest
from pathlib import Path

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover
    HAVE_YAML = False

ROOT = Path(__file__).resolve().parents[2]
STACK = ROOT / "swarm/stacks/payload-analysis"
SOURCE = ROOT / "arcane/home/honeypot-payload-analysis"


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class PayloadAnalysisStackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = yaml.safe_load((STACK / "stack.yml").read_text())

    def test_config_copy_matches_the_script(self) -> None:
        self.assertEqual(
            (STACK / "configs/dedupe-payloads.py").read_bytes(),
            (SOURCE / "analysis/dedupe-payloads.py").read_bytes(),
            "bump payload-analysis_dedupe_script_vN and copy the script again",
        )

    def test_only_an_internal_overlay_nothing_published(self) -> None:
        nets = self.stack["networks"]
        self.assertEqual(list(nets), ["isolated"])
        self.assertTrue(nets["isolated"]["internal"])
        self.assertNotIn("attachable", nets["isolated"])
        for name, svc in self.stack["services"].items():
            self.assertEqual(svc["networks"], ["isolated"], name)
            self.assertNotIn("ports", svc, name)

    def test_volumes_are_reused_not_created(self) -> None:
        for name, vol in self.stack["volumes"].items():
            self.assertIs(vol["external"], True, name)
            self.assertEqual(vol["name"], name)

    def test_retention_and_hardening(self) -> None:
        dedupe = self.stack["services"]["payload-dedupe"]["environment"]
        self.assertEqual(dedupe["BISTREAMS_RETENTION_DAYS"], "30")
        yara = self.stack["services"]["yara-scanner"]
        self.assertEqual(yara["user"], "0:0")
        self.assertTrue(yara["read_only"])
        self.assertEqual(yara["cap_add"], ["DAC_READ_SEARCH"])


if __name__ == "__main__":
    unittest.main()
