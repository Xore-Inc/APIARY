#!/usr/bin/env python3
"""scripts/es-security-provision.py reaches Elasticsearch on its overlay (#4328, #4892).

The host cannot reach the overlay `apiary-es`, so the tool re-runs itself in a
container there. No docker or cluster needed."""

from __future__ import annotations

import importlib.util
import os
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "es_security_provision", ROOT / "scripts" / "es-security-provision.py"
)
prov = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prov)


class OverlayTest(unittest.TestCase):
    def test_overlay_command(self):
        argv = prov.overlay_command(Path("/repo/ops/elasticsearch/security.json"), ["--check"])
        self.assertEqual(argv[:2], ["docker", "run"])
        self.assertEqual(argv[argv.index("--network") + 1], "apiary-es")
        self.assertIn("ES_PROVISION_ADDR=elasticsearch:9200", argv)
        self.assertIn(f"type=bind,source={prov.USERS_DIR},target={prov.USERS_DIR}", argv)
        self.assertIn(f"type=bind,source={prov.CLIENTS_DIR},target={prov.CLIENTS_DIR}", argv)
        self.assertIn(f"type=bind,source={prov.CA},target={prov.CA},readonly", argv)
        self.assertIn("@sha256:", prov.OVERLAY_IMAGE)
        self.assertEqual(argv[-3:], ["--config", "/w/security.json", "--check"])
        self.assertFalse(any("pass" in a.lower() and "=" in a and "DIR" not in a for a in argv))

    def test_main_reexecs_on_the_overlay(self):
        with (
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(prov, "Es") as es,
            mock.patch.object(prov.subprocess, "run", return_value=mock.Mock(returncode=0)) as run,
            mock.patch.object(prov.os, "geteuid", return_value=0),
            mock.patch.object(prov.Path, "mkdir"),
        ):
            os.environ.pop("ES_PROVISION_ADDR", None)
            self.assertEqual(prov.main(["--check"]), 0)
            es.assert_not_called()
            self.assertEqual(run.call_args.args[0][-1], "--check")

    def test_the_override_talks_to_that_address(self):
        with (
            mock.patch.dict(os.environ, {"ES_PROVISION_ADDR": "elasticsearch:9200"}),
            mock.patch.object(prov, "Es") as es,
            mock.patch.object(prov, "password_for", return_value="x"),
            mock.patch.object(prov.subprocess, "run", side_effect=AssertionError("no docker")),
            mock.patch.object(prov.os, "geteuid", return_value=0),
        ):
            es.return_value.call.return_value = (401, {})
            self.assertEqual(prov.main(["--check"]), 1)
            es.assert_called_once()
            self.assertEqual(es.call_args.args[0], ("elasticsearch", 9200))


if __name__ == "__main__":
    unittest.main()
