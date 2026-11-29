"""Tests for scripts/analyzer-readiness-probe.py, linux-sandbox route (#4041).

The route is ready only when the host-side units are active and the guest
base image and kernel exist. linux-runner.service is the guest-side unit and
must never be what the probe waits for on the host.
"""

import importlib.util
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent.parent / "analyzer-readiness-probe.py"
spec = importlib.util.spec_from_file_location("readiness_probe", SCRIPT)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class LinuxSandboxProbeTests(unittest.TestCase):
    def test_guest_unit_is_not_a_host_runner(self):
        self.assertNotIn("linux-runner.service", probe.RUNNER_UNITS["linux-sandbox"])
        self.assertIn("honeypot-sandbox-isolation.service", probe.RUNNER_UNITS["linux-sandbox"])

    def test_ready_when_units_active_and_files_present(self):
        with mock.patch.object(probe, "unit_state", return_value=("active", "active")), \
                mock.patch.object(probe.os.path, "isfile", return_value=True):
            self.assertEqual(probe.route_probe("linux-sandbox", "/nonexistent"), {"ready": True, "reason": ""})

    def test_inactive_isolation_unit_is_named(self):
        def state(unit):
            if unit == "honeypot-sandbox-isolation.service":
                return "inactive", "inactive"
            return "active", "active"

        with mock.patch.object(probe, "unit_state", side_effect=state), \
                mock.patch.object(probe.os.path, "isfile", return_value=True):
            result = probe.route_probe("linux-sandbox", "/nonexistent")
        self.assertFalse(result["ready"])
        self.assertIn("honeypot-sandbox-isolation.service is inactive", result["reason"])

    def test_missing_base_image_is_named(self):
        with mock.patch.object(probe, "unit_state", return_value=("active", "active")), \
                mock.patch.object(probe.os.path, "isfile", return_value=False):
            result = probe.route_probe("linux-sandbox", "/nonexistent")
        self.assertFalse(result["ready"])
        self.assertIn("ubuntu-noble.qcow2 is missing", result["reason"])


if __name__ == "__main__":
    unittest.main()
