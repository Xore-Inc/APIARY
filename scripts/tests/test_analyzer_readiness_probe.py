"""Tests for scripts/analyzer-readiness-probe.py (#4041, #4047, #4048, #4049).

CAPE also checks its golden image's Windows evaluation expiry (#4049).

The linux-sandbox route is ready only when the host-side units are active, the
guest base image and kernel exist and are sealed read-only, and the bridge's
isolation gate passes with no alerting drop counter. linux-runner.service is
the guest-side unit and must never be what the probe waits for on the host.
"""

import importlib.util
import tempfile
import unittest
from datetime import UTC
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent.parent / "analyzer-readiness-probe.py"
spec = importlib.util.spec_from_file_location("readiness_probe", SCRIPT)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
# Never the golden images of the machine the tests run on (#4172).
probe.GOLDEN_EVAL = {
    route: "/nonexistent/" + Path(p).name for route, p in probe.GOLDEN_EVAL.items()
}
probe.WINDOWS_IMAGES = {
    image: (domain, "/nonexistent/" + Path(p).name)
    for image, (domain, p) in probe.WINDOWS_IMAGES.items()
}
probe.ANDROID_DIR = "/nonexistent/android"
probe.LINUX_BASE = "/nonexistent/linux-base"
probe.ARM_QEMU = "/nonexistent/qemu-system-aarch64"
probe.ARM_FIRMWARE = tuple("/nonexistent/" + Path(f).name for f in probe.ARM_FIRMWARE)
probe.ANDROID_UNAVAILABLE = "/nonexistent/android/UNAVAILABLE"


CLEAN = {"route": "", "verified": True, "failures": [], "drops": {}, "alert": False, "reason": ""}


def isolation(**overrides):
    state = dict(CLEAN)
    state.update(overrides)
    return {bridge: dict(state, route=spec["route"]) for bridge, spec in probe.BRIDGES.items()}


def sealed(argv, timeout=15):
    return (0, "PASS: sealed") if argv == probe.SEAL_STATUS else (1, "")


class LinuxSandboxProbeTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(probe, "_run", side_effect=sealed)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_guest_unit_is_not_a_host_runner(self):
        self.assertNotIn("linux-runner.service", probe.RUNNER_UNITS["linux-sandbox"])
        self.assertIn("honeypot-sandbox-isolation.service", probe.RUNNER_UNITS["linux-sandbox"])

    def test_ready_when_units_active_and_files_present(self):
        with (
            mock.patch.object(probe, "unit_state", return_value=("active", "active")),
            mock.patch.object(probe.os.path, "isfile", return_value=True),
        ):
            self.assertEqual(
                probe.route_probe("linux-sandbox", "/nonexistent", isolation()),
                {"ready": True, "reason": ""},
            )

    def test_inactive_isolation_unit_is_named(self):
        def state(unit):
            if unit == "honeypot-sandbox-isolation.service":
                return "inactive", "inactive"
            return "active", "active"

        with (
            mock.patch.object(probe, "unit_state", side_effect=state),
            mock.patch.object(probe.os.path, "isfile", return_value=True),
        ):
            result = probe.route_probe("linux-sandbox", "/nonexistent", isolation())
        self.assertFalse(result["ready"])
        self.assertIn("honeypot-sandbox-isolation.service is inactive", result["reason"])

    def test_missing_base_image_is_named(self):
        with (
            mock.patch.object(probe, "unit_state", return_value=("active", "active")),
            mock.patch.object(probe.os.path, "isfile", return_value=False),
        ):
            result = probe.route_probe("linux-sandbox", "/nonexistent", isolation())
        self.assertFalse(result["ready"])
        self.assertIn("ubuntu-noble.qcow2 is missing", result["reason"])

    def test_failing_gate_is_not_ready_and_names_the_check(self):
        state = isolation(
            verified=False, failures=["virbr-hpsbx is in firewalld zone drop (is libvirt)"]
        )
        with (
            mock.patch.object(probe, "unit_state", return_value=("active", "active")),
            mock.patch.object(probe.os.path, "isfile", return_value=True),
        ):
            result = probe.route_probe("linux-sandbox", "/nonexistent", state)
        self.assertFalse(result["ready"])
        self.assertIn("virbr-hpsbx isolation gate fails", result["reason"])
        self.assertIn("zone drop", result["reason"])

    def test_drop_alert_is_not_ready(self):
        state = isolation(
            alert=True,
            reason="isolation alert on virbr-hpsbx: the host table dropped packets (input 3)",
        )
        with (
            mock.patch.object(probe, "unit_state", return_value=("active", "active")),
            mock.patch.object(probe.os.path, "isfile", return_value=True),
        ):
            result = probe.route_probe("linux-sandbox", "/nonexistent", state)
        self.assertFalse(result["ready"])
        self.assertIn("isolation alert on virbr-hpsbx", result["reason"])

    def test_unsealed_base_is_not_ready(self):
        with (
            mock.patch.object(
                probe,
                "_run",
                return_value=(1, "FAIL: /var/lib/honeypot-sandbox/base is a read-only mount"),
            ),
            mock.patch.object(probe, "unit_state", return_value=("active", "active")),
            mock.patch.object(probe.os.path, "isfile", return_value=True),
        ):
            result = probe.route_probe("linux-sandbox", "/nonexistent", isolation())
        self.assertFalse(result["ready"])
        self.assertIn("base image is not sealed read-only", result["reason"])


class IsolationTests(unittest.TestCase):
    def test_counters_are_summed_per_chain(self):
        drops = probe.parse_counters(
            "inet input 0\ninet forward 2\ninet forward 3\narp input 84\nnoise\n"
        )
        self.assertEqual(drops, {"inet": {"input": 0, "forward": 5}, "arp": {"input": 84}})

    def run_bridge(self, bridge, counters, verify=(0, "PASS: all")):
        def run(argv, timeout=15):
            return verify if "verify" in argv else (0, counters)

        with mock.patch.object(probe, "_run", side_effect=run):
            return probe.bridge_isolation(bridge)

    def test_linux_bridge_alerts_on_any_input_drop(self):
        state = self.run_bridge("virbr-hpsbx", "inet input 4\ninet forward 0\narp input 120")
        self.assertTrue(state["verified"])
        self.assertTrue(state["alert"])
        self.assertIn("input 4", state["reason"])
        self.assertEqual(state["drops"]["arp"], 120)

    def test_arp_drops_alone_are_not_an_alert(self):
        state = self.run_bridge("virbr-hpsbx", "inet input 0\ninet forward 0\narp input 120")
        self.assertFalse(state["alert"])

    def test_cape_bridge_alerts_on_forward_not_input(self):
        state = self.run_bridge("virbr-cape", "inet input 9\ninet forward 0\ninet output 0")
        self.assertFalse(state["alert"])
        state = self.run_bridge("virbr-cape", "inet input 9\ninet forward 1\ninet output 0")
        self.assertTrue(state["alert"])
        self.assertIn("reset-counters cape", state["reason"])

    def test_gate_failure_lines_are_kept_and_unrunnable_gate_fails_closed(self):
        state = self.run_bridge(
            "virbr-cape", "", verify=(1, "PASS: a\nFAIL: virbr-cape is in firewalld zone drop")
        )
        self.assertFalse(state["verified"])
        self.assertEqual(state["failures"], ["virbr-cape is in firewalld zone drop"])
        state = self.run_bridge(
            "virbr-sandbox", "", verify=(1, "[Errno 2] No such file or directory")
        )
        self.assertFalse(state["verified"])
        self.assertIn("did not run", state["failures"][0])


class CapeAndWindowsRouteTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(probe, "container_problem", return_value="")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_cape_accepts_a_shut_off_vm_and_needs_its_services(self):
        self.assertIn("cape.service", probe.RUNNER_UNITS["cape"])
        self.assertIn("honeypot-cape-inetsim.service", probe.RUNNER_UNITS["cape"])
        with (
            mock.patch.object(probe, "unit_state", return_value=("active", "active")),
            mock.patch.object(probe.os.path, "isfile", return_value=True),
            mock.patch.object(probe, "vm_state", return_value="shut off"),
        ):
            self.assertEqual(
                probe.route_probe("cape", "/nonexistent", isolation()),
                {"ready": True, "reason": ""},
            )

    def test_cape_undefined_vm_is_named(self):
        with (
            mock.patch.object(probe, "unit_state", return_value=("active", "active")),
            mock.patch.object(probe.os.path, "isfile", return_value=True),
            mock.patch.object(probe, "vm_state", return_value="unknown"),
        ):
            result = probe.route_probe("cape", "/nonexistent", isolation())
        self.assertFalse(result["ready"])
        self.assertIn("VM win11-cape is unknown", result["reason"])

    def _cape_with_eval(self, text, now):
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".eval", delete=False) as handle:
            handle.write(text)
        self.addCleanup(Path(handle.name).unlink)
        with (
            mock.patch.dict(probe.GOLDEN_EVAL, {"cape": handle.name}),
            mock.patch.object(probe, "unit_state", return_value=("active", "active")),
            mock.patch.object(probe.os.path, "isfile", return_value=True),
            mock.patch.object(probe, "vm_state", return_value="shut off"),
        ):
            return probe.route_probe("cape", "/nonexistent", isolation(), now=now)

    def test_cape_eval_far_from_expiry_is_ready_without_warning(self):
        from datetime import datetime

        result = self._cape_with_eval(
            "expires_utc=2027-02-28T01:00Z\n", datetime(2026, 11, 30, tzinfo=UTC)
        )
        self.assertEqual(result, {"ready": True, "reason": ""})

    def test_cape_eval_close_to_expiry_warns_but_stays_ready(self):
        from datetime import datetime

        result = self._cape_with_eval(
            "expires_utc=2027-02-28T01:00Z\n", datetime(2027, 2, 20, tzinfo=UTC)
        )
        self.assertTrue(result["ready"])
        self.assertIn("expires on 2027-02-28T01:00Z (8 days)", result["warning"])

    def test_cape_expired_eval_is_not_ready(self):
        from datetime import datetime

        result = self._cape_with_eval(
            "expires_utc=2027-02-28T01:00Z\n", datetime(2027, 3, 1, tzinfo=UTC)
        )
        self.assertFalse(result["ready"])
        self.assertIn("expired on 2027-02-28T01:00Z", result["reason"])
        self.assertIn("golden-image-rebuild.md", result["reason"])

    def test_unparseable_eval_sidecar_is_ignored(self):
        self.assertIsNone(probe.golden_eval("/nonexistent/win11-cape.qcow2.eval"))
        from datetime import datetime

        result = self._cape_with_eval("expires_utc=soon\n", datetime(2026, 11, 30, tzinfo=UTC))
        self.assertEqual(result, {"ready": True, "reason": ""})

    def test_windows_sandbox_images_use_their_own_domains(self):
        # #4227: the domains are booted per run, so they are only required to exist.
        self.assertNotIn("windows-sandbox", probe.VMS)
        self.assertEqual(probe.WINDOWS_IMAGES["win11"][0], "win11-sandbox")

    def test_a_missing_golden_image_is_named_and_keeps_the_route_down(self):
        with (
            mock.patch.object(probe, "vm_state", return_value="shut off"),
            mock.patch.object(probe.os.path, "isfile", return_value=False),
        ):
            images = probe.guest_images_report()["windows-sandbox"]
        self.assertFalse(images["win10"]["ready"])
        self.assertIn("win10-sandbox.qcow2 is not built", images["win10"]["reason"])

    def test_a_built_image_with_a_defined_domain_is_ready(self):
        with (
            mock.patch.object(probe, "vm_state", return_value="shut off"),
            mock.patch.object(probe.os.path, "isfile", return_value=True),
            mock.patch.object(probe, "golden_eval", return_value=None),
        ):
            self.assertEqual(probe.guest_image_probe("win11"), {"ready": True, "reason": ""})


class RunLayout(unittest.TestCase):
    """#4673: a subfolder is offered only when every installed script takes it."""

    def install(self, root, files):
        for name, text in files.items():
            path = Path(root) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")

    def test_ready_only_with_every_file_in_the_newer_version(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(probe, "LIBEXEC", root):
            self.assertFalse(probe.run_layout_readiness()["linux-sandbox"]["ready"])
            for needed in probe.RUN_LAYOUT_FILES.values():
                self.install(root, needed)
            report = probe.run_layout_readiness()
            self.assertEqual(report["linux-sandbox"], {"ready": True, "reason": ""})
            self.assertEqual(report["windows-sandbox"], {"ready": True, "reason": ""})
            self.install(root, {"guest-runner.sh": "an older runner"})
            report = probe.run_layout_readiness()
            self.assertFalse(report["linux-sandbox"]["ready"])
            self.assertIn("guest-runner.sh", report["linux-sandbox"]["reason"])
            self.assertTrue(report["windows-sandbox"]["ready"])


class CapeInetsimHealth(unittest.TestCase):
    """#4057: the unit stays "active" while INetSim's DNS is dead."""

    def route(self, inspect):
        with (
            mock.patch.object(probe, "unit_state", return_value=("active", "active")),
            mock.patch.object(probe.os.path, "isfile", return_value=True),
            mock.patch.object(probe, "vm_state", return_value="shut off"),
            mock.patch.object(probe, "golden_eval", return_value=None),
            mock.patch.object(probe, "_run", return_value=inspect),
        ):
            return probe.route_probe("cape", "/nonexistent", isolation())

    def test_a_healthy_or_just_restarted_inetsim_is_ready(self):
        for out in ("running healthy", "running starting", "running"):
            with self.subTest(out):
                self.assertEqual(self.route((0, out)), {"ready": True, "reason": ""})

    def test_dns_that_does_not_answer_is_not_ready(self):
        result = self.route((0, "running unhealthy"))
        self.assertFalse(result["ready"])
        self.assertIn("does not answer", result["reason"])

    def test_a_stopped_or_missing_container_is_not_ready(self):
        for inspect in ((0, "exited unhealthy"), (1, "")):
            with self.subTest(inspect):
                self.assertIn("is not running", self.route(inspect)["reason"])


class NetworkModeReadiness(unittest.TestCase):
    """#4102 phase 3: per-mode readiness comes from netgw.py and fails closed."""

    def test_missing_netgw_reports_no_modes(self):
        with mock.patch.object(probe, "NETGW", "/nonexistent/netgw.py"):
            self.assertEqual(probe.network_mode_readiness(), {})

    def test_a_broken_readiness_run_refuses_every_mode(self):
        with (
            mock.patch.object(probe, "netgw_installed", return_value=True),
            mock.patch.object(probe, "_run", return_value=(1, "boom")),
        ):
            out = probe.network_mode_readiness()
        for route in ("linux-sandbox", "cape"):
            for mode in ("fakenet", "mitm", "tor", "guarded", "proxy"):
                self.assertFalse(out[route][mode]["ready"])
                self.assertIn("failed to run", out[route][mode]["reason"])

    def test_the_netgw_answer_is_passed_through(self):
        body = '{"routes": {"cape": {"tor": {"ready": true, "reason": ""}}}}'
        with (
            mock.patch.object(probe, "netgw_installed", return_value=True),
            mock.patch.object(probe, "_run", return_value=(0, body)),
        ):
            self.assertEqual(
                probe.network_mode_readiness(), {"cape": {"tor": {"ready": True, "reason": ""}}}
            )


if __name__ == "__main__":
    unittest.main()


class ImageInventoryTests(unittest.TestCase):
    """#4224: an inventory is served only while it matches the image on disk."""

    def test_only_current_inventories_are_listed(self):
        import json
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            golden = Path(tmp) / "golden"
            inv = Path(tmp) / "inv" / "windows-sandbox"
            golden.mkdir()
            inv.mkdir(parents=True)
            (golden / "win11-sandbox.qcow2").write_bytes(b"x")
            (golden / "win11-sandbox.qcow2.sha256").write_text("a" * 64 + "  win11-sandbox.qcow2\n")
            good = {
                "route": "windows-sandbox",
                "image": "win11",
                "disk": "win11-sandbox.qcow2",
                "image_sha256": "a" * 64,
                "browsers": [{"id": "edge"}],
                "applications": [],
                "hotfixes": [],
                "locales": ["en-US"],
            }
            (inv / "win11.json").write_text(json.dumps(good))
            stale = dict(good, image="server2025", image_sha256="b" * 64)
            (inv / "server2025.json").write_text(json.dumps(stale))
            escape = dict(good, image="evil", disk="../../etc/passwd")
            (inv / "evil.json").write_text(json.dumps(escape))
            with (
                mock.patch.object(probe, "INVENTORY_DIR", str(Path(tmp) / "inv")),
                mock.patch.dict(probe.INVENTORY_DISK_DIRS, {"windows-sandbox": str(golden)}),
            ):
                report = probe.image_inventory_report()
        self.assertEqual(list(report["windows-sandbox"]), ["win11"])
        self.assertEqual(report["windows-sandbox"]["win11"]["browsers"], [{"id": "edge"}])
