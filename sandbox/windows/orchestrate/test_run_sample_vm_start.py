"""#4787: a guest that failed to start ended its run in a 90 minute timeout.

`virsh start` lost a libvirt ebtables race. The cleanup then joined the
screenshot thread that was never started, and that error replaced the real
one. The failure result named no run, so the backend never matched it.

These check that the start is retried once, that a second failure carries
libvirt's error, that stopping unstarted screenshots is harmless, and that a
failed run's extra keys name its run and route.
"""

import contextlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE_PATH = Path(__file__).with_name("run_sample.py")
sys.path.insert(0, str(MODULE_PATH.parent))
SPEC = importlib.util.spec_from_file_location("windows_run_sample_vm_start", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
import winsbx  # noqa: E402

RACE = "virsh start win10-sandbox failed: ebtables --concurrent -t nat: RULE_DELETE failed"


def domstate(text):
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=text, stderr="")


class StartDomainTest(unittest.TestCase):
    def setUp(self):
        self.sleep = patch.object(MODULE.time, "sleep").start()
        self.addCleanup(patch.stopall)

    def test_a_transient_failure_is_retried_once(self):
        calls = []

        def virsh(cmd, timeout=120):
            calls.append(cmd)
            if len(calls) == 1:
                raise RuntimeError(RACE)
            return ""

        with (
            patch.object(MODULE, "virsh", side_effect=virsh),
            patch.object(MODULE.subprocess, "run", return_value=domstate("shut off")),
        ):
            MODULE.start_domain("win10-sandbox")
        self.assertEqual(calls, [["start", "win10-sandbox"], ["start", "win10-sandbox"]])
        self.sleep.assert_called_once_with(MODULE.VM_START_RETRY_SECS)

    def test_a_second_failure_ends_the_run_with_libvirts_error(self):
        with (
            patch.object(MODULE, "virsh", side_effect=RuntimeError(RACE)),
            patch.object(MODULE.subprocess, "run", return_value=domstate("shut off")),
        ):
            with self.assertRaises(RuntimeError) as raised:
                MODULE.start_domain("win10-sandbox")
        self.assertIn("did not start (retried once)", str(raised.exception))
        self.assertIn("RULE_DELETE failed", str(raised.exception))

    def test_a_guest_that_is_running_after_an_error_is_not_started_again(self):
        with (
            patch.object(MODULE, "virsh", side_effect=RuntimeError(RACE)) as virsh,
            patch.object(MODULE.subprocess, "run", return_value=domstate("running")),
        ):
            MODULE.start_domain("win10-sandbox")
        self.assertEqual(virsh.call_count, 1)
        self.sleep.assert_not_called()


class ScreenshotsStopTest(unittest.TestCase):
    def test_stopping_screenshots_that_never_started_does_not_raise(self):
        with tempfile.TemporaryDirectory() as work:
            shots = winsbx.Screenshots("win10-sandbox", Path(work))
            shots.stop()
            self.assertEqual(shots.frames, [])


class FailureExtraTest(unittest.TestCase):
    def test_a_file_run_names_its_run_and_route(self):
        extra = MODULE.failure_extra({"run_id": "run_d296fcb1", "target": {"kind": "file"}})
        self.assertEqual(
            extra,
            {"route": "windows-sandbox", "run_id": "run_d296fcb1", "target": {"kind": "file"}},
        )

    def test_a_browser_check_url_run_keeps_its_route_and_target(self):
        options = {
            "run_id": "run_aa34cd9b",
            "target": {
                "kind": "url",
                "route": "browser-check",
                "url": "https://example.test/x",
                "mode": "open",
            },
        }
        extra = MODULE.failure_extra(options)
        self.assertEqual(extra["route"], "browser-check")
        self.assertEqual(
            extra["target"], {"kind": "url", "url": "https://example.test/x", "mode": "open"}
        )


class FailedStartResultTest(unittest.TestCase):
    """detonate() with the in-guest path failing at the guest start: the
    result document names the run and carries libvirt's error."""

    def test_the_failure_result_names_its_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            results = root / "results"
            results.mkdir()
            sample = root / "sample.docx"
            sample.write_bytes(b"PK not-really-a-docx")
            options = winsbx.normalize_options({})
            options["run_id"] = "run_d296fcb1"
            failure = RuntimeError(f"guest win10-sandbox did not start (retried once): {RACE}")
            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(MODULE, "LEGACY_WINRM_MODE", False))
                stack.enter_context(patch.object(MODULE, "ARTIFACT_DIR", results))
                stack.enter_context(patch.object(MODULE, "WORK_DIR", root / "runs"))
                stack.enter_context(patch.object(MODULE, "select_image"))
                stack.enter_context(patch.object(MODULE, "reset_overlay"))
                stack.enter_context(patch.object(MODULE, "detonate_inguest", side_effect=failure))
                with self.assertRaises(RuntimeError):
                    MODULE.detonate(sample, results_dir=results, options=options)
            written = sorted(results.glob("windows-*.json"))
            self.assertEqual(len(written), 1)
            doc = json.loads(written[0].read_text())
            self.assertEqual(doc["run_status"], "failed")
            self.assertEqual(doc["run_id"], "run_d296fcb1")
            self.assertEqual(doc["route"], "windows-sandbox")
            self.assertIn("RULE_DELETE failed", doc["failure_reason"])


if __name__ == "__main__":
    unittest.main()
