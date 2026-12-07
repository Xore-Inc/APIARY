"""#4220: the Windows runner's live-video options and request-marker meta."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import winsbx  # noqa: E402


class LiveOptionTests(unittest.TestCase):
    def test_live_video_defaults_off(self):
        self.assertFalse(winsbx.normalize_options({})["live_video"])

    def test_live_interactivity_needs_live_video(self):
        with self.assertRaisesRegex(winsbx.RunOptionError, "needs live_video"):
            winsbx.normalize_options({"interactivity": "live"})
        out = winsbx.normalize_options({"interactivity": "live", "live_video": True})
        self.assertEqual((out["interactivity"], out["live_video"]), ("live", True))

    def test_unknown_interactivity_still_refused(self):
        with self.assertRaises(winsbx.RunOptionError):
            winsbx.normalize_options({"interactivity": "frantic"})

    def test_marker_meta(self):
        body = {
            "version": 1,
            "route": "windows-sandbox",
            "sha256": "a" * 64,
            "options": {},
            "run_id": "run_0123abcd",
            "recording_expires_at": "2027-01-01T00:00:00Z",
        }
        self.assertEqual(
            winsbx.parse_marker_meta(json.dumps(body)),
            {"run_id": "run_0123abcd", "recording_expires_at": "2027-01-01T00:00:00Z"},
        )

    def test_marker_meta_rejects_junk(self):
        body = {"run_id": "../../etc", "recording_expires_at": "tomorrow"}
        self.assertEqual(
            winsbx.parse_marker_meta(json.dumps(body)), {"run_id": "", "recording_expires_at": ""}
        )
        self.assertEqual(
            winsbx.parse_marker_meta("not json"), {"run_id": "", "recording_expires_at": ""}
        )

    def test_live_modules_found_in_the_repo(self):
        modules = winsbx.live_modules()
        self.assertIsNotNone(modules)
        self.assertTrue(hasattr(modules[0], "publish_active"))
        self.assertTrue(hasattr(modules[1], "Recorder"))


if __name__ == "__main__":
    unittest.main()


class MitmSummaryTests(unittest.TestCase):
    def test_flows_and_key_log(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            mitm = root / "mitm"
            mitm.mkdir()
            (mitm / "flows.jsonl").write_text(
                json.dumps({"host": "example.com", "request_body": {"preview_b64": "x" * 3000}})
                + "\nnot json\n"
            )
            (mitm / "sslkeys.log").write_text("CLIENT_RANDOM aa bb\n")
            out = winsbx.mitm_summary(mitm, root, "windows-job")
            self.assertEqual(out["flow_count"], 1)
            self.assertTrue(out["flows"][0]["request_body"]["truncated"])
            self.assertEqual(out["ssl_keys"]["file"], "windows-job.sslkeys.log")
            self.assertTrue((root / "windows-job.sslkeys.log").exists())

    def test_nothing_intercepted(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(
                winsbx.mitm_summary(Path(d) / "none", Path(d), "j"),
                {"flow_count": 0, "flows": [], "ssl_keys": None},
            )
