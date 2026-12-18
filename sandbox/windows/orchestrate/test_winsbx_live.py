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
            (mitm / "sslkeys.log").write_text(f"CLIENT_RANDOM {'a' * 64} {'b' * 96}\n")
            out = winsbx.mitm_summary(mitm, root, "windows-job")
            self.assertEqual(out["flow_count"], 1)
            self.assertTrue(out["flows"][0]["request_body"]["truncated"])
            self.assertEqual(out["ssl_keys"], {"file": "windows-job.sslkeys.log", "lines": 1})

    def test_nothing_intercepted(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(
                winsbx.mitm_summary(Path(d) / "none", Path(d), "j"),
                {"flow_count": 0, "flows": [], "ssl_keys": None},
            )


KEY = f"CLIENT_RANDOM {'a' * 64} {'b' * 96}"
KEY13 = f"CLIENT_TRAFFIC_SECRET_0 {'c' * 64} {'d' * 64}"


class SslKeyExportTests(unittest.TestCase):
    """dash#612 item 19: one TLS key log per run, every mode."""

    def run_dir(self, root, mitm="", guest=""):
        if mitm:
            (root / "netgw" / "mitm").mkdir(parents=True)
            (root / "netgw" / "mitm" / "sslkeys.log").write_text(mitm)
        if guest:
            (root / "sslkeys-guest.log").write_text(guest)
        return root

    def test_the_gateway_and_the_guest_keys_land_in_one_file(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            root = self.run_dir(Path(d), mitm=KEY + "\n", guest=f"{KEY}\n{KEY13}\n")
            ssl = winsbx.export_ssl_keys(root, root, "windows-job", "guarded", url_run=False)
            self.assertEqual(ssl["sources"], ["mitm", "guest"])
            self.assertEqual(ssl["lines"], {"mitm": 1, "guest": 2})
            self.assertEqual(ssl["mode"], "guarded")
            self.assertIn("schannel", ssl["limits"])
            # the duplicate line is written once
            self.assertEqual((root / "windows-job.sslkeys.log").read_text(), f"{KEY}\n{KEY13}\n")

    def test_a_url_runs_guest_keys_are_the_browsers(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            root = self.run_dir(Path(d), guest=KEY13 + "\n")
            ssl = winsbx.export_ssl_keys(root, root, "j", "tor", url_run=True)
            self.assertEqual(ssl["sources"], ["browser"])

    def test_only_key_lines_are_kept_and_nothing_is_none(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            root = self.run_dir(Path(d), guest="# comment\nCLIENT_RANDOM aa bb\n<script>\n")
            self.assertIsNone(winsbx.export_ssl_keys(root, root, "j", "isolated", url_run=False))
            self.assertFalse((root / "j.sslkeys.log").exists())
            (root / "sslkeys-guest.log").unlink()
            (root / "sslkeys-guest.log").symlink_to("/etc/hostname")
            self.assertIsNone(winsbx.export_ssl_keys(root, root, "j", "isolated", url_run=False))

    def test_a_probe_writes_no_file(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            root = self.run_dir(Path(d), guest=KEY + "\n")
            self.assertIsNotNone(winsbx.export_ssl_keys(root, root, "j", "mitm", False, probe=True))
            self.assertFalse((root / "j.sslkeys.log").exists())


class GuestKeyLogTests(unittest.TestCase):
    def test_the_sample_gets_sslkeylogfile_for_its_start_only(self):
        text = (Path(__file__).resolve().parent / "guest-orchestrator.ps1").read_text(
            encoding="utf-8"
        )
        self.assertIn("$env:SSLKEYLOGFILE = $keylog", text)
        self.assertIn("Remove-Item Env:SSLKEYLOGFILE", text)
        self.assertIn(
            "Set-ItemProperty -LiteralPath $envKey -Name SSLKEYLOGFILE -Value $keylog", text
        )
        self.assertIn("Remove-ItemProperty -LiteralPath $envKey -Name SSLKEYLOGFILE", text)
        self.assertIn("keylog = $keylog", text)
        self.assertIn('"$logs\\sslkeys-guest.log"', text)
        self.assertNotIn("'Machine'", text)
