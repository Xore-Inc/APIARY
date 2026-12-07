"""#4338: control modes, automation profiles and the version 3 orchestrator of
the Windows runner."""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import winsbx  # noqa: E402

HERE = Path(__file__).resolve().parent
PACKER = HERE.parent / "packer" / "scripts" / "11-detonation-orchestrator.ps1"


class ControlModes(unittest.TestCase):
    def live(self, **kw):
        return winsbx.normalize_options(
            {"live_video": True, "interactivity": "live", "duration_seconds": 120, **kw}
        )

    def test_defaults_are_automatic(self):
        out = winsbx.normalize_options({})
        self.assertEqual(
            (out["control_mode"], out["extend_max_seconds"], out["automation"]),
            ("automatic", 0, None),
        )

    def test_manual_and_hybrid_need_analyst_control(self):
        with self.assertRaisesRegex(winsbx.RunOptionError, "needs live video"):
            winsbx.normalize_options({"control_mode": "manual"})
        self.assertEqual(
            self.live(control_mode="hybrid", extend_max_seconds=300)["extend_max_seconds"], 300
        )

    def test_the_cap_stays_inside_the_hard_maximum(self):
        with self.assertRaises(winsbx.RunOptionError):
            self.live(control_mode="manual", duration_seconds=600, extend_max_seconds=600)
        with self.assertRaises(winsbx.RunOptionError):
            self.live(control_mode="manual", idle_fallback_seconds=5)
        with self.assertRaises(winsbx.RunOptionError):
            self.live(control_mode="bossy")

    def test_extension_is_ignored_for_automatic_runs(self):
        self.assertEqual(
            winsbx.normalize_options({"extend_max_seconds": 300})["extend_max_seconds"], 0
        )


class Automation(unittest.TestCase):
    def test_profile_is_reduced_and_bounded(self):
        out = winsbx.normalize_automation(
            {
                "name": "Installer <x>",
                "actions": {
                    "click_dialogs": True,
                    "shell": True,
                    "extra_labels": ["Yes, install"],
                    "browse_urls": ["https://example.com/"],
                },
                "timing": {"interval_min_ms": 300, "interval_max_ms": 900},
            }
        )
        self.assertEqual(out["name"], "Installer x")
        self.assertTrue(out["click_dialogs"])
        self.assertNotIn("shell", out)
        self.assertEqual(out["interval_max_ms"], 900)

    def test_bad_profiles_are_refused(self):
        for bad in (
            {"actions": {"extra_labels": ["x"] * 21}},
            {"actions": {"browse_urls": ["file:///c:/x"]}},
            {"timing": {"interval_min_ms": 5}},
            {"timing": {"interval_min_ms": 900, "interval_max_ms": 800}},
            "x",
        ):
            with self.assertRaises(winsbx.RunOptionError):
                winsbx.normalize_automation(bad)

    def test_url_launcher_follows_the_stop_flag(self):
        script = winsbx.url_launcher("http://example.com/", "edge", "open", 300)
        self.assertIn("stop.flag", script)


class GuestOrchestrator(unittest.TestCase):
    def test_version_3_keeps_every_collection_step_of_version_2(self):
        v2 = PACKER.read_text()
        v3 = winsbx.GUEST_ORCHESTRATOR.read_text()
        steps = set(re.findall(r'TryStep "([a-z_]+)"', v2))
        self.assertGreater(len(steps), 10)
        for step in steps:
            self.assertIn(f'TryStep "{step}"', v3, step)
        self.assertIn("Stop-Computer -Force", v3)

    def test_control_keys_ignore_injected_input(self):
        v3 = winsbx.GUEST_ORCHESTRATOR.read_text()
        self.assertIn("(k.flags & 0x10) == 0", v3)
        for vk in ("0x7C", "0x7D", "0x7E"):
            self.assertIn(vk, v3)

    def test_interaction_log_becomes_actions(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "interaction.log"
            log.write_text(
                "2026-12-04T10:00:00 interaction running profile=x\n2026-12-04T10:00:05 clicked 'Next >' in 'Setup'\n"
                "2026-12-04T10:00:06 interaction error: boom\n",
                encoding="utf-8",
            )
            actions = winsbx.interaction_actions(log)
            self.assertEqual(
                [a["action"] for a in actions],
                ["interaction running profile=x", "clicked 'Next >' in 'Setup'"],
            )
            self.assertTrue(all(a["by"] == "automation" for a in actions))


if __name__ == "__main__":
    unittest.main()
