"""#4370: the Windows guest's live telemetry channel and the reboot action,
runner side: the domain's COM1 (no virtio, no network device added), the
socket path both sides agree on, the automation profile's reboot fields, the
orchestrator's collector start, resume step and record ids in the export."""

import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import winsbx  # noqa: E402

spec = importlib.util.spec_from_file_location("render_domain", HERE.parent / "setup" / "render-domain.py")
render_domain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render_domain)

PERSONA = {
    "os": "win11", "seed": 1, "timezone": "Pacific Standard Time",
    "hardware": {"screen": "1920x1080", "memory_gib": 8, "vcpus": 4,
                 "system": {"manufacturer": "Dell Inc.", "product": "OptiPlex 7090", "serial": "ABC", "uuid": "4c4c4544-0000-1000-8000-000000000000", "family": "OptiPlex"},
                 "bios": {"vendor": "Dell Inc.", "version": "1.0", "date": "01/01/2024"},
                 "baseboard": {"manufacturer": "Dell Inc.", "product": "0X", "version": "A00", "serial": "/X/"},
                 "chassis": {"manufacturer": "Dell Inc."}, "disk": {"serial": "S1", "model": "SAMSUNG MZVL2512HCJQ"}},
}


class Domain(unittest.TestCase):
    def test_com1_is_a_16550_bound_to_the_telemetry_socket(self):
        for plain in (False, True):
            xml = render_domain.render(PERSONA, "win11-sandbox", plain, "/var/dockge/sandbox/vms/win11-sandbox.qcow2")
            self.assertTrue(winsbx.domain_has_telemetry(xml, "win11-sandbox"))
            self.assertIn("<target type='isa-serial' port='0'>", xml)
            self.assertNotIn("virtio", xml.lower())                    # still no virtio device (decoy realism)
            self.assertEqual(xml.count("<interface "), 1)              # the port adds no network device
            self.assertNotIn("<channel", xml)

    def test_both_sides_name_the_same_socket(self):
        self.assertEqual(render_domain.TELEMETRY_SOCKET, winsbx.TELEMETRY_SOCKET)
        self.assertEqual(str(winsbx.telemetry_socket("win10-sandbox")), "/var/lib/libvirt/qemu/apiary-telemetry-win10-sandbox.sock")
        self.assertFalse(winsbx.domain_has_telemetry("<domain><serial type='file'><source path='/x'/></serial></domain>", "win11-sandbox"))


class RebootOption(unittest.TestCase):
    def test_reboot_fields_are_bounded(self):
        a = winsbx.normalize_automation({"name": "r", "actions": {"reboot": True}, "timing": {"reboot_after_seconds": 45}})
        self.assertEqual((a["reboot"], a["reboot_after_seconds"]), (True, 45))
        self.assertEqual(winsbx.normalize_automation({"name": "r", "actions": {}})["reboot_after_seconds"], 60)
        self.assertFalse(winsbx.normalize_automation({"name": "r", "actions": {}})["reboot"])
        for bad in (5, 601):
            with self.assertRaises(winsbx.RunOptionError):
                winsbx.normalize_automation({"name": "r", "actions": {"reboot": True}, "timing": {"reboot_after_seconds": bad}})


class Orchestrator(unittest.TestCase):
    text = (HERE / "guest-orchestrator.ps1").read_text(encoding="utf-8-sig")

    def test_collector_starts_at_every_logon_after_the_clear(self):
        t = self.text
        self.assertLess(t.index("Build-Telemetry\n    TryStep \"sysmon_clear\""), t.index("\nStart-Telemetry\n"))
        self.assertIn("/r:System.Xml.dll", t)
        self.assertIn('"$analysisDir\\telemetry.cs"', t)

    def test_resume_is_taken_once_and_the_sample_is_not_started_again(self):
        t = self.text
        self.assertIn('Move-Item -LiteralPath $resumePath -Destination "$analysisDir\\resume.done.json"', t)
        launch = t.index("# ---- launch")
        self.assertIn("if (-not $resume) {", t[launch:launch + 200])
        self.assertIn("Restart-Computer -Force", t)
        self.assertRegex(t, r"\$cfg\.reboot -and \$boot -eq 1")

    def test_export_carries_record_ids(self):
        self.assertIn("rid = $_.RecordId", self.text)

    def test_the_collector_never_reads_the_port(self):
        cs = (HERE / "guest-telemetry.cs").read_text(encoding="utf-8")
        self.assertNotRegex(cs, r"\.Read(Line|Byte|Char|Existing|To)?\(")
        self.assertNotIn("DataReceived", cs)
        self.assertNotRegex(cs, r"System\.Net|Socket|WebClient|HttpClient")


class ReplayExtra(unittest.TestCase):
    def test_runner_hands_only_gaps_to_the_replay_when_live(self):
        import run_sample  # noqa: E402
        behaviour = {"process_tree": [{"pid": 1, "image": "C:\\a.exe", "started_at": "2026-12-05T06:00:00Z"}], "files_written": []}
        sysmon = [{"id": 1, "rid": 1, "time": "2026-12-05T06:00:00Z", "data": {"ProcessId": "1", "Image": "C:\\a.exe"}},
                  {"id": 11, "rid": 2, "time": "2026-12-05T06:00:01Z", "data": {"TargetFilename": "C:\\b", "Image": "C:\\a.exe"}}]
        live = [{"k": "proc", "rid": 1, "eid": 1, "t": 1.0}]
        gaps = run_sample.replay_extra(sysmon, live, behaviour)
        self.assertEqual([(e["rid"], e["source"]) for e in gaps], [(2, "sysmon")])   # sandbox/live is beside this tree
        self.assertEqual(run_sample.replay_extra(sysmon, [], behaviour)[0]["k"], "proc")


class ExportsTelemetry(unittest.TestCase):
    def test_the_result_carries_the_telemetry_record(self):
        import tempfile
        import export_result  # noqa: E402
        with tempfile.TemporaryDirectory() as tmp:
            record = {"enabled": True, "delivered": True, "crosscheck": {"matched": 3}}
            (Path(tmp) / "extra.json").write_text(json.dumps({"telemetry": record}))
            self.assertEqual(export_result.merge_extra({}, Path(tmp))["telemetry"], record)


if __name__ == "__main__":
    unittest.main()
