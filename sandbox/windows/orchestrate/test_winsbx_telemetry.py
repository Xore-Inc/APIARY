"""#4370: the Windows guest's live telemetry channel and the reboot action,
runner side: the domain's COM1 (no virtio, no network device added), the
socket path both sides agree on, the automation profile's reboot fields, the
orchestrator's collector start, resume step and record ids in the export."""

import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import winsbx  # noqa: E402

# The repository's live view, never the one installed on a sandbox host (#4172).
winsbx.LIBEXEC = Path("/nonexistent/libexec")

spec = importlib.util.spec_from_file_location(
    "render_domain", HERE.parent / "setup" / "render-domain.py"
)
render_domain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render_domain)

PERSONA = {
    "os": "win11",
    "seed": 1,
    "timezone": "Pacific Standard Time",
    "hardware": {
        "screen": "1920x1080",
        "memory_gib": 8,
        "vcpus": 4,
        "system": {
            "manufacturer": "Dell Inc.",
            "product": "OptiPlex 7090",
            "serial": "ABC",
            "uuid": "4c4c4544-0000-1000-8000-000000000000",
            "family": "OptiPlex",
        },
        "bios": {"vendor": "Dell Inc.", "version": "1.0", "date": "01/01/2024"},
        "baseboard": {
            "manufacturer": "Dell Inc.",
            "product": "0X",
            "version": "A00",
            "serial": "/X/",
        },
        "chassis": {"manufacturer": "Dell Inc."},
        "disk": {"serial": "S1", "model": "SAMSUNG MZVL2512HCJQ"},
    },
}


class Domain(unittest.TestCase):
    def test_com1_is_a_16550_bound_to_the_telemetry_socket(self):
        for plain in (False, True):
            xml = render_domain.render(
                PERSONA, "win11-sandbox", plain, "/var/dockge/sandbox/vms/win11-sandbox.qcow2"
            )
            self.assertTrue(winsbx.domain_has_telemetry(xml, "win11-sandbox"))
            self.assertIn("<target type='isa-serial' port='0'>", xml)
            self.assertNotIn("virtio", xml.lower())  # still no virtio device (decoy realism)
            self.assertEqual(xml.count("<interface "), 1)  # the port adds no network device
            self.assertNotIn("<channel", xml)

    def test_both_sides_name_the_same_socket(self):
        self.assertEqual(render_domain.TELEMETRY_SOCKET, winsbx.TELEMETRY_SOCKET)
        self.assertEqual(
            str(winsbx.telemetry_socket("win10-sandbox")),
            "/var/lib/libvirt/qemu/apiary-telemetry-win10-sandbox.sock",
        )
        self.assertFalse(
            winsbx.domain_has_telemetry(
                "<domain><serial type='file'><source path='/x'/></serial></domain>", "win11-sandbox"
            )
        )


class RebootOption(unittest.TestCase):
    def test_reboot_fields_are_bounded(self):
        a = winsbx.normalize_automation(
            {"name": "r", "actions": {"reboot": True}, "timing": {"reboot_after_seconds": 45}}
        )
        self.assertEqual((a["reboot"], a["reboot_after_seconds"]), (True, 45))
        self.assertEqual(
            winsbx.normalize_automation({"name": "r", "actions": {}})["reboot_after_seconds"], 60
        )
        self.assertFalse(winsbx.normalize_automation({"name": "r", "actions": {}})["reboot"])
        for bad in (5, 601):
            with self.assertRaises(winsbx.RunOptionError):
                winsbx.normalize_automation(
                    {
                        "name": "r",
                        "actions": {"reboot": True},
                        "timing": {"reboot_after_seconds": bad},
                    }
                )


class RebootCountdown(unittest.TestCase):
    """#4431: the live controller's session end includes the reboot's 120 s."""

    text = (HERE / "run_sample.py").read_text(encoding="utf-8")

    def test_the_runner_hands_the_reboot_allowance_to_the_controller(self):
        self.assertIn(
            "reboot_allowance=winsbx.REBOOT_ALLOWANCE_SECONDS if reboot else 0", self.text
        )
        self.assertIn('"reboot_allowance": int(reboot_allowance)', self.text)
        self.assertRegex(self.text, r'"--reboot-allowance",\s+str\(facts\["reboot_allowance"\]\)')


class Orchestrator(unittest.TestCase):
    text = (HERE / "guest-orchestrator.ps1").read_text(encoding="utf-8-sig")

    def test_collector_starts_at_every_logon_after_the_clear(self):
        t = self.text
        self.assertLess(
            t.index('Build-Telemetry\n    Set-SysmonConfig\n    TryStep "sysmon_clear"'),
            t.index("\nStart-Telemetry\n"),
        )
        self.assertIn("/r:System.Xml.dll", t)
        self.assertIn('"$analysisDir\\telemetry.cs"', t)

    def test_resume_is_taken_once_and_the_sample_is_not_started_again(self):
        t = self.text
        self.assertIn(
            'Move-Item -LiteralPath $resumePath -Destination "$analysisDir\\resume.done.json"', t
        )
        launch = t.index("# ---- launch")
        self.assertIn("if (-not $resume) {", t[launch : launch + 200])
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

        behaviour = {
            "process_tree": [
                {"pid": 1, "image": "C:\\a.exe", "started_at": "2026-12-05T06:00:00Z"}
            ],
            "files_written": [],
        }
        sysmon = [
            {
                "id": 1,
                "rid": 1,
                "time": "2026-12-05T06:00:00Z",
                "data": {"ProcessId": "1", "Image": "C:\\a.exe"},
            },
            {
                "id": 11,
                "rid": 2,
                "time": "2026-12-05T06:00:01Z",
                "data": {"TargetFilename": "C:\\b", "Image": "C:\\a.exe"},
            },
        ]
        live = [{"k": "proc", "rid": 1, "eid": 1, "t": 1.0}]
        gaps = run_sample.replay_extra(sysmon, live, behaviour)
        self.assertEqual(
            [(e["rid"], e["source"]) for e in gaps], [(2, "sysmon")]
        )  # sandbox/live is beside this tree
        self.assertEqual(run_sample.replay_extra(sysmon, [], behaviour)[0]["k"], "proc")


class ExportsTelemetry(unittest.TestCase):
    def test_the_result_carries_the_telemetry_record(self):
        import tempfile

        import export_result  # noqa: E402

        with tempfile.TemporaryDirectory() as tmp:
            record = {"enabled": True, "delivered": True, "crosscheck": {"matched": 3}}
            (Path(tmp) / "extra.json").write_text(json.dumps({"telemetry": record}))
            self.assertEqual(export_result.merge_extra({}, Path(tmp))["telemetry"], record)

    def test_the_result_carries_the_actions_and_who_drove(self):
        """#4370: the report's Actions page reads them from the stored result."""
        import tempfile

        import export_result  # noqa: E402

        with tempfile.TemporaryDirectory() as tmp:
            actions = [
                {
                    "seq": 1,
                    "t": 1.0,
                    "actor": "system",
                    "by": "system",
                    "action": "session",
                    "detail": {"drives": "automation"},
                },
                {
                    "seq": 2,
                    "t": 9.0,
                    "actor": "rachel",
                    "by": "analyst",
                    "action": "take-control",
                    "detail": {"signal_sent": True},
                },
            ]
            profile = {"name": "Installer", "actions": {"click_dialogs": True}}
            (Path(tmp) / "extra.json").write_text(
                json.dumps(
                    {"actions": actions, "control_mode": "hybrid", "automation_profile": profile}
                )
            )
            got = export_result.merge_extra({}, Path(tmp))
            self.assertEqual(
                (got["actions"], got["control_mode"], got["automation_profile"]),
                (actions, "hybrid", profile),
            )


class FullCaptureSysmon(unittest.TestCase):
    """#4370 (full capture, 2026-12-05): the run's Sysmon configuration, staged and applied per run."""

    def test_the_configuration_logs_everything_but_never_blocks(self):
        import xml.etree.ElementTree as ET

        root = ET.parse(HERE / "sysmon-full.xml").getroot()  # noqa: S314 - repository fixture
        self.assertEqual(root.get("schemaversion"), "4.90")
        self.assertEqual(root.findtext("DnsLookup"), "False")
        rules = {el.tag: el for el in root.iter() if el.get("onmatch")}
        for tag in (
            "ProcessCreate",
            "ProcessTerminate",
            "NetworkConnect",
            "FileCreate",
            "RegistryEvent",
            "DnsQuery",
            "FileCreateStreamHash",
            "FileDeleteDetected",
            "PipeEvent",
            "WmiEvent",
            "CreateRemoteThread",
            "ProcessTampering",
        ):
            self.assertEqual(
                (rules[tag].get("onmatch"), len(list(rules[tag]))), ("exclude", 0), tag
            )  # nothing excluded
        for tag in (
            "FileBlockExecutable",
            "FileBlockShredding",
            "FileDelete",
            "ImageLoad",
            "ClipboardChange",
        ):
            self.assertEqual(
                (rules[tag].get("onmatch"), len(list(rules[tag]))), ("include", 0), tag
            )  # nothing logged or blocked
        self.assertIn("lsass.exe", ET.tostring(rules["ProcessAccess"], encoding="unicode"))

    def test_the_job_carries_its_hash_and_the_orchestrator_checks_it(self):
        job = winsbx.sysmon_job()
        import hashlib

        self.assertEqual(
            job["sha256"], hashlib.sha256((HERE / "sysmon-full.xml").read_bytes()).hexdigest()
        )
        self.assertEqual(job["config"], "C:\\Analysis\\sysmon-full.xml")
        self.assertEqual(job["log_max_bytes"] % 65536, 0)
        t = (HERE / "guest-orchestrator.ps1").read_text(encoding="utf-8")
        self.assertIn("$sha -ne [string]$sysmonJob.sha256", t)
        self.assertIn("-accepteula -c $cfgPath", t)
        self.assertIn("wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:$max", t)
        self.assertIn('"--export `"$logs\\sysmon-events.jsonl`" --max $exportMax"', t)

    def test_the_collector_paces_and_exports(self):
        cs = (HERE / "guest-telemetry.cs").read_text(encoding="utf-8")
        sys.path.insert(0, str(HERE.parent.parent / "live"))
        import guest_telemetry

        self.assertIn("const int MaxFramesPerSecond = 1000;", cs)
        self.assertIn(
            'Pace();\n        Send("{\\"k\\":\\"evs\\",\\"e\\":[" + events.ToString() + "]}");', cs
        )
        self.assertIn("const int MaxBatchBytes = 60000;", cs)
        self.assertLess(60000 + 4096, guest_telemetry.MAX_JSON)
        self.assertIn("if (exportPath != null) return Export(exportPath, exportMax);", cs)
        sys.path.insert(0, str(HERE.parent.parent / "live"))
        import guest_telemetry

        self.assertLess(1000, guest_telemetry.LINES_PER_SEC)

    def test_the_sysmon_logs_have_their_own_copy_cap(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            src, dest = Path(tmp) / "src", Path(tmp) / "dest"
            src.mkdir()
            (src / "sysmon-events.jsonl").write_bytes(b"x" * (winsbx.MAX_LOG_FILE + 10))
            (src / "other.log").write_bytes(b"x" * (winsbx.MAX_LOG_FILE + 10))
            stats = winsbx.safe_copy_tree(src, dest)
            self.assertEqual((stats["copied"], stats["skipped_size"]), (1, 1))
            self.assertTrue((dest / "sysmon-events.jsonl").exists())


class Baselines(unittest.TestCase):
    """#4400: every image has its measured baseline, and it never names the sample's own launcher or our tooling."""

    def test_every_image_has_a_baseline(self):
        sys.path.insert(0, str(HERE.parent.parent / "live"))
        import guest_telemetry

        for image in winsbx.IMAGES:
            path = winsbx.baseline_path(image)
            self.assertIsNotNone(path, image)
            data = json.loads(path.read_text())
            self.assertEqual(data["image"], image)
            b = guest_telemetry.Baseline(data)
            self.assertTrue(b.image("C:\\Windows\\System32\\svchost.exe"), image)
            for entry in data["processes"]:
                self.assertNotRegex(
                    entry["image"] + " " + entry["cmd"],
                    r"\\analysis\\|devsyncsvc|open-link|wevtutil|autorunsc",
                    image,
                )


class SampleScope(unittest.TestCase):
    """#4400: the behaviour, techniques and capped lists put the sample's tree first."""

    def test_sample_first_and_techniques_from_the_tree_only(self):
        run = "83fbc9b1d450bdf9.exe"
        exe = "C:\\Users\\s\\Downloads\\" + run
        events = [
            {
                "id": 13,
                "rid": i,
                "time": "t",
                "data": {
                    "EventType": "SetValue",
                    "Image": "C:\\Windows\\explorer.exe",
                    "TargetObject": f"HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\noise{i}",
                },
            }
            for i in range(winsbx.MAX_LIST + 20)
        ]
        events.append(
            {
                "id": 1,
                "rid": 9000,
                "time": "t",
                "data": {"ProcessId": "9", "ProcessGuid": "{9}", "Image": exe, "CommandLine": run},
            }
        )
        events.append(
            {
                "id": 13,
                "rid": 9001,
                "time": "t",
                "data": {
                    "ProcessId": "9",
                    "ProcessGuid": "{9}",
                    "Image": exe,
                    "EventType": "SetValue",
                    "TargetObject": "HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Proof",
                    "Details": "x",
                },
            }
        )
        origins = ["system"] * (winsbx.MAX_LIST + 20) + ["sample", "sample"]
        b = winsbx.behaviour_from_sysmon(events, run, origins)
        self.assertEqual(len(b["registry_changes"]), winsbx.MAX_LIST)
        self.assertIn("Run\\Proof", b["registry_changes"][0])
        self.assertEqual([t["id"] for t in b["behaviour"]["techniques"]], ["T1547.001"])
        self.assertEqual(b["behaviour"]["tags"], ["persistence"])
        self.assertEqual(b["process_tree"][0]["origin"], "sample")
        # The same noise without the sample: no technique, no tag.
        b2 = winsbx.behaviour_from_sysmon(events[:-2], run, origins[:-2])
        self.assertEqual((b2["behaviour"]["techniques"], b2["behaviour"]["tags"]), ([], []))

    def test_the_export_takes_the_samples_techniques(self):
        import tempfile

        import export_result

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "extra.json").write_text(
                json.dumps(
                    {
                        "behaviour": {
                            "techniques": [{"id": "T1547.001", "name": "Run keys", "evidence": "x"}]
                        }
                    }
                )
            )
            got = export_result.merge_extra(
                {"techniques": [], "risk_score": 5, "risk_level": "low"}, Path(tmp)
            )
        self.assertEqual([t["id"] for t in got["techniques"]], ["T1547.001"])
        self.assertEqual((got["risk_score"], got["risk_level"]), (30, "medium"))

    def test_the_sandboxs_own_script_blocks_are_not_iocs(self):
        import extract_iocs

        self.assertTrue(extract_iocs.own_script("C:\\Analysis\\orchestrator.ps1", False))
        self.assertTrue(extract_iocs.own_script("C:\\Users\\s\\Downloads\\open-link.ps1", True))
        self.assertFalse(extract_iocs.own_script("C:\\Users\\s\\Downloads\\open-link.ps1", False))
        self.assertFalse(
            extract_iocs.own_script("C:\\Users\\s\\Downloads\\e3b0c44298fc1c14.ps1", True)
        )
        self.assertFalse(extract_iocs.own_script("", True))

    def test_iocs_read_the_json_export(self):
        import tempfile

        import extract_iocs

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sysmon-events.jsonl"
            path.write_text(
                "\n".join(
                    json.dumps(e)
                    for e in [
                        {"id": 22, "data": {"QueryName": "c2.example", "Image": "a.exe"}},
                        {
                            "id": 3,
                            "data": {
                                "DestinationIp": "198.51.100.7",
                                "DestinationPort": "443",
                                "Image": "a.exe",
                            },
                        },
                        {"id": 3, "data": {"DestinationIp": "10.10.10.1", "Image": "a.exe"}},
                    ]
                )
                + "\nnot json\n"
            )
            got = extract_iocs.parse_sysmon_jsonl(path)
        self.assertEqual(
            (got["dns_domains"], got["remote_ips"]), (["c2.example"], ["198.51.100.7"])
        )


if __name__ == "__main__":
    unittest.main()
