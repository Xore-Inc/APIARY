"""#4654: capture telemetry is collected, and never lands with the events."""

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
FILEBEATS = [
    "swarm/stacks/elk/configs/filebeat.yml",
    "arcane/home/honeypot-elk/analysis/filebeat.yml",
]


class CaptureStatsTest(unittest.TestCase):
    def test_capture_rule_is_first(self) -> None:
        for path in FILEBEATS:
            config = yaml.safe_load((ROOT / path).read_text())
            first = config["output.elasticsearch"]["indices"][0]
            self.assertTrue(first["index"].startswith("capture-stats-v1-"), path)

    def test_suricata_writes_the_counters(self) -> None:
        conf = yaml.safe_load((ROOT / "vps/suricata/suricata.yaml").read_text())
        types = [t for out in conf["outputs"] if "eve-log" in out for t in out["eve-log"]["types"]]
        self.assertIn("stats", [name for t in types for name in t])
        self.assertEqual(conf["stats"]["interval"], 60)

    def test_both_zeek_collectors_estimate_loss(self) -> None:
        for path in ("vps/zeek/local.zeek", "swarm/stacks/elk/configs/local.zeek"):
            text = (ROOT / path).read_text()
            self.assertIn("@load policy/misc/capture-loss", text)
            # Its notices go to the event indices and would read as a live sensor.
            self.assertIn("Notice::ignored_types", text)


if __name__ == "__main__":
    unittest.main()
