"""The edge's connection monitor keeps no text of syslog messages (#4656)."""

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


class SyslogText(unittest.TestCase):
    def test_the_message_is_left_out_of_syslog_log(self) -> None:
        stack = yaml.safe_load((ROOT / "swarm/stacks/vps-capture/stack.yml").read_text())
        command = stack["services"]["zeek"]["command"]
        code = command[command.index("-e") + 1]
        self.assertIn("Log::remove_default_filter(Syslog::LOG)", code)
        self.assertIn('$$exclude=set("message")', code)


if __name__ == "__main__":
    unittest.main()
