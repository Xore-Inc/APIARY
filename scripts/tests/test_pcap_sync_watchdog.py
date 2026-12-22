#!/usr/bin/env python3
"""scripts/pcap-sync-watchdog.sh against a fake `docker` on PATH (#4353, #4918).

pcap-sync is the swarm service elk_pcap-sync. The watchdog must never start or
restart a container: two copiers made Arkime import every pcap twice on
2026-12-20."""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "pcap-sync-watchdog.sh"

FAKE_DOCKER = r"""#!/usr/bin/env bash
printf '%s\n' "$*" >> "$CALL_LOG"
case "$1 $2" in
  "service inspect") [ "$HAS_SERVICE" = 1 ] || exit 1; echo '[]' ;;
  "service update") exit 0 ;;
esac
exit 0
"""


class PcapSyncWatchdogTest(unittest.TestCase):
    def run_watchdog(self, *, has_service: bool, wedged: bool) -> tuple[int, str, list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "bin").mkdir()
            docker = t / "bin" / "docker"
            docker.write_text(FAKE_DOCKER, encoding="utf-8")
            docker.chmod(0o755)
            src, dst = t / "src", t / "dst"
            src.mkdir()
            dst.mkdir()
            now = time.time()
            (src / "log.pcap.1").write_bytes(b"x")
            os.utime(src / "log.pcap.1", (now - 60, now - 60))
            (dst / "log.pcap.0").write_bytes(b"x")
            age = 3 * 3600 if wedged else 60
            os.utime(dst / "log.pcap.0", (now - age, now - age))
            calls = t / "calls"
            calls.touch()
            env = dict(os.environ)
            env.update(
                PATH=f"{t / 'bin'}:{env['PATH']}",
                CALL_LOG=str(calls),
                HAS_SERVICE="1" if has_service else "0",
                PCAP_SRC=str(src),
                PCAP_DST=str(dst),
            )
            proc = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True, env=env)
            return proc.returncode, proc.stdout, calls.read_text().splitlines()

    @staticmethod
    def touched_container(calls: list[str]) -> list[str]:
        return [c for c in calls if c.split()[0] in ("start", "restart")]

    def test_healthy_flow_changes_nothing(self) -> None:
        code, out, calls = self.run_watchdog(has_service=True, wedged=False)
        self.assertEqual(code, 0)
        self.assertEqual(self.touched_container(calls), [])
        self.assertNotIn("service update", "\n".join(calls))
        self.assertIn("elk_pcap-sync running", out)

    def test_wedged_forces_a_new_task(self) -> None:
        code, out, calls = self.run_watchdog(has_service=True, wedged=True)
        self.assertEqual(code, 0)
        self.assertEqual(self.touched_container(calls), [])
        updates = [c for c in calls if c.startswith("service update")]
        self.assertEqual(len(updates), 1)
        self.assertIn("--force", updates[0])
        self.assertIn("elk_pcap-sync", updates[0])

    def test_without_the_service_nothing_happens(self) -> None:
        code, out, calls = self.run_watchdog(has_service=False, wedged=True)
        self.assertEqual(code, 0)
        self.assertEqual(calls, ["service inspect elk_pcap-sync"])
        self.assertIn("nothing to do", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
