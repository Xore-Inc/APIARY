"""The arkime-capture healthcheck fails when capture stops indexing (#4908, #3170)."""

import os
import pathlib
import subprocess
import tempfile
import time
import unittest

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

ROOT = pathlib.Path(__file__).resolve().parents[2]


def check(path: str) -> str:
    services = yaml.safe_load((ROOT / path).read_text())["services"]
    kind, script = services["arkime-capture"]["healthcheck"]["test"]
    assert kind == "CMD-SHELL"
    return script.replace("$$", "$")


@unittest.skipUnless(yaml, "PyYAML missing")
class ArkimeHealthTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        for d in ("raw", "tmp", "bin"):
            (self.dir / d).mkdir()
        (self.dir / "secret").write_text("user:pass")
        self.fake("pgrep", "exit 0")
        self.indexed(1000)

    def fake(self, name: str, body: str) -> None:
        f = self.dir / "bin" / name
        f.write_text(f"#!/bin/sh\n{body}\n")
        f.chmod(0o755)

    def indexed(self, epoch: int) -> None:
        self.fake("curl", f'cat >/dev/null; echo \'{{"name":"/opt/arkime/raw/log.pcap.{epoch}"}}\'')

    def raw(self, epoch: int) -> None:
        (self.dir / "raw" / f"log.pcap.{epoch}").touch()

    def run_check(self) -> int:
        script = check("swarm/stacks/elk/stack.yml")
        script = script.replace("/tmp/", f"{self.dir}/tmp/")
        script = script.replace("ls /opt/arkime/raw", f"ls {self.dir}/raw")
        script = script.replace("/run/secrets/arkime_es_basic_auth", f"{self.dir}/secret")
        env = {**os.environ, "PATH": f"{self.dir}/bin:{os.environ['PATH']}"}
        return subprocess.run(["sh", "-c", script], env=env, timeout=20).returncode

    def age(self, seconds: int) -> None:
        then = time.time() - seconds
        os.utime(self.dir / "tmp" / ".arkime-indexed", (then, then))

    def test_dead_process_fails(self):
        self.fake("pgrep", "exit 1")
        self.assertNotEqual(self.run_check(), 0)

    def test_up_to_date_and_quiet_network_are_healthy(self):
        self.raw(1030)
        self.assertEqual(self.run_check(), 0)
        self.age(7200)
        self.assertEqual(self.run_check(), 0)

    def test_a_stalled_index_fails_after_an_hour_not_before(self):
        self.raw(5000)
        self.assertEqual(self.run_check(), 0)
        self.age(1800)
        self.assertEqual(self.run_check(), 0)
        self.age(3700)
        self.assertNotEqual(self.run_check(), 0)

    def test_a_backlog_that_shrinks_is_healthy(self):
        self.raw(5000)
        self.run_check()
        self.age(3700)
        self.indexed(2000)
        self.assertEqual(self.run_check(), 0)
        self.assertEqual(self.run_check(), 0)

    def test_elasticsearch_trouble_is_no_verdict(self):
        self.raw(5000)
        self.run_check()
        self.age(3700)
        self.fake("curl", "exit 7")
        self.assertEqual(self.run_check(), 0)
        self.fake("curl", 'cat >/dev/null; echo "{}"')
        self.assertEqual(self.run_check(), 0)

    def test_no_comment_swallows_the_legacy_check(self):
        script = check("arcane/home/honeypot-elk/compose.yml")
        live = [line for line in script.splitlines() if not line.lstrip().startswith("#")]
        self.assertIn("arkime_files_v30/_search", "\n".join(live))
        self.assertGreater(len(live), 5)


if __name__ == "__main__":
    unittest.main()
