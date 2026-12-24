"""vps/test-services.sh asks the routes and tasks that exist, not a fixed list (#4877)."""

import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
ROUTES = """
http:
  routers:
    # old: rule: "Host(`gone.example.test`)"
    a: {rule: "Host(`up.example.test`)"}
    b: {rule: "Host(`down.example.test`) && PathPrefix(`/x`)"}
    c: {rule: "Host(`rust.example.test`)"}
"""
CURL = """#!/bin/sh
for last; do :; done
case "$last" in *up.example*) printf 302;; *example*) printf 502;; *) printf 200;; esac
"""
DOCKER = """#!/bin/sh
# Only the task list is faked; the Suricata check finds nothing and skips.
[ "$1 $2" = "ps -a" ] || exit 1
printf 'edge_a\\trunning\\tUp 2 days (healthy)\\n'
printf 'edge_a\\texited\\tExited (0) 3 days ago\\n'
printf 'edge_b\\trunning\\tUp 2 days (unhealthy)\\n'
"""


class VpsServiceTest(unittest.TestCase):
    def test_routes_and_tasks_decide(self):
        with tempfile.TemporaryDirectory() as tmp:
            vps = pathlib.Path(tmp)
            (vps / "traefik").mkdir()
            (vps / "traefik/dynamic.yml").write_text(ROUTES)
            (vps / "bin").mkdir()
            for name, body in (
                ("curl", CURL),
                ("docker", DOCKER),
                ("timeout", "#!/bin/sh\nexit 1\n"),
            ):
                (vps / "bin" / name).write_text(body)
                (vps / "bin" / name).chmod(0o755)
            script = vps / "test-services.sh"
            script.write_text((ROOT / "vps/test-services.sh").read_text())
            run = subprocess.run(
                ["bash", str(script)],
                env={"PATH": f"{vps}/bin:/usr/bin:/bin"},
                capture_output=True,
                text=True,
                timeout=60,
            )
        lines = [line.split("m", 1)[-1] for line in run.stdout.splitlines()]
        state = {
            name: next((line.split("[")[1][:4] for line in lines if name in line), None)
            for name in (
                "up.example",
                "down.example",
                "rust.example",
                "gone.example",
                "edge_a",
                "edge_b",
            )
        }
        self.assertEqual(
            state,
            {
                "up.example": "PASS",
                "down.example": "FAIL",
                "rust.example": "SKIP",
                "gone.example": None,
                "edge_a": "PASS",
                "edge_b": "FAIL",
            },
        )
        self.assertNotEqual(run.returncode, 0)


if __name__ == "__main__":
    unittest.main()
