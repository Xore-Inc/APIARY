"""#4890: every run of payload-samples-store-sync.sh removes its work directory."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/payload-samples-store-sync.sh"


class PayloadStoreWorkDirTest(unittest.TestCase):
    def run_script(self, exit_code: int):
        with tempfile.TemporaryDirectory() as temporary:
            tmp = Path(temporary)
            bin_dir, run_dir, root = tmp / "bin", tmp / "run", tmp / "root"
            for directory in (bin_dir, run_dir, root):
                directory.mkdir()
            (tmp / "pass").write_text("x")
            # Commands the script needs on the host, reduced to what it reads.
            for name, body in {
                "docker": "echo '{}'",
                "mountpoint": "exit 0",
                "ionice": 'shift; exec "$@"',
            }.items():
                (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n")
                (bin_dir / name).chmod(0o755)
            (root / "payload-samples-store.py").write_text(
                "import os, sys\n"
                "work = sys.argv[sys.argv.index('--work') + 1]\n"
                "print(sorted(os.listdir(work)))\n"
                f"sys.exit({exit_code})\n"
            )
            # The root check and the fixed /run path are the only parts a test
            # cannot satisfy.
            text = SCRIPT.read_text()
            for old, new in (("[[ $EUID -eq 0 ]]", "true"), ("/run/apiary", f"{run_dir}/apiary")):
                self.assertIn(old, text)
                text = text.replace(old, new)
            copy = tmp / "sync.sh"
            copy.write_text(text)
            result = subprocess.run(
                ["bash", str(copy)],
                env={
                    **os.environ,
                    "PATH": f"{bin_dir}:{os.environ['PATH']}",
                    "PAYLOAD_STORE_ROOT": str(root),
                    "PAYLOAD_STORE_MOUNT": str(tmp),
                    "PAYLOAD_STORE_PASSFILE": str(tmp / "pass"),
                    "PAYLOAD_STORE_EVIDENCE": str(tmp / "evidence"),
                    "PAYLOAD_STORE_WORKER": "stub",
                },
                capture_output=True,
                text=True,
            )
            return result, list(run_dir.iterdir())

    def test_work_dir_is_removed_and_the_exit_code_kept(self) -> None:
        for exit_code in (0, 3):
            with self.subTest(exit_code=exit_code):
                result, left = self.run_script(exit_code)
                self.assertEqual(result.returncode, exit_code, result.stderr)
                self.assertIn("['inventory.json', 'yara.json']", result.stdout)
                self.assertEqual(left, [])


if __name__ == "__main__":
    unittest.main()
