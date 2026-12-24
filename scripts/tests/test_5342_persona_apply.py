"""honeypot-init's persona step runs only from the apiary-sensors commit it is pinned at (#5342)."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "arcane/home/honeypot-init/persona-apply.sh"
WANT = "a" * 40


class PersonaApplyTest(unittest.TestCase):
    def run_with(self, head: str | None, want: str = WANT) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as tmp:
            stack = Path(tmp)
            (stack / "personas").mkdir()
            (stack / "personas/apply_personas.py").write_text("print('APPLIED')\n")
            if head is not None:
                (stack / ".git").mkdir()
                (stack / ".git/HEAD").write_text(head + "\n")
            pin = stack / "pin"
            pin.write_text(want + "\n")
            return subprocess.run(
                ["sh", str(SCRIPT)],
                env={"PATH": "/usr/bin:/bin", "STACK_ROOT": tmp, "PIN": str(pin)},
                capture_output=True,
                text=True,
            )

    def test_the_pinned_commit_runs(self) -> None:
        result = self.run_with(WANT)
        self.assertEqual((result.returncode, result.stdout), (0, "APPLIED\n"), result.stderr)

    def test_everything_else_is_refused(self) -> None:
        for head, want in (
            ("b" * 40, WANT),
            ("ref: refs/heads/main", WANT),
            ("", WANT),
            (None, WANT),
            (None, ""),
        ):
            with self.subTest(head=head, want=want):
                result = self.run_with(head, want)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("APPLIED", result.stdout)


if __name__ == "__main__":
    unittest.main()
