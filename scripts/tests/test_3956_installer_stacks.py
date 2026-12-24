"""#3956: the homeserver installer starts no copy of a swarm stack.

What runs as a stack is checked with require_stack; only the one-time setup
containers and the tanner daemon still start with Compose.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ops/swarm"))
import module_pins  # noqa: E402

TEXT = (ROOT / "scripts/install-homeserver.sh").read_text(encoding="utf-8")


def function(name: str) -> str:
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", TEXT, re.M | re.S)
    assert match, name
    return match.group(0)


def require_stack(services: str) -> subprocess.CompletedProcess:
    """Runs the real function against a fake `docker service ls`."""
    docker = """docker() {
      case "$*" in
        *Replicas*) printf '%s\\n' "$SERVICES" ;;
        *) printf '%s\\n' "$SERVICES" | cut -d' ' -f1 ;;
      esac
    }
    """
    return subprocess.run(
        ["bash", "-uc", docker + function("require_stack") + "require_stack demo"],
        env={"PATH": os.environ["PATH"], "SERVICES": services, "STACK_WAIT_SECONDS": "0"},
        capture_output=True,
        text=True,
    )


class RequireStackTest(unittest.TestCase):
    def test_missing_stack_names_the_command(self) -> None:
        result = require_stack("")
        self.assertEqual(result.returncode, 1)
        self.assertIn("ops/swarm/stackctl.py ensure demo", result.stderr)

    def test_incomplete_stack_fails(self) -> None:
        result = require_stack("demo_a 1/1\ndemo_b 0/1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("demo_b 0/1", result.stderr)
        self.assertNotIn("demo_a", result.stderr)

    def test_complete_stack_passes(self) -> None:
        # A service scaled to zero on purpose is complete.
        result = require_stack("demo_a 2/2\ndemo_b 1/1 (max 1 per node)\ndemo_c 0/0")
        self.assertEqual(result.returncode, 0, result.stderr)


class InstallerTest(unittest.TestCase):
    def test_no_compose_copy_is_started(self) -> None:
        code = "\n".join(ln for ln in TEXT.splitlines() if not ln.lstrip().startswith("#"))
        self.assertNotIn("--profile", code)
        self.assertNotRegex(code, r"docker (restart|logs|exec) hp-")

    def test_required_stacks_exist(self) -> None:
        names = set(re.findall(r"require_stack ([a-z][a-z0-9-]+)", TEXT))
        self.assertIn("elasticsearch", names)
        self.assertIn("keycloak", names)
        here = {p.parent.name for p in (ROOT / "swarm/stacks").glob("*/stack.yml")}
        self.assertEqual(names - here - set(module_pins.stacks(ROOT)), set())

    def test_every_step_function_is_defined_and_used(self) -> None:
        used = set(re.findall(r'^\s*run_step \S+ "(?:[^"\\]|\\.)*" (step_\w+)', TEXT, re.M))
        defined = set(re.findall(r"^(step_\w+)\(\)", TEXT, re.M))
        self.assertEqual(used - defined, set())


if __name__ == "__main__":
    unittest.main()
