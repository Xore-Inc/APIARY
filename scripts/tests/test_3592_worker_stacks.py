"""#3592: the services adapter of apiary-backend knows the services the stacks declare."""

from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ops/swarm"))
import module_pins  # noqa: E402


def swarm_services() -> dict[str, str]:
    """SWARM_SERVICES of the pinned adapter, read as data and never executed."""
    commit = module_pins.lock(ROOT)["apiary-backend"]["commit"]
    code = module_pins.show("apiary-backend", commit, "services-adapter/services-adapter.py")
    for node in ast.parse(code).body:
        targets = node.targets if isinstance(node, ast.Assign) else [getattr(node, "target", None)]
        if any(isinstance(t, ast.Name) and t.id == "SWARM_SERVICES" for t in targets):
            return ast.literal_eval(node.value)
    raise AssertionError("services-adapter.py has no SWARM_SERVICES")


class ServicesAdapterTest(unittest.TestCase):
    def test_every_service_it_may_name_is_declared_by_a_stack(self) -> None:
        """The adapter is in apiary-backend, the stacks are in several repositories."""
        services = swarm_services()
        self.assertGreater(len(services), 5)
        for service in services.values():
            stack, _, key = service.partition("_")
            text = module_pins.stack_text(ROOT, stack)
            self.assertIn(f"\n  {key}:\n", text or "", f"{stack} does not declare {key}")


if __name__ == "__main__":
    unittest.main()
