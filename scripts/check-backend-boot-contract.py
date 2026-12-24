#!/usr/bin/env python3
"""Fail CI when a swarm service that runs worker loops would refuse to boot.

Every service with WORKER_LOOPS boots through the same apiary-backend
entrypoint. Its startup gate (#2183) depends on the role:

- `BACKEND_ROLE=worker` (loop-only, #4235) serves no /api/v1, needs no token
  and refuses to boot with one ([E-WORKER-ROLE]): it must carry none of
  WORKER_FORBIDDEN, which also keeps the dashboard's credential from being
  copied back onto a worker the way #2299 did.
- every other role serves the API and refuses an empty service token
  ([E-SERVICE-TOKEN]): it must read SERVICE_TOKEN_FILE from a secret, and
  must not switch the gate off with APIARY_ALLOW_UNAUTH_DEV. #2320 shipped
  because four services lacked half of the gate's inputs and crash-looped for
  hours while their siblings booted fine.

If the backend's gate gets another input, add it here.

Usage: python scripts/check-backend-boot-contract.py [ROOT]
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]

# lib.rs's WORKER_FORBIDDEN_CREDENTIALS, each also as _FILE.
WORKER_FORBIDDEN = tuple(
    name + suffix
    for name in (
        "SERVICE_TOKEN",
        "SERVICE_TOKEN_PREVIOUS",
        "EXPORT_TOKEN",
        "EXPORT_TOKEN_PREVIOUS",
        "DEV_SERVICE_TOKEN",
        "DIAGNOSTICS_TOKEN",
        "DIAGNOSTICS_TOKEN_PREVIOUS",
    )
    for suffix in ("", "_FILE")
) + ("APIARY_ALLOW_UNAUTH_DEV",)


def environment(service: dict) -> dict[str, str]:
    raw = service.get("environment") or {}
    if isinstance(raw, dict):
        return {k: str(v) for k, v in raw.items()}
    return dict(item.partition("=")[::2] for item in raw)


def check(root: Path) -> tuple[list[str], list[str]]:
    """(failures, services checked)"""
    failures: list[str] = []
    checked: list[str] = []
    for stack in sorted((root / "swarm/stacks").glob("*/stack.yml")):
        doc = yaml.safe_load(stack.read_text(encoding="utf-8")) or {}
        for name, service in sorted((doc.get("services") or {}).items()):
            env = environment(service)
            if "WORKER_LOOPS" not in env:
                continue
            where = f"{stack.relative_to(root)}: '{name}'"
            checked.append(f"{stack.parent.name}/{name}")
            if env.get("BACKEND_ROLE") == "worker":
                held = [var for var in WORKER_FORBIDDEN if var in env]
                if held:
                    failures.append(
                        f"{where} is BACKEND_ROLE=worker but has {', '.join(held)}: a "
                        "loop-only role refuses to boot with an API credential (#4235)"
                    )
                continue
            if "SERVICE_TOKEN_FILE" not in env:
                failures.append(
                    f"{where} serves the API without SERVICE_TOKEN_FILE: the boot gate "
                    "refuses an empty service token (#2183, #2320)"
                )
            if "APIARY_ALLOW_UNAUTH_DEV" in env:
                failures.append(f"{where} switches the boot gate off (APIARY_ALLOW_UNAUTH_DEV)")
    if not checked:
        failures.append("no swarm service has WORKER_LOOPS: this check reads nothing")
    return failures, checked


def main() -> int:
    failures, checked = check(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT)
    if failures:
        print(f"{len(failures)} apiary-backend boot-contract failure(s):")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"apiary-backend boot contract holds ({len(checked)}: {', '.join(checked)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
