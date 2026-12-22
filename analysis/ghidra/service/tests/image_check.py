#!/usr/bin/env python3
"""Runs the service's own analysis in the finished image, on a harmless
program of the image itself (#4631). The scripts run inside Ghidra, so
nothing short of this notices one that no longer works after an upgrade.

    docker run --rm --network none -v "$PWD/analysis/ghidra/service/tests:/tests:ro" \\
        --entrypoint python3 IMAGE /tests/image_check.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, "/opt/service")
import server

fails = []


def check(ok: bool, label: str) -> None:
    print(("  PASS  " if ok else "  FAIL  ") + label)
    if not ok:
        fails.append(label)


def analyse(sample: str, work: Path) -> dict:
    job = Path(sample).name
    project, artifacts = work / job / "project", work / job / "artifacts"
    project.mkdir(parents=True)
    artifacts.mkdir()
    run = subprocess.run(  # noqa: S603 - the service's own fixed command
        server._command(job, job, sample, project, artifacts),
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    broken = [
        line for line in run.stdout.splitlines() if "SCRIPT ERROR" in line or "Traceback" in line
    ]
    check(run.returncode == 0 and not broken, f"{job}: every step ran {broken[:3]}")
    return {path.stem: json.loads(path.read_text()) for path in artifacts.glob("*.json")}


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    (work / "bsim").mkdir()
    server.BSIM_DATABASE = work / "bsim" / "apiary"
    # The same program with one more byte: another file, the same functions.
    other = work / "other"
    other.write_bytes(Path("/usr/bin/true").read_bytes() + b"\0")
    first, second = analyse("/usr/bin/true", work), analyse(str(other), work / "second")

    check(first["functions"]["total"] > 20, "functions were found")
    check(first["decompiled"]["decompiled_count"] > 20, "and decompiled")
    states = {a["name"]: a["state"] for a in first["analyzers"]["analyzers"]}
    check(states.get("Decompiler Parameter ID") == "ran", "the optional parameter recovery ran")
    check(states.get("Function ID") == "ran", "library recognition ran")
    databases = first["analyzers"]["function_id_databases"]
    check(
        sum("uclibc" in name for name in databases) == 8, f"with the uClibc databases {databases}"
    )
    check(
        first["bsim"]["programs_searched"] == 0 and first["bsim"]["added"] == "added",
        "the first program is new",
    )
    related = second["bsim"]["related"]
    check(
        [r["sha256"] for r in related] == ["true"] and related[0]["shared_functions"] >= 3,
        "the second one is recognised as sharing code with it",
    )

if fails:
    print(f"\n{len(fails)} check(s) failed: {fails}")
    sys.exit(1)
print("\nthe image's analysis works")
