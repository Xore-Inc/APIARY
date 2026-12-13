#!/usr/bin/env python3
"""Validates the backend's run exports (APIARY#4560) against their standards.

Every ``*.stix-2.1.json`` under the given directory must pass the OASIS STIX
2.1 validator (``stix2-validator``) with no error and no warning beyond the two
listed in ``ACCEPTED_STIX_WARNINGS``. Every ``*.misp-event.json`` must validate
against the strict MISP event schema PyMISP ships (``data/schema.json``), use
only type/category pairs MISP's ``describeTypes.json`` allows, and load into
PyMISP. The
directory holds the golden exports the backend's ``run_exports`` test keeps
equal to what the code renders, so a change to the code that breaks a
standard fails here.

Usage: validate-run-exports.py <dir>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import jsonschema
import pymisp
from pymisp import MISPEvent
from stix2validator import ValidationOptions, validate_file

# Best-practice warnings the exports accept on purpose:
# {103} SDO ids SHOULD be UUIDv4. The exports use UUIDv5 of the run's key, so
#       the same stored run always gives the same bundle (APIARY#4560).
# {302} an external reference with a URL SHOULD carry a hash of its content.
#       The ATT&CK technique links point at live pages that have none.
ACCEPTED_STIX_WARNINGS = ("{103}", "{302}")

MISP_DATA = Path(pymisp.__file__).parent / "data"


def check_stix(path: Path) -> list[str]:
    results = validate_file(str(path), ValidationOptions(version="2.1"))
    problems = []
    for result in results.object_results:
        problems += [f"{result.object_id}: {e}" for e in result.errors]
        problems += [
            f"{result.object_id}: warning: {w}"
            for w in result.warnings
            if not any(code in str(w) for code in ACCEPTED_STIX_WARNINGS)
        ]
    if not results.is_valid and not problems:
        problems.append("not valid STIX 2.1")
    return problems


def check_misp(path: Path) -> list[str]:
    document = json.loads(path.read_text())
    schema = json.loads((MISP_DATA / "schema.json").read_text())
    problems = [
        f"schema: {'/'.join(map(str, e.absolute_path))}: {e.message}"
        for e in jsonschema.validators.validator_for(schema)(schema).iter_errors(document)
    ]
    types = json.loads((MISP_DATA / "describeTypes.json").read_text())["result"]
    attributes = document.get("Event", {}).get("Attribute", [])
    if not attributes:
        problems.append("the event has no attributes")
    for attribute in attributes:
        kind, category = attribute.get("type"), attribute.get("category")
        if kind not in types["types"]:
            problems.append(f"unknown attribute type {kind!r}")
        elif kind not in types["category_type_mappings"].get(category, []):
            problems.append(f"type {kind!r} is not allowed in category {category!r}")
    event = MISPEvent()
    try:
        event.load(document)
    except Exception as error:  # noqa: BLE001 - PyMISP raises several types; report any of them
        problems.append(f"PyMISP: {type(error).__name__}: {error}")
    return problems


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    root = Path(sys.argv[1])
    checks = [(p, check_stix) for p in sorted(root.glob("*.stix-2.1.json"))]
    checks += [(p, check_misp) for p in sorted(root.glob("*.misp-event.json"))]
    if not checks:
        print(f"no exports under {root}", file=sys.stderr)
        return 1
    failed = 0
    for path, check in checks:
        problems = check(path)
        status = "FAIL" if problems else "ok"
        print(f"{status} {path.name}")
        for problem in problems:
            print(f"  {problem}")
        failed += bool(problems)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
