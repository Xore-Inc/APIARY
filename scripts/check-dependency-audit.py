#!/usr/bin/env python3
"""Apply the dependency-audit policy to a `trivy fs --format json` report (#3515).

Fails (exit 1) on any fixable HIGH/CRITICAL advisory in our dependencies.

Also prints which ecosystems the scan covered, so a silently empty scan (a trivy
change that stops reading a lockfile type) shows up as a shrinking list rather
than as a clean result.

  check-dependency-audit.py REPORT.json
"""

from __future__ import annotations

import json
import sys

# A scan that read fewer lockfile types than this is broken, not clean.
MIN_ECOSYSTEMS = {"gomod", "pip", "cargo"}


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[0], encoding="utf-8") as fh:
        report = json.load(fh)
    results = report.get("Results") or []
    covered: dict[str, int] = {}
    ours: list[str] = []
    for res in results:
        target, kind = res.get("Target", "?"), res.get("Type", "?")
        covered[kind] = covered.get(kind, 0) + 1
        for vuln in res.get("Vulnerabilities") or []:
            ours.append(
                f"{vuln['Severity']:8} {vuln['VulnerabilityID']}  {vuln['PkgName']} "
                f"{vuln['InstalledVersion']} -> {vuln.get('FixedVersion', '?')}  ({target})"
            )
    print("ecosystems read (files): " + ", ".join(f"{k} {v}" for k, v in sorted(covered.items())))
    print(f"our dependencies: {len(ours)} fixable HIGH/CRITICAL")
    print(*ours, sep="\n") if ours else None
    missing = MIN_ECOSYSTEMS - set(covered)
    if missing:
        print(
            f"FAIL: the scan read no {', '.join(sorted(missing))} files; it is broken, not clean",
            file=sys.stderr,
        )
        return 1
    if ours:
        print("FAIL: fixable HIGH/CRITICAL advisory in our own dependencies", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
