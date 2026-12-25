#!/usr/bin/env python3
"""Fail CI when a real credential appears anywhere in FULL git history (#3501).

gitleaks does the detection; this script owns the policy, and the policy is
the whole point -- so it lives in Python where it is unit-testable rather
than in a workflow's `run:` block where it is not. The workflow installs the
pinned binary and calls this.

Scope is full history, not the checked-out tree: a credential that was
committed once and deleted in the next commit is still a credential, and
`gitleaks dir` cannot see it. That is the failure this gate exists to catch
and the reason it is its own lane rather than a row folded into the
public-leak check (which only ever walks `git ls-files`).

Shape, deliberately identical to `ALLOWED_DOTENV` /
`ALLOWED_LITERAL_FIXTURE_FILES` in scripts/check-public-leaks.py: an explicit,
commented, fail-closed set of paths, each carrying a written reason, and
each verified to exist. Renaming or deleting an allowlisted file re-surfaces
the failure on the next run rather than silently widening the exemption.

Usage:
  check-git-secrets.py                 # scan full history through the gitleaks on PATH
  check-git-secrets.py --binary PATH   # use this gitleaks instead of resolving one
  check-git-secrets.py --json FILE     # write gitleaks' own JSON report here
  check-git-secrets.py --allow-missing # skip the allowlist fail-closed check (tests only)
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Paths whose gitleaks findings are known false positives.
#
# gitleaks' `generic-api-key` rule is entropy- and keyword-driven, so it fires
# on the canary tokens the honeypot's own tests assert on, on pinned Go/JS
# module hashes, and on prose that happens to contain `api key` followed by a
# high-entropy word. Each entry below names what the string actually is.
# No entry is a wildcard and none covers a production credential.
#
# Fail-closed by construction: an entry naming a path that does not exist at
# scan time is a FAILURE (see `_verify_allowlist`), because a stale entry is
# an exemption for a file nobody is reading any more -- and the next real
# secret committed under that name sails through.

# path -> the commits whose finding was reviewed, then the reason. The path itself
# is never exempt: a finding under the same name in any other commit is reported.
REVIEWED: dict[str, tuple[str, ...]] = {
    "sandbox/prepare-linux-base.sh": (
        "4bdad0ac5dfb08f4ea9d9ca56ab50032d7e67804",
        "uec_key_fpr is the FINGERPRINT of a public signing key (40 hex), not a credential",
    ),
    "arcane/home/honeypot-http/http-honeypot/credentials_test.go": (
        "3cc6509025732ec51f119d3d44f095e48b079004",
        "honeypot canary token fixture, asserted on by the credentials_test.go suite",
    ),
    "arcane/home/honeypot-cisco-asa-honeypot/cisco-asa-honeypot/credentials_test.go": (
        "3cc6509025732ec51f119d3d44f095e48b079004",
        "honeypot canary token fixture, asserted on by the credentials_test.go suite",
    ),
    "arcane/home/honeypot-canarytokens/canarytokens-http-router/main_test.go": (
        "152f89c8db37d05a601559b32fbdc664b243bb73",
        "canarytoken router fixture; a fixed test value, the real token is made per deployment",
    ),
    "arcane/home/honeypot-citrix-honeypot/citrix-honeypot/cve_2026_88771_test.go": (
        "50972edcf35cf2842a98330d1531f242d59b689c",
        "structurally valid but unsigned JWT, request-body fixture for CVE-2026-88771",
    ),
    # The canary literal of the sensors' fixtures above, in the redaction tests.
    "arcane/home/honeypot-dashboard/backend-service/src/stores.rs": (
        "c6faffd56fcfea955b575e22303936de678ae0e7",
        "honeypot canary literal asserted on by the Rust credential-redaction tests",
    ),
    "arcane/home/honeypot-dashboard/frontend-next/src/lib/credentialState.test.ts": (
        "3cc6509025732ec51f119d3d44f095e48b079004",
        "credential-state unit-test constant; asserts redacted-vs-plain classification",
    ),
    "arcane/home/honeypot-dashboard/backend-service/src/entity_details.rs": (
        "9e4f71d97b24e7445e971562260359587349fe09",
        "public JA4 TLS fingerprints in the IOC catalog test fixture (#4075)",
    ),
    # Not a key: gitleaks reads `token=` plus the JWT-shaped run that follows it.
    "arcane/home/honeypot-agent-intrusion-worker/analysis/agent-intrusion-corpus/tests/test_criticality_rules.py": (
        "04eef8bb87b662df9adbc30168a7ad5688c6ec96",
        "captured attacker command line, a scoring fixture for the criticality rules",
    ),
    "auth-events-worker/requirements.txt": (
        "1d0dde0aaa0eca168b12412244b10451344a16de",
        "pinned dependency version line; no credential in this file",
    ),
    "analysis/ghidra/benchmarks/evaluate-models.py": (
        "a9b7fad58b340a9d0cdcc576782e7dbf1fbf5556",
        "benchmark prose mentioning a model name after the token= keyword",
    ),
    "docs/canarytoken-live-fire-checklist.md": (
        "685a3fe7ac261f76fff2edbfaef4dbcbbc6af029",
        "operator checklist documenting the CANARYTOKENS_REF variable by name",
    ),
    "tests/docs/test_2314_fix.py": (
        "8336882aae0df1af0cb522a216d514fc3de1a1ab",
        "606cd504792b8719cfd600ebddf0959847e1e90d",
        "fb57023ec69d18708e3e3273fa3440427ee2e47e",
        "docs regression test fixture asserting on a compose image tag",
    ),
    "tests/docs/test_2433_fix.py": (
        "d39c3f6c16589d87084c27d2d4591a9f47e02876",
        "docs regression test fixture asserting on an HP_BIND address",
    ),
    "dashboard/static/xterm.js": (
        "63bfe52a022c4d0e4cd18a210919a69b5aa78977",
        "vendored minified xterm.js bundle; entropy heuristic on minified code",
    ),
    "dashboard/scanner_fingerprints_test.go": (
        "1b25efa621246e330233ed6bdcc524c6fcabac4f",
        "fixture asserting on scanner fingerprint constants",
    ),
    "dashboard/problem_reports_test.go": (
        "1660ce043427d37693ce8afcf61f7d2bbd64a32c",
        "fixture asserting on problem-report field names",
    ),
    "canarytokens/Dockerfile": (
        "0ef6a83250078f2bb2c14240cc19f099983b339e",
        "build ARG default naming the service, not a credential",
    ),
    "docs/research/2777-litellm-mcp-starlette.md": (
        "3df2363b53e2ab4140355667108413bc8397731b",
        "prose quoting a CANARYTOKENS_REF= assignment as an example",
    ),
    "pihole/dnscrypt-proxy.toml": (
        "b240e451bb6aef016d8e3d699481f0e31a116a54",
        "a minisign PUBLIC verification key, which is public by definition",
    ),
}


def _is_shallow(root: Path | None = None) -> bool:
    """Is this clone truncated, so `git log <path>` cannot see the whole history?"""
    result = subprocess.run(
        ["git", "rev-parse", "--is-shallow-repository"],
        cwd=root or ROOT,
        capture_output=True,
        text=True,
    )
    return result.returncode != 0 or result.stdout.strip() != "false"


def _verify_allowlist() -> list[str]:
    """Every allowlist entry must name a file that exists, now or in history.

    A stale entry is worse than no entry: it reads as an exemption someone
    argued for, while in fact covering nothing, and it invites the next real
    secret committed under that name to be waved through by whoever reads it.

    Shallow clones cannot answer the history half at all -- a path deleted
    years ago is simply not in the fetched commits, and reporting that as a
    miss would fail a healthy allowlist on every CI run (the #3516 failure).
    So in a shallow clone this DEGRADES rather than guessing: entries are
    still required to carry a reason, the history lookup is skipped, and the
    degradation is announced loudly as a `::warning::` so a reader knows the
    half of the check did not run. It is a warning, never a finding -- a
    truncated clone says nothing about whether the path ever existed.

    The gate's own CI step unshallows the clone before scanning
    (quality.yml, "Full-history secret scan"), which is where this check gets
    to run in full; the docs suite is the shallow case.
    """
    problems: list[str] = []
    shallow = _is_shallow()
    if shallow:
        print(
            "::warning::secret-scan allowlist: this is a SHALLOW clone "
            "(`git rev-parse --is-shallow-repository` = true), so the "
            "'exists somewhere in history' half of the allowlist check cannot "
            "run and was NOT run. Entries are only checked for a written "
            "reason and for presence in the working tree. Run "
            "`git fetch --unshallow` to get the full check."
        )
    for relative, (*_, reason) in REVIEWED.items():
        if not reason.strip():
            problems.append(f"{relative}: allowlist entry carries no reason")
            continue
        if (ROOT / relative).is_file():
            continue
        if shallow:
            continue
        if subprocess.run(
            ["git", "log", "--all", "--format=%H", "-1", "--", relative],
            cwd=ROOT,
            capture_output=True,
            text=True,
        ).stdout.strip():
            continue
        problems.append(
            f"{relative}: allowlist entry names a file that exists neither in "
            f"the tree nor anywhere in history -- remove the entry or restore the file"
        )
    return problems


def _resolve_binary(explicit: str | None) -> str:
    if explicit:
        return explicit
    found = shutil.which("gitleaks")
    if not found:
        print(
            "check-git-secrets: gitleaks is not on PATH. The workflow installs a "
            "pinned, checksum-verified build before calling this; locally, install "
            "it yourself or pass --binary.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", help="gitleaks to drive instead of resolving one from PATH")
    parser.add_argument("--json", dest="json_path", help="write gitleaks' JSON report here")
    parser.add_argument(
        "--allow-missing",
        action="store_true",
        help="skip the allowlist fail-closed check (tests only)",
    )
    args = parser.parse_args()

    binary = _resolve_binary(args.binary)
    report_path = (
        Path(args.json_path) if args.json_path else ROOT / ".ci-artifacts" / "gitleaks.json"
    )
    # The workflow exports CI_ARTIFACTS_DIR for the vitest reporter, but that is
    # a different gate's convention; nothing else creates this path, and a
    # missing directory would surface as "gitleaks failed to run" -- the exact
    # error shape that trains operators to ignore this gate. Create it.
    report_path.parent.mkdir(parents=True, exist_ok=True)

    # --redact keeps the matched value out of CI logs and the artifact: a
    # gate that prints the secret it found has leaked it a second time. The
    # finding is still fully actionable from RuleID + File + line.
    command = [
        binary,
        "detect",
        "--source",
        str(ROOT),
        "--no-banner",
        "--redact",
        "--exit-code",
        "0",  # never trust the binary's own exit code; classify below
        "--report-format",
        "json",
        "--report-path",
        str(report_path),
    ]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 0:
        # A non-zero exit here is gitleaks failing to RUN (bad flag, unreadable
        # repo), not a finding. Surfacing it as "leaks found" would train
        # operators to ignore the gate -- the same failure mode #2763 recorded
        # for trivy, where an unresolvable reference and a real finding share
        # an exit code.
        print(
            f"check-git-secrets: gitleaks failed to run: {result.stderr.strip()}", file=sys.stderr
        )
        return 2

    if not report_path.is_file():
        print(f"check-git-secrets: gitleaks wrote no report at {report_path}", file=sys.stderr)
        return 2

    findings = json.loads(report_path.read_text(encoding="utf-8"))

    problems = [] if args.allow_missing else _verify_allowlist()
    for problem in problems:
        print(f"::error::secret-scan allowlist: {problem}")

    unallowed: list[str] = []
    allowed_hits = 0
    for finding in findings:
        path = finding.get("File", "")
        reviewed = REVIEWED.get(path, ())[:-1]
        if finding.get("Commit") in reviewed:
            allowed_hits += 1
            continue
        unallowed.append(
            f"{path}:{finding.get('StartLine', 0)}: {finding.get('RuleID', 'unknown')} "
            f"(commit {finding.get('Commit', '')[:10]}, {finding.get('Author', '?')})"
        )

    if unallowed:
        print(
            f"Secret scan failed: {len(unallowed)} finding(s) outside the allowlist "
            f"({allowed_hits} allowed):",
            file=sys.stderr,
        )
        for line in sorted(set(unallowed)):
            print(f"  - {line}", file=sys.stderr)
        print(
            "\nIf a finding is a genuine false positive, add its commit to REVIEWED in "
            "scripts/check-git-secrets.py with a written reason -- not a wildcard, and "
            "the path must exist.",
            file=sys.stderr,
        )
        return 1

    if problems:
        return 1

    print(
        f"Secret scan passed: {len(findings)} finding(s) over full history, all "
        f"reviewed one by one (REVIEWED). "
        f"Report: {report_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
