#!/usr/bin/env python3
"""Derived base images (#3923): listing, upstream check and consumer re-pin.

base-images/images.yml names one derived image per directory under
base-images/. Each is the upstream image pinned in its Dockerfile plus the
package fixes its distribution already ships, published as
ghcr.io/xore-inc/base-<name>:<tag>. base-images.yml drives this script:

  matrix                  JSON list of the definitions (the build matrix)
  upstream-check          resolve each upstream tag now; print the definitions
                          whose pinned upstream digest is no longer current
                          (JSON {dir: new_digest})
  bump-upstream DIR SHA   re-pin DIR's FROM line to upstream@SHA
  repin DIGESTS.json      DIGESTS maps dir -> derived digest; every consumer
                          ref of the upstream repo:tag (any digest) or of the
                          derived image is pointed at the derived digest
  output-ref DIR SHA      print the derived ref for DIR at SHA
  plan                    decide which definitions to rebuild (JSON list for
                          the build matrix, reasons on stderr)
  same-packages NEW PINNED...  exit 0 when no package differs (age rebuilds)
  definition-hash DIR     sha256 of DIR's Dockerfile (stamped on each build as
                          the apiary.base-image.definition label)

Consumers are tracked files outside base-images/ whose name says they pull
images (Dockerfile*, Containerfile*, *.yml/*.yaml, *.sh, *.service, *.py,
.env.example). Documentation, tests and the gate's own scripts are not
consumers and are left alone. In a vendored upstream tree only a ref that is
already one of ours moves. Only digest-pinned refs are rewritten: an unpinned
ref is not one of this repository's pins.

A definition can use another one as its compiler. base-golang moves there too
(COMPILERS): a Go program carries the standard library it was built with. The
changed Dockerfile gives that definition a new hash, so the next run builds it.

docs/CI-CD.md ("Derived base images") describes the loop.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST = REPO_ROOT / "base-images" / "images.yml"
REGISTRY = "ghcr.io/xore-inc"
DIGEST = r"sha256:[0-9a-f]{64}"

CONSUMER_NAME_RE = re.compile(
    r"(^|/)(Dockerfile[^/]*|Containerfile[^/]*|[^/]+\.ya?ml|[^/]+\.sh|[^/]+\.service"
    r"|[^/]+\.py|\.env\.example|[^/]+\.env\.example)$"
)
NOT_CONSUMER_RE = re.compile(
    r"^(base-images/|docs/|scripts/tests/|\.github/)"
    r"|(^|/)tests?/"
    r"|^scripts/(list-docker-base-images|check-base-image-gate|base-images)\.py$"
)
# Definitions whose output other definitions compile into their own image.
COMPILERS = ("golang",)
# Images whose pin only a person moves, and why (#5240). The run reports what they
# miss and never moves their pin or definition.
HOLD = {
    "keycloak": "a restart signs people out: the owner decides when (swarm/stacks/keycloak)",
    "ollama": "its pin moves together with a model qualification"
    " (analysis/ghidra/models/approved-models.json, bump_policy)",
}
# The same for every pin in these files: without its database nobody can sign in.
HELD_FILES = ("swarm/stacks/keycloak/",)
FROM_RE = re.compile(r"^(FROM\s+(?:--platform=\S+\s+)?)(\S+)", re.M)


def load() -> list[dict]:
    rows = yaml.safe_load(MANIFEST.read_text())["images"]
    for row in rows:
        row["tag"] = str(row["tag"])
        row["image"] = f"{REGISTRY}/base-{row['name']}"
        row["dockerfile"] = f"base-images/{row['dir']}/Dockerfile"
    return rows


def by_dir(rows: list[dict], d: str) -> dict:
    for row in rows:
        if row["dir"] == d:
            return row
    sys.exit(f"base-images: no definition {d!r} in {MANIFEST.relative_to(REPO_ROOT)}")


def pinned_from(row: dict) -> str:
    text = (REPO_ROOT / row["dockerfile"]).read_text()
    m = FROM_RE.search(text)
    if not m:
        sys.exit(f"base-images: {row['dockerfile']} has no FROM line")
    return m.group(2)


def output_ref(row: dict, digest: str) -> str:
    return f"{row['image']}:{row['tag']}@{digest}"


def upstream_pattern(upstream: str) -> str:
    """Regex for every spelling of upstream repo:tag pinned by digest."""
    repo, tag = upstream.rsplit(":", 1)
    spellings = {re.escape(repo)}
    if "/" not in repo:  # official library image
        spellings |= {re.escape(f"docker.io/library/{repo}"), re.escape(f"library/{repo}")}
    elif repo.count("/") == 1 and "." not in repo.split("/")[0]:
        spellings.add(re.escape(f"docker.io/{repo}"))
    return rf"(?:{'|'.join(sorted(spellings))}):{re.escape(tag)}@{DIGEST}"


def consumer_files() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files"], cwd=REPO_ROOT, check=True, capture_output=True, text=True
    ).stdout.splitlines()
    return [
        REPO_ROOT / p for p in out if CONSUMER_NAME_RE.search(p) and not NOT_CONSUMER_RE.search(p)
    ]


def resolve_digest(ref: str) -> str:
    """Current manifest-list digest of ref, as `docker pull ref` would get it."""
    out = subprocess.run(
        ["docker", "buildx", "imagetools", "inspect", ref, "--format", "{{json .Manifest}}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return json.loads(out)["digest"]


def definition_hash(row: dict) -> str:
    import hashlib

    return hashlib.sha256((REPO_ROOT / row["dockerfile"]).read_bytes()).hexdigest()


def is_held_file(path: Path) -> bool:
    return path.relative_to(REPO_ROOT).as_posix().startswith(HELD_FILES)


def pinned_outputs(row: dict) -> set[str]:
    """Derived refs (image:tag@digest) the consumers pin today.

    A pin in a held file counts only when no other file pins the image. Its old
    digest would otherwise be a reason for a rebuild every day.
    """
    pat = re.compile(rf"{re.escape(row['image'])}:{re.escape(row['tag'])}@{DIGEST}")
    found: set[str] = set()
    held: set[str] = set()
    for path in consumer_files():
        try:
            refs = set(pat.findall(path.read_text()))
        except (UnicodeDecodeError, FileNotFoundError):
            continue
        if is_held_file(path):
            held |= refs
        else:
            found |= refs
    if found and held - found:
        print(f"::notice::{row['dir']}: held back in {', '.join(HELD_FILES)}", file=sys.stderr)
    return found or held


def fixable_findings(ref: str) -> tuple[int, int] | None:
    """Fixable findings a rebuild answers; None = not measured.

    First the CRITICAL/HIGH rows with the gate's flags. Then the MEDIUM rows of
    the distribution's packages: an upgrade in the rebuild installs those fixes.
    A MEDIUM finding in a program or library that the vendor bundles stays after
    a rebuild, so it is no reason for one; it goes when the upstream tag moves.
    """
    proc = subprocess.run(
        [
            "trivy",
            "image",
            "--quiet",
            "--scanners",
            "vuln",
            "--severity",
            "CRITICAL,HIGH,MEDIUM",
            "--ignore-unfixed",
            "--format",
            "json",
            ref,
        ],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    gated = medium = 0
    for result in json.loads(proc.stdout or "{}").get("Results") or []:
        for row in result.get("Vulnerabilities") or []:
            if row["Severity"] != "MEDIUM":
                gated += 1
            elif result.get("Class") == "os-pkgs":
                medium += 1
    return gated, medium


def inspect_image(ref: str) -> dict | None:
    # skopeo refuses a reference that carries both a tag and a digest
    # ("invalid reference format"); the digest alone names the same image.
    name, _, digest = ref.partition("@")
    if digest and ":" in name.rsplit("/", 1)[-1]:
        ref = f"{name.rsplit(':', 1)[0]}@{digest}"
    proc = subprocess.run(["skopeo", "inspect", f"docker://{ref}"], capture_output=True, text=True)
    if proc.returncode != 0:
        return None
    return json.loads(proc.stdout)


def image_label(ref: str, key: str) -> str | None:
    return ((inspect_image(ref) or {}).get("Labels") or {}).get(key)


# A rebuild also brings what no scanner reports yet, so no image gets older than
# this. At most AGED_PER_RUN a day, oldest first: the definitions were built in
# groups and would otherwise all be due in the same night.
MAX_AGE = timedelta(days=14)
AGED_PER_RUN = 4
# A medium finding is tried again only this often. Some name a fix that the
# distribution never ships to us (dionaea's Ubuntu 18.04), so a rebuild a day
# would build, pin and restart the same packages for ever.
MEDIUM_AGAIN = timedelta(days=3)


def age(row: dict, now: datetime) -> timedelta:
    """Age of the newest published build, pinned or not; 0 when unknown.

    Not of the pinned one: when a rebuild changes no package, the pin stays, and
    the image would be due again every night.
    """
    created = (inspect_image(f"{row['image']}:{row['tag']}") or {}).get("Created")
    return now - datetime.fromisoformat(created) if created else timedelta(0)


# What a pull request builds when it changes the loop but no definition.
SAMPLE = "alpine-3.25"


def changed_since(rows: list[dict], rev: str) -> list[dict]:
    """The definitions whose directory or images.yml row differs from REV."""

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=REPO_ROOT, check=True, capture_output=True, text=True
        ).stdout

    files = git("diff", "--no-renames", "--name-only", rev, "--", "base-images/").splitlines()
    dirs = {f.split("/")[1] for f in files}
    before = {
        r["dir"]: {**r, "tag": str(r["tag"])}
        for r in yaml.safe_load(git("show", f"{rev}:base-images/images.yml"))["images"]
    }
    changed = []
    for row in rows:
        old = before.get(row["dir"])
        if row["dir"] in dirs or old is None or any(row[k] != v for k, v in old.items()):
            changed.append(row)
    return changed or [r for r in rows if r["dir"] == SAMPLE]


def report_held(entry: dict, why: str) -> None:
    text = f"{entry['dir']} is held back: {why}. Behind on: {entry['reasons'] or 'nothing'}"
    print(f"::notice::{text}", file=sys.stderr)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            f.write(f"{text}\n")


def cmd_plan(rows: list[dict], args) -> int:
    """A definition is rebuilt when any of these holds (reason on stderr):

    forced          workflow_dispatch with force
    changed         a pull_request changes the definition (build check; every
                    other definition is left out, --changed-since)
    unpinned        no consumer pins its output yet (first adoption)
    definition      the pinned output was built from a different Dockerfile
    upstream        the upstream tag now resolves to a newer digest
    findings        the pinned output has fixable CRITICAL/HIGH findings now
    medium          ... or fixable MEDIUM ones in the distribution's packages, when
                    the newest build is older than MEDIUM_AGAIN. Its pin moves
                    only when a package changed.
    not-measured    the pinned output could not be scanned or inspected
    age             the newest build is older than MAX_AGE (the AGED_PER_RUN
                    oldest per run). Its pin moves only when a package changed.

    An image on HOLD is built only when its definition changed (or by force), and
    no digest of it goes to the re-pin. Every other reason is only reported.
    """
    if args.changed_since:
        rows = changed_since(rows, args.changed_since)
    plan, aged, now = [], [], datetime.now(UTC)
    for row in rows:
        pinned = pinned_from(row).split("@", 1)[1]
        current = resolve_digest(row["upstream"])
        reasons, medium = [], []
        if args.force:
            reasons.append("forced")
        if args.changed_since:
            reasons.append("changed")
        outputs = pinned_outputs(row)
        if not outputs:
            reasons.append("unpinned")
        for ref in sorted(outputs):
            label = image_label(ref, "apiary.base-image.definition")
            if label is None:
                reasons.append(f"not-measured ({ref[-71:-57]})")
            elif label != definition_hash(row):
                reasons.append("definition")
            found = fixable_findings(ref)
            if found is None:
                reasons.append("not-measured")
            else:
                if found[0]:
                    reasons.append(f"findings ({found[0]})")
                if found[1]:
                    medium.append(f"medium ({found[1]})")
        if current != pinned:
            reasons.append(f"upstream ({pinned[7:19]} -> {current[7:19]})")
        old = age(row, now)
        only_medium = bool(medium) and not reasons
        entry = {
            "dir": row["dir"],
            "image": row["image"],
            "tag": row["tag"],
            "upstream_digest": current if current != pinned else "",
            "reasons": ", ".join(reasons + medium),
            "compare_with": " ".join(sorted(outputs)) if only_medium else "",
            "held": row["name"] in HOLD,
        }
        if entry["held"] and not args.changed_since:
            report_held(entry, HOLD[row["name"]])
            if not {"forced", "definition"} & set(reasons):
                continue
        if only_medium and old < MEDIUM_AGAIN:
            print(f"{row['dir']}: {entry['reasons']}, built {old.days} days ago", file=sys.stderr)
            continue
        if reasons or medium:
            plan.append(entry)
        elif old > MAX_AGE:
            aged.append((old, entry | {"compare_with": " ".join(sorted(outputs))}))
            continue
        print(f"{row['dir']}: {entry['reasons'] or 'current and clean, skipped'}", file=sys.stderr)
    aged.sort(key=lambda item: item[0], reverse=True)
    for number, (old, entry) in enumerate(aged):
        entry["reasons"] = f"age ({old.days} days)"
        due = number < AGED_PER_RUN
        print(
            f"{entry['dir']}: {entry['reasons']}{'' if due else ', left for a later run'}",
            file=sys.stderr,
        )
        if due:
            plan.append(entry)
    print(json.dumps(plan))
    return 0


def cmd_same_packages(_rows: list[dict], args) -> int:
    """Exit 0 when every pinned ref has the packages of the new build."""
    spec = importlib.util.spec_from_file_location(
        "container_image_repin", Path(__file__).resolve().with_name("container-image-repin.py")
    )
    repin = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(repin)
    new = repin.scan(args.new)["packages"]
    changed = {
        c for ref in args.pinned for c in repin.changed_packages(repin.scan(ref)["packages"], new)
    }
    print("\n".join(sorted(changed)) or "no package changed")
    return 1 if changed else 0


def cmd_definition_hash(rows: list[dict], args) -> int:
    print(definition_hash(by_dir(rows, args.dir)))
    return 0


def cmd_matrix(rows: list[dict], _args) -> int:
    print(
        json.dumps([{k: r[k] for k in ("dir", "name", "tag", "image", "upstream")} for r in rows])
    )
    return 0


def cmd_upstream_check(rows: list[dict], _args) -> int:
    changed = {}
    for row in rows:
        pinned = pinned_from(row).split("@", 1)[1]
        now = resolve_digest(row["upstream"])
        state = "current" if now == pinned else f"moved {pinned[7:19]} -> {now[7:19]}"
        print(f"{row['dir']}: {state}", file=sys.stderr)
        if now != pinned:
            changed[row["dir"]] = now
    print(json.dumps(changed))
    return 0


def cmd_bump_upstream(rows: list[dict], args) -> int:
    row = by_dir(rows, args.dir)
    path = REPO_ROOT / row["dockerfile"]
    text = path.read_text()
    new = FROM_RE.sub(lambda m: f"{m.group(1)}{row['upstream']}@{args.digest}", text, count=1)
    path.write_text(new)
    print(f"{row['dockerfile']}: FROM {row['upstream']}@{args.digest}")
    return 0


def cmd_repin(rows: list[dict], args) -> int:
    digests = json.loads(Path(args.digests).read_text())
    subs = []
    for d, digest in digests.items():
        row = by_dir(rows, d)
        if not re.fullmatch(DIGEST, digest):
            sys.exit(f"base-images: {d}: not a digest: {digest!r}")
        if row["name"] in HOLD:
            print(f"{d} is held back, its pin stays: {HOLD[row['name']]}", file=sys.stderr)
            continue
        derived = rf"{re.escape(row['image'])}:{re.escape(row['tag'])}@{DIGEST}"
        either = rf"{upstream_pattern(row['upstream'])}|{derived}"
        subs.append(
            tuple(re.compile(rf"(?<![\w./-])(?:{p})(?![\w.-])") for p in (either, derived))
            + (output_ref(row, digest), row["name"] in COMPILERS)
        )
    changed = 0
    definitions = {REPO_ROOT / row["dockerfile"] for row in rows}
    for path in [*consumer_files(), *sorted(definitions)]:
        if is_held_file(path):
            continue
        try:
            text = path.read_text()
        except (UnicodeDecodeError, FileNotFoundError):
            continue
        new = text
        only_ours = path in definitions or "/vendor/" in path.as_posix()
        for either, derived, ref, compiler in subs:
            if path not in definitions or compiler:
                new = (derived if only_ours else either).sub(ref, new)
        if new != text:
            path.write_text(new)
            changed += 1
            print(f"re-pinned {path.relative_to(REPO_ROOT)}")
    print(f"{changed} file(s) re-pinned", file=sys.stderr)
    return 0


def cmd_output_ref(rows: list[dict], args) -> int:
    print(output_ref(by_dir(rows, args.dir), args.digest))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("matrix")
    sub.add_parser("upstream-check")
    b = sub.add_parser("bump-upstream")
    b.add_argument("dir")
    b.add_argument("digest")
    r = sub.add_parser("repin")
    r.add_argument("digests")
    o = sub.add_parser("output-ref")
    o.add_argument("dir")
    o.add_argument("digest")
    pl = sub.add_parser("plan")
    pl.add_argument("--force", action="store_true")
    pl.add_argument("--changed-since", metavar="REV")
    s = sub.add_parser("same-packages")
    s.add_argument("new")
    s.add_argument("pinned", nargs="+")
    h = sub.add_parser("definition-hash")
    h.add_argument("dir")
    args = p.parse_args(argv)
    rows = load()
    return {
        "matrix": cmd_matrix,
        "upstream-check": cmd_upstream_check,
        "bump-upstream": cmd_bump_upstream,
        "repin": cmd_repin,
        "output-ref": cmd_output_ref,
        "plan": cmd_plan,
        "same-packages": cmd_same_packages,
        "definition-hash": cmd_definition_hash,
    }[args.cmd](rows, args)


if __name__ == "__main__":
    sys.exit(main())
