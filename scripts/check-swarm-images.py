#!/usr/bin/env python3
"""GHCR image coverage and swarm stack lint (#3597).

Part of epic #3587 (Docker Swarm across vps, homeserver and precision). Swarm
ignores `build:`, and a worker node cannot pull a local tag such as
`apiary-backend:latest`, so every image a stack runs has to be built by CI,
pushed to GHCR and referenced from the stack by digest. This script is the
repo-side half of that contract. One file, three subcommands:

  completeness  every compose `build:` context has a row in
                .github/container-images.yml, and the row builds the same
                image the compose file would (Dockerfile, target, build args);
                every `ghcr.io/<owner>/honeypot-<name>` image a stack runs has
                a row <name>, so CI keeps building it
  stacks        no swarm stack file contains `build:`, and every `image:` is
                pinned `name@sha256:<64 hex>` (`name:tag@sha256:...` is fine)
  all           completeness + stacks (what the CI row runs)

Which rows a run builds, and the digest manifest that stack files are pinned
from, are scripts/container-image-plan.py.

Honest limits:

- completeness is static. It proves the row and the compose `build:` block
  agree; it does not build anything. containers.yml builds the rows.
- a context shared by byte-identical directories (snare lives in two stacks)
  is declared once on the row as `also_contexts`, and the checker proves the
  directories really are identical, so the shared image cannot silently fork.
- the stack lint matches SWARM_STACK_GLOBS. Phase 3 (#3590) has not created
  that directory yet, so on today's tree the lint passes with "no stack files".
  Change the constant in ONE place if #3590 lands a different layout.

Needs PyYAML (CI installs it; the stdlib has no YAML parser).

Usage:
  python scripts/check-swarm-images.py all
  python scripts/check-swarm-images.py completeness [--root DIR] [--images FILE]
  python scripts/check-swarm-images.py stacks [--root DIR]
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - exercised only on a bare interpreter
    sys.stderr.write("check-swarm-images.py needs PyYAML: python3 -m pip install pyyaml\n")
    raise SystemExit(2) from None

ROOT = Path(__file__).resolve().parents[1]
IMAGES_FILE = ".github/container-images.yml"
REGISTRY = "ghcr.io"
# containers.yml pushes ghcr.io/<owner>/honeypot-<matrix.image>. Keep in step
# with the `images:` input of the metadata step there.
IMAGE_PREFIX = "honeypot-"

# THE stack glob. #3590 names `swarm/stacks/<name>/stack.yml` as its example
# layout; if phase 3 settles elsewhere, change this tuple and nothing else.
SWARM_STACK_GLOBS = (
    "swarm/stacks/*/stack.yml",
    "swarm/stacks/*/stack.yaml",
)

# Build contexts a compose file references that CI cannot build, with the
# reason. An entry that no compose file references any more is itself an
# error, so this cannot rot into a silent allowlist.
EXEMPT_CONTEXTS: dict[str, str] = {
    "sandbox/ghosts": "Xore-Inc/apiary-sandbox publishes both images",
    "sandbox/windows/gateway/inetsim": "Xore-Inc/apiary-sandbox publishes it",
    "sandbox/windows/gateway/tcpdump": "Xore-Inc/apiary-sandbox publishes it",
}

# Images of ours that another repository publishes (#4111). A row here as well would
# make two repositories push the same image.
PUBLISHED_ELSEWHERE = {
    "beelzebub": "Xore-Inc/apiary-sensors",
    "cisco-asa-honeypot": "Xore-Inc/apiary-sensors",
    "citrix-honeypot": "Xore-Inc/apiary-sensors",
    "dnp3-honeypot": "Xore-Inc/apiary-sensors",
    "endlessh-honeypot": "Xore-Inc/apiary-sensors",
    "galah": "Xore-Inc/apiary-sensors",
    "galah-llm-broker": "Xore-Inc/apiary-sensors",
    "hellpot": "Xore-Inc/apiary-sensors",
    "http-honeypot": "Xore-Inc/apiary-sensors",
    "rdp-honeypot": "Xore-Inc/apiary-sensors",
    "sentrypeer": "Xore-Inc/apiary-sensors",
    "sonicwall-sma-honeypot": "Xore-Inc/apiary-sensors",
    "canarytokens": "Xore-Inc/apiary-sensors",
    "canarytokens-adapter": "Xore-Inc/apiary-sensors",
    "canarytokens-http-router": "Xore-Inc/apiary-sensors",
    "conpot": "Xore-Inc/apiary-sensors",
    "cowrie": "Xore-Inc/apiary-sensors",
    "dicompot": "Xore-Inc/apiary-sensors",
    "dionaea": "Xore-Inc/apiary-sensors",
    "dns-honeypot": "Xore-Inc/apiary-sensors",
    "elasticpot": "Xore-Inc/apiary-sensors",
    "honeyfs-implant": "Xore-Inc/apiary-sensors",
    "mailoney": "Xore-Inc/apiary-sensors",
    "multipot": "Xore-Inc/apiary-sensors",
    "snare": "Xore-Inc/apiary-sensors",
    "tanner": "Xore-Inc/apiary-sensors",
    "tanner-phpox": "Xore-Inc/apiary-sensors",
    "tanner-redis": "Xore-Inc/apiary-sensors",
    "tanner-sandbox": "Xore-Inc/apiary-sensors",
    "tftp-relay": "Xore-Inc/apiary-sensors",
    "auth-events-worker": "Xore-Inc/apiary-analysis",
    "ghidra": "Xore-Inc/apiary-analysis",
    "ghidra-statictools": "Xore-Inc/apiary-analysis",
    "llm-worker": "Xore-Inc/apiary-analysis",
    "ml-worker": "Xore-Inc/apiary-analysis",
    "revdeck": "Xore-Inc/apiary-analysis",
    "vault-worker": "Xore-Inc/apiary-analysis",
    "yara-scanner": "Xore-Inc/apiary-analysis",
    "backend-service": "Xore-Inc/apiary-backend",
    "services-adapter": "Xore-Inc/apiary-backend",
    "ghosts-api": "Xore-Inc/apiary-sandbox",
    "ghosts-client": "Xore-Inc/apiary-sandbox",
    "inetsim": "Xore-Inc/apiary-sandbox",
    "sandbox-tcpdump": "Xore-Inc/apiary-sandbox",
}

COMPOSE_NAME = re.compile(r"^(docker-)?compose([.-].+)?\.ya?ml$")
SKIP_DIRS = {"node_modules", "vendor", "__pycache__"}
IMAGE_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
PINNED_IMAGE = re.compile(r"^[A-Za-z0-9][^\s@$]*@sha256:[0-9a-f]{64}$")
OWN_IMAGE = re.compile(rf"^{re.escape(REGISTRY)}/[^/]+/{IMAGE_PREFIX}([a-z0-9._-]+)")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


# --------------------------------------------------------------------------
# compose side
# --------------------------------------------------------------------------


@dataclass
class Build:
    file: str  # repo-relative compose file
    service: str
    context: str | None  # repo-relative, None when remote or unresolvable
    raw_context: str
    dockerfile: str
    target: str | None
    args: dict[str, str | None]
    problem: str | None = None


def _load(path: Path):
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def compose_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        # Dot-directories also keep the walk out of .git, .grit/worktrees and
        # .claude, which would otherwise yield every compose file N times.
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in SKIP_DIRS)
        for name in sorted(filenames):
            if COMPOSE_NAME.match(name):
                found.append(Path(dirpath) / name)
    return found


def _args(raw) -> dict[str, str | None]:
    if not raw:
        return {}
    if isinstance(raw, dict):
        return {str(k): (None if v is None else str(v)) for k, v in raw.items()}
    out: dict[str, str | None] = {}
    for item in raw:
        key, sep, value = str(item).partition("=")
        out[key] = value if sep else None
    return out


def compose_builds(root: Path) -> list[Build]:
    builds: list[Build] = []
    for path in compose_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            doc = _load(path)
        except yaml.YAMLError as exc:
            builds.append(
                Build(rel, "?", None, "", "Dockerfile", None, {}, f"unparseable YAML: {exc}")
            )
            continue
        services = doc.get("services") if isinstance(doc, dict) else None
        if not isinstance(services, dict):
            continue
        for name, svc in services.items():
            build = (svc or {}).get("build")
            if not build:
                continue
            if isinstance(build, str):
                build = {"context": build}
            raw = str(build.get("context", "."))
            problem = None
            context: str | None = None
            if "://" in raw or raw.startswith("git@"):
                problem = "remote"  # not a repository path: nothing to cover
            elif "${" in raw or "$(" in raw:
                problem = f"context {raw!r} is interpolated; CI cannot know what it resolves to"
            else:
                resolved = os.path.normpath(os.path.join(os.path.dirname(rel), raw))
                if resolved.startswith(".."):
                    problem = f"context {raw!r} escapes the repository"
                else:
                    context = "." if resolved == "" else resolved
            builds.append(
                Build(
                    file=rel,
                    service=str(name),
                    context=context,
                    raw_context=raw,
                    dockerfile=str(build.get("dockerfile", "Dockerfile")),
                    target=build.get("target"),
                    args=_args(build.get("args")),
                    problem=problem,
                )
            )
    return builds


def dockerfile_arg_defaults(path: Path) -> dict[str, str | None]:
    defaults: dict[str, str | None] = {}
    if not path.is_file():
        return defaults
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?\s*$", line)
        if m:
            value = m.group(2)
            defaults[m.group(1)] = value.strip().strip("\"'") if value is not None else None
    return defaults


def tree_digest(directory: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(directory.rglob("*")):
        if p.is_file():
            h.update(p.relative_to(directory).as_posix().encode())
            h.update(b"\0")
            h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


# --------------------------------------------------------------------------
# container-images.yml side
# --------------------------------------------------------------------------


@dataclass
class Row:
    image: str
    context: str
    dockerfile: str = "Dockerfile"
    target: str | None = None
    stamp: bool = False
    also_contexts: list[str] = field(default_factory=list)

    @property
    def contexts(self) -> list[str]:
        return [self.context, *self.also_contexts]


def matrix_rows(root: Path, images_file: str = IMAGES_FILE) -> list[Row]:
    doc = _load(root / images_file)
    rows = []
    for entry in doc["images"]:
        also = entry.get("also_contexts") or ""
        rows.append(
            Row(
                image=str(entry["image"]),
                context=os.path.normpath(str(entry["context"])),
                dockerfile=str(entry.get("dockerfile") or "Dockerfile"),
                target=entry.get("target"),
                stamp=entry.get("stamp") is True,
                also_contexts=[os.path.normpath(c) for c in str(also).replace(",", " ").split()],
            )
        )
    return rows


def check_completeness(
    root: Path, images_file: str = IMAGES_FILE, exempt: dict[str, str] | None = None
) -> tuple[list[str], list[str]]:
    """Return (errors, report lines)."""
    exempt = EXEMPT_CONTEXTS if exempt is None else exempt
    errors: list[str] = []
    report: list[str] = []
    rows = matrix_rows(root, images_file)
    builds = compose_builds(root)

    # -- row sanity ------------------------------------------------------
    seen_images: dict[str, Row] = {}
    # keyed by (context, Dockerfile): two images may build different
    # Dockerfiles out of one context (sandbox/ghosts).
    by_context: dict[tuple[str, str], Row] = {}
    for row in rows:
        if not IMAGE_NAME.match(row.image):
            errors.append(f"row {row.image!r}: not a valid image name ({IMAGE_NAME.pattern})")
        if row.image in seen_images:
            errors.append(f"row {row.image!r}: duplicate image name in {images_file}")
        seen_images[row.image] = row
        primary = root / row.context
        if not (primary / row.dockerfile).is_file():
            errors.append(
                f"row {row.image!r}: {row.context}/{row.dockerfile} does not exist (stale row?)"
            )
        for ctx in row.contexts:
            key = (ctx, row.dockerfile)
            if key in by_context and by_context[key] is not row:
                errors.append(
                    f"context {ctx} ({row.dockerfile}): claimed by both "
                    f"{by_context[key].image!r} and {row.image!r}"
                )
            by_context[key] = row
        if (primary).is_dir():
            want = tree_digest(primary)
            for extra in row.also_contexts:
                if not (root / extra).is_dir():
                    errors.append(f"row {row.image!r}: also_contexts entry {extra} does not exist")
                elif tree_digest(root / extra) != want:
                    errors.append(
                        f"row {row.image!r}: {extra} is not byte-identical to {row.context}; "
                        "they cannot share one image (give the copy its own row)"
                    )

    # -- compose vs rows ---------------------------------------------------
    referenced: set[str] = set()
    for b in builds:
        where = f"{b.file} service {b.service}"
        if b.problem == "remote":
            report.append(f"skip   {where}: remote context {b.raw_context}")
            continue
        if b.problem:
            errors.append(f"{where}: {b.problem}")
            continue
        assert b.context is not None
        referenced.add(b.context)
        if b.context in exempt:
            report.append(f"exempt {where}: {b.context} ({exempt[b.context]})")
            continue
        row = by_context.get((b.context, b.dockerfile))
        if row is None and Path(b.context).name in PUBLISHED_ELSEWHERE:
            report.append(f"skip   {where}: another repository publishes it")
            continue
        if row is None:
            errors.append(
                f"{where}: build context {b.context} ({b.dockerfile}) has no row in {images_file}. "
                f"Add one (image name, context, dockerfile if not Dockerfile) so CI "
                f"pushes {REGISTRY}/<owner>/{IMAGE_PREFIX}<image>."
            )
            continue
        report.append(f"ok     {where}: {b.context} -> {row.image}")
        if (b.target or None) != (row.target or None):
            errors.append(
                f"{where}: compose target {b.target!r} differs from row {row.image!r} "
                f"target {row.target!r}"
            )
        defaults = dockerfile_arg_defaults(root / b.context / b.dockerfile)
        for key, value in b.args.items():
            if key == "GIT_SHA":
                if not row.stamp:
                    errors.append(
                        f"{where}: passes GIT_SHA but row {row.image!r} has no `stamp: true`"
                    )
                continue
            if value is None or "$" in value:
                errors.append(
                    f"{where}: build arg {key} is taken from the environment ({value!r}); "
                    "CI cannot reproduce it"
                )
            elif defaults.get(key) != value:
                errors.append(
                    f"{where}: build arg {key}={value!r} but the Dockerfile default is "
                    f"{defaults.get(key)!r} and row {row.image!r} sets no build arg; "
                    "CI would publish a different image than compose builds"
                )

    errors += [
        f"{image} has a row in {images_file}, but {repo} publishes it; remove the row"
        for image, repo in PUBLISHED_ELSEWHERE.items()
        if image in seen_images
    ]
    for path in stack_files(root):
        for name, image in stack_images(path):
            m = OWN_IMAGE.match(image)
            if m and m.group(1) not in seen_images and m.group(1) not in PUBLISHED_ELSEWHERE:
                errors.append(
                    f"{path.relative_to(root).as_posix()} service {name}: {IMAGE_PREFIX}{m.group(1)} "
                    f"has no row in {images_file}; CI no longer builds it"
                )

    for ctx in exempt:
        if ctx not in referenced:
            errors.append(
                f"EXEMPT_CONTEXTS entry {ctx} is not referenced by any compose file; remove it"
            )
    return errors, report


# --------------------------------------------------------------------------
# stack lint
# --------------------------------------------------------------------------


def stack_files(root: Path, globs=SWARM_STACK_GLOBS) -> list[Path]:
    found: set[Path] = set()
    for pattern in globs:
        found.update(p for p in root.glob(pattern) if p.is_file())
    return sorted(found)


def stack_images(path: Path) -> list[tuple[str, str]]:
    """(service, image) of one stack file; what is malformed is check_stacks' business."""
    try:
        doc = _load(path)
    except yaml.YAMLError:
        return []
    services = doc.get("services") if isinstance(doc, dict) else None
    return [
        (str(name), str((svc or {}).get("image")))
        for name, svc in (services if isinstance(services, dict) else {}).items()
    ]


def check_stacks(root: Path, globs=SWARM_STACK_GLOBS) -> tuple[list[str], list[Path]]:
    errors: list[str] = []
    files = stack_files(root, globs)
    for path in files:
        rel = path.relative_to(root).as_posix()
        try:
            doc = _load(path)
        except yaml.YAMLError as exc:
            errors.append(f"{rel}: unparseable YAML: {exc}")
            continue
        services = doc.get("services") if isinstance(doc, dict) else None
        if not isinstance(services, dict) or not services:
            errors.append(f"{rel}: no services")
            continue
        for name, svc in services.items():
            svc = svc or {}
            if "build" in svc:
                errors.append(
                    f"{rel}: service {name} has `build:`; swarm ignores it. Reference a pushed image by digest"
                )
            image = svc.get("image")
            if image is None:
                if "build" not in svc:
                    errors.append(f"{rel}: service {name} has no `image:`")
            elif not isinstance(image, str) or not PINNED_IMAGE.match(image):
                errors.append(
                    f"{rel}: service {name} image {image!r} is not pinned; use "
                    "`name@sha256:<64 hex>` (a `name:tag@sha256:...` form is allowed)"
                )
    return errors, files


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def _print_errors(title: str, errors: list[str]) -> None:
    sys.stderr.write(f"{title}: {len(errors)} problem(s)\n")
    for e in errors:
        sys.stderr.write(f"  - {e}\n")


def run_completeness(root: Path, images_file: str, verbose: bool) -> int:
    errors, report = check_completeness(root, images_file)
    if verbose:
        print("\n".join(report))
    if errors:
        _print_errors("GHCR coverage (#3597)", errors)
        return 1
    print(f"GHCR coverage ok: every compose build context has a row in {images_file}")
    return 0


def run_stacks(root: Path) -> int:
    errors, files = check_stacks(root)
    if errors:
        _print_errors("swarm stack lint (#3597)", errors)
        return 1
    if files:
        print(f"swarm stack lint ok: {len(files)} stack file(s) pinned by digest")
    else:
        print(f"swarm stack lint ok: no stack files match {', '.join(SWARM_STACK_GLOBS)} yet")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=["completeness", "stacks", "all"])
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--images", default=IMAGES_FILE)
    ap.add_argument("--verbose", "-v", action="store_true")
    args = ap.parse_args(argv)
    root = args.root.resolve()

    if args.command == "completeness":
        return run_completeness(root, args.images, args.verbose)
    if args.command == "stacks":
        return run_stacks(root)
    return run_completeness(root, args.images, args.verbose) | run_stacks(root)


if __name__ == "__main__":
    sys.exit(main())
