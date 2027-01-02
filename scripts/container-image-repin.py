#!/usr/bin/env python3
"""Bring the package updates of the nightly image build to the pins (#5240).

The stacks and add-ons pin the product images (ghcr.io/xore-inc/honeypot-*) by
digest. An image is built again every night without a cache, so its packages are
as new as its Dockerfile allows, but nothing that runs changes until a pin moves.
containers.yml calls this script in its full (nightly) runs:

  compare IMAGE DIGEST --out FILE
      in the build job of each image: which packages and start settings (user,
      command, ...) differ between the image just built and every digest of it
      that the repository pins

  apply --in DIR --body FILE
      once, after the builds: move the pins of the images whose packages or start
      settings differ and write one text for all of them. Prints the moved images as JSON.

The workflow pushes the result as one branch, bump/images-<run id>. The backup
host opens the pull request (apiary-watch@digest-bumps). Nothing
is merged or deployed by itself.

A parent image can change how a container starts (entry point, command, user,
...) and no package with it, so those settings are compared too. The text names
the settings that differ, never their values.

A pin does not move when the image has the same packages and settings, when the build is older
than the pinned one or not a successor of its commit, when it has more fixable
CRITICAL/HIGH findings than the pinned one, or when it is on HOLD. The text names
every image that differs and did not move, with the reason.

docs/CI-CD.md ("From the nightly build to the pins") describes the loop.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
REPOSITORY = "ghcr.io/xore-inc/honeypot-"
DIGEST = r"sha256:[0-9a-f]{64}"
# Text about old digests, not pins.
NOT_A_PIN_RE = re.compile(r"^(docs/|scripts/tests/|tests/)|\.md$")
REVISION = "org.opencontainers.image.revision"
# What an image says about how it starts. Everything else in its config is compared
# too, under its own name, except what only describes the build.
SETTINGS = {
    "Entrypoint": "entry point",
    "Cmd": "command",
    "User": "user",
    "Env": "environment",
    "ExposedPorts": "ports",
    "WorkingDir": "working directory",
    "Volumes": "volumes",
    "StopSignal": "stop signal",
    "Healthcheck": "health check",
}
BUILD_ONLY = {"Labels", "Image", "ArgsEscaped", "Hostname", "Domainname", "AttachStdin"}
BUILD_ONLY |= {"AttachStdout", "AttachStderr", "Tty", "OpenStdin", "StdinOnce"}

# Images whose pin a person moves, and why. The text names them while their
# packages are behind, so that they are not forgotten.
# Empty since the sensors moved to apiary-sensors, whose images.yml has `hold` (#4111).
HOLD: dict[str, str] = {}


def git(*args: str, root: Path = REPO_ROOT) -> str:
    return subprocess.run(
        ["git", *args], cwd=root, check=True, capture_output=True, text=True
    ).stdout


def pin_files(image: str, root: Path = REPO_ROOT) -> dict[str, set[Path]]:
    """digest -> the tracked files that pin it."""
    ref = re.compile(rf"{re.escape(REPOSITORY + image)}(?::[\w.-]+)?@({DIGEST})")
    listed = subprocess.run(
        ["git", "grep", "-lIF", f"{REPOSITORY}{image}"], cwd=root, capture_output=True, text=True
    )
    if listed.returncode > 1:  # 1 = no match
        raise RuntimeError(f"git grep: {listed.stderr.strip()}")
    found: dict[str, set[Path]] = {}
    for name in listed.stdout.splitlines():
        if not NOT_A_PIN_RE.search(name):
            for digest in ref.findall((root / name).read_text(encoding="utf-8")):
                found.setdefault(digest, set()).add(root / name)
    return found


# --------------------------------------------------------------------------
# compare
# --------------------------------------------------------------------------


def run_json(*command: str) -> dict:
    proc = subprocess.run(command, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"{' '.join(command[:3])}: {proc.stderr.strip()[-400:]}")
    return json.loads(proc.stdout)


def scan(ref: str) -> dict:
    """Packages, fixable CRITICAL/HIGH findings, build time and commit of an image."""
    doc = run_json(
        *("trivy", "image", "--quiet", "--scanners", "vuln", "--list-all-pkgs"),
        *("--severity", "CRITICAL,HIGH", "--ignore-unfixed", "--timeout", "30m"),
        *("--format", "json", ref),
    )
    return summarize(doc)


def summarize(doc: dict) -> dict:
    packages: dict[str, set[str]] = {}
    gated = 0
    for result in doc.get("Results") or []:
        gated += len(result.get("Vulnerabilities") or [])
        for package in result.get("Packages") or []:
            version = package.get("Version") or ""
            if package.get("Release"):
                version += f"-{package['Release']}"
            # A Python program built from a git tree carries the day of the build in its
            # version (cowrie 0.1.dev1+g<commit>.d20261223). That is no update.
            version = re.sub(r"\.d\d{8}$", "", version)
            # The program built in the image is a package too: its own module has
            # no version, or a pseudo version that names the commit.
            if version and package.get("Relationship") != "root":
                packages.setdefault(f"{result.get('Type')}: {package['Name']}", set()).add(version)
    config = (doc.get("Metadata") or {}).get("ImageConfig") or {}
    labels = (config.get("config") or {}).get("Labels") or {}
    # trivy does not list a runtime that was compiled into its base image. The
    # official images name it in the environment (PYTHON_VERSION, NODE_VERSION).
    for entry in (config.get("config") or {}).get("Env") or []:
        name, _, version = entry.partition("=")
        if name.endswith("_VERSION") and version:
            packages[f"env: {name}"] = {version}
    return {
        "packages": {name: sorted(versions) for name, versions in packages.items()},
        "gated": gated,
        "created": config.get("created") or "",
        "revision": labels.get(REVISION, ""),
        "settings": {
            key: value
            for key, value in (config.get("config") or {}).items()
            if value and key not in BUILD_ONLY
        },
    }


def changed_settings(old: dict, new: dict) -> list[str]:
    """The names of the start settings that differ."""
    return sorted(
        SETTINGS.get(key, key) for key in old.keys() | new.keys() if old.get(key) != new.get(key)
    )


def changed_packages(old: dict[str, list[str]], new: dict[str, list[str]]) -> list[str]:
    """`name old -> new` for every package whose versions differ."""
    return [
        f"{name.split(': ', 1)[1]} {', '.join(old.get(name, [])) or 'none'}"
        f" -> {', '.join(new.get(name, [])) or 'removed'}"
        for name in sorted(old.keys() | new.keys())
        if old.get(name) != new.get(name)
    ]


def verdict(old: dict, new: dict, changed: list[str]) -> str:
    """Why the pin stays although something differs; empty when it can move."""
    if not changed:
        return ""
    if new["created"][:19] <= old["created"][:19]:
        return "the pinned image is newer than this build"
    if new["gated"] > old["gated"]:
        return (
            f"the new build has more fixable CRITICAL/HIGH findings ({old['gated']} -> "
            f"{new['gated']})"
        )
    return ""


def cmd_compare(args: argparse.Namespace) -> int:
    pins = [d for d in sorted(pin_files(args.image)) if d != args.digest]
    row = {"image": args.image, "digest": args.digest, "revision": "", "pins": []}
    if pins:
        new = scan(f"{REPOSITORY}{args.image}@{args.digest}")
        row["revision"] = new["revision"]
        for digest in pins:
            old = scan(f"{REPOSITORY}{args.image}@{digest}")
            packages = changed_packages(old["packages"], new["packages"])
            settings = changed_settings(old["settings"], new["settings"])
            row["pins"].append(
                {
                    "digest": digest,
                    "revision": old["revision"],
                    "gated": [old["gated"], new["gated"]],
                    "packages": packages,
                    "settings": settings,
                    "stays": verdict(old, new, packages + settings),
                }
            )
            print(
                f"{args.image} {digest[7:19]}: {len(packages)} package(s) differ, "
                f"start settings: {', '.join(settings) or 'same'}"
            )
    else:
        print(f"{args.image}: no pin to compare with")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(row), encoding="utf-8")
    return 0


# --------------------------------------------------------------------------
# apply
# --------------------------------------------------------------------------


def is_successor(old: str, new: str, root: Path) -> bool:
    if not old or not new:
        return False
    proc = subprocess.run(
        ["git", "merge-base", "--is-ancestor", old, new], cwd=root, capture_output=True
    )
    return proc.returncode == 0


def source_commits(old: str, new: str, context: str, root: Path) -> list[str]:
    """The commits between two builds that changed more in `context` than digests.

    A new base image moves the digest in a FROM line. That is a package update,
    not a change of our code.
    """
    commits = []
    log = git("log", "--no-merges", "--format=%h %s", f"{old}..{new}", "--", context, root=root)
    for line in log.splitlines():
        sha = line.split(" ", 1)[0]
        diff = git(
            "show", "--format=", "--unified=0", "--no-renames", sha, "--", context, root=root
        )
        sides: dict[str, list[str]] = {"-": [], "+": []}
        for text in diff.splitlines():
            if text[:1] in sides and not text.startswith(("---", "+++")):
                sides[text[0]].append(re.sub(DIGEST, "", text[1:]))
        if sides["-"] != sides["+"] or not sides["-"]:
            commits.append(line)
    return commits


def short(items: list[str], limit: int) -> str:
    more = f" and {len(items) - limit} more" if len(items) > limit else ""
    return "; ".join(items[:limit]).replace("|", "/") + more


def apply(rows: list[dict], contexts: dict[str, str], root: Path) -> tuple[list[dict], str]:
    """Move the pins. Returns the moved images and the text for the pull request."""
    moved, stays = [], []
    for row in sorted(rows, key=lambda r: r["image"]):
        image = row["image"]
        files = pin_files(image, root)
        for pin in row["pins"]:
            old = pin["digest"]
            if not (pin["packages"] or pin["settings"]) or old not in files:
                continue
            reason = HOLD.get(image) or pin["stays"]
            if not reason and not is_successor(pin["revision"], row["revision"], root):
                reason = "the pinned image was not built from an earlier commit of main"
            if reason:
                stays.append((image, reason, pin["packages"], pin["settings"]))
                continue
            for path in files[old]:
                text = path.read_text(encoding="utf-8")
                path.write_text(
                    re.sub(
                        rf"({re.escape(REPOSITORY + image)}(?::[\w.-]+)?@){old}",
                        rf"\g<1>{row['digest']}",
                        text,
                    ),
                    encoding="utf-8",
                )
            moved.append(
                {
                    "image": image,
                    "digest": row["digest"],
                    "old": old,
                    "gated": pin["gated"],
                    "packages": pin["packages"],
                    "settings": pin["settings"],
                    "commits": source_commits(
                        pin["revision"], row["revision"], contexts[image], root
                    ),
                    "files": sorted(str(p.relative_to(root)) for p in files[old]),
                }
            )
    return moved, text_of(moved, stays)


def text_of(moved: list[dict], stays: list[tuple[str, str, list[str], list[str]]]) -> str:
    lines = [
        "The nightly build differs from these pinned images.",
        "",
        "| image | new digest | fixable CRITICAL/HIGH | packages |",
        "|---|---|---|---|",
    ]
    for m in moved:
        lines.append(
            f"| `{m['image']}` | `{m['digest'][7:19]}` | {m['gated'][0]} -> {m['gated'][1]} "
            f"| {len(m['packages'])}: {short(m['packages'], 6)} |"
        )
    starts = [m for m in moved if m["settings"]]
    if starts:
        lines += [
            "",
            "These start differently from the pinned image. Read this before the deploy:",
            "",
            *(f"- `{m['image']}`: {', '.join(m['settings'])}" for m in starts),
        ]
    code = [m for m in moved if m["commits"]]
    if code:
        lines += [
            "",
            "These also bring changes from main that the pinned image does not have yet. Read",
            "them before the merge, or put the old digest back:",
            "",
            *(f"- `{m['image']}`: {short(m['commits'], 8)}" for m in code),
        ]
    if stays:
        lines += [
            "",
            "Newer build, pin not moved:",
            "",
            *(
                f"- `{i}`: {reason} ({len(p)} package(s) behind"
                + (f"; starts differently: {', '.join(s)}" if s else "")
                + ")"
                for i, reason, p, s in stays
            ),
        ]
    lines += [
        "",
        "Merge under the normal rule, then deploy each stack through its documented path and",
        'verify it (docs/CI-CD.md, "From the nightly build to the pins"). For a decoy, compare',
        "its answers with those of the running one first.",
    ]
    return "\n".join(lines) + "\n"


def cmd_apply(args: argparse.Namespace) -> int:
    import yaml

    images = yaml.safe_load(
        (REPO_ROOT / ".github/container-images.yml").read_text(encoding="utf-8")
    )
    contexts = {str(e["image"]): str(e["context"]) for e in images["images"]}
    rows = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(args.dir.rglob("*.json"))]
    moved, text = apply([r for r in rows if r["image"] in contexts], contexts, REPO_ROOT)
    args.body.write_text(text, encoding="utf-8")
    print(json.dumps([{k: m[k] for k in ("image", "digest")} for m in moved]))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("compare")
    c.add_argument("image")
    c.add_argument("digest")
    c.add_argument("--out", type=Path, required=True)
    a = sub.add_parser("apply")
    a.add_argument("--in", dest="dir", type=Path, required=True)
    a.add_argument("--body", type=Path, required=True)
    args = parser.parse_args(argv)
    return {"compare": cmd_compare, "apply": cmd_apply}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
