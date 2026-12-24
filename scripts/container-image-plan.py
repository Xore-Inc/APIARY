#!/usr/bin/env python3
"""Decide which images containers.yml builds, and publish the rest unchanged (#4995).

98% of the image builds on main were for images whose sources had not changed.
Two commands, both called by .github/workflows/containers.yml:

  plan      which images of .github/container-images.yml this run builds
  publish   give the unchanged images this commit's tag by copying the digest
            published last, check every image, and write the digest manifest

What an image is compared with
  A pull request is compared with its base branch. A push to main is compared
  with the last commit whose digest manifest was published, NOT with the
  previous commit: the previous commit's run may be red or still going, and
  then its images do not exist. The unchanged images are copied from that same
  manifest, by digest, so a tag that moved in between cannot change them.
  Whenever something is unknown (no manifest, unreadable diff, API error) the
  run builds everything.

What counts as a change (reasons_to_build)
  - a path in the build context, including one that was moved out of it (#5001);
  - the image's own entry in container-images.yml;
  - the scripts CI runs against that image (ROW_INPUTS);
  - the build workflow or this script (GLOBAL_INPUTS): everything builds.
  The commit SHA that is compiled into backend-service does not count. An
  unchanged backend image keeps the revision it was built from;
  scripts/verify-deploy.sh --same-path knows that.

What this cannot see: a change outside the repository, such as a package that
disappears or a new CVE in an unchanged image. The nightly full build
(scripts/nightly-image-build.py) finds those.

Usage:
  container-image-plan.py plan [--full] [--pr-base SHA]
  container-image-plan.py publish --owner OWNER --sha SHA --out FILE
      (PLAN: the plan's `copies` output; TAGS: extra tags, space separated)
"""

from __future__ import annotations

import argparse
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import time
import zipfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "check_swarm_images", Path(__file__).resolve().with_name("check-swarm-images.py")
)
images_mod = sys.modules.get("check_swarm_images") or importlib.util.module_from_spec(_spec)
if "check_swarm_images" not in sys.modules:
    sys.modules["check_swarm_images"] = images_mod
    _spec.loader.exec_module(images_mod)

ROOT = images_mod.ROOT
IMAGES_FILE = images_mod.IMAGES_FILE
WORKFLOW = ".github/workflows/containers.yml"
ARTIFACT = "image-digests"
DIGEST = images_mod.DIGEST

# Changing one of these rebuilds every image: they decide how images are built
# and published, or (.gitattributes) what a checkout contains.
GLOBAL_INPUTS = (
    WORKFLOW,
    "scripts/container-image-plan.py",
    "scripts/check-swarm-images.py",
    ".gitattributes",
)
# Scripts that CI runs against the images whose entry sets the flag. A change
# to one of them is only proven by running it, so it rebuilds those images.
# scripts/tests/test_4995_image_plan.py fails when the workflow gains another.
ROW_INPUTS = {
    "boot_smoke": ("scripts/boot-smoke-image.sh",),
    "sbom": (
        "scripts/generate-image-sbom.sh",
        "scripts/scan-image-sbom.sh",
        "scripts/install-trivy.sh",
        "scripts/prune-image-sbom.sh",
    ),
}


def git(*args: str, root: Path = ROOT) -> str | None:
    """stdout, or None when git fails (unknown commit, no repository)."""
    out = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)
    return out.stdout if out.returncode == 0 else None


# --------------------------------------------------------------------------
# plan
# --------------------------------------------------------------------------


def changed_files(base: str, head: str = "HEAD", root: Path = ROOT) -> list[str] | None:
    # --no-renames: with rename detection a file that was moved is listed only
    # under its new path, and the image that lost it looks unchanged (#5001).
    out = git("diff", "--name-only", "--no-renames", "-z", base, head, root=root)
    return None if out is None else [line for line in out.split("\0") if line]


def entries(text: str | None) -> dict[str, dict]:
    """image name -> its entry. Empty for a missing or unreadable file."""
    if not text:
        return {}
    try:
        return {str(e["image"]): e for e in images_mod.yaml.safe_load(text)["images"]}
    except (images_mod.yaml.YAMLError, KeyError, TypeError):
        return {}


def contexts(entry: dict) -> list[str]:
    also = str(entry.get("also_contexts") or "").replace(",", " ").split()
    return [os.path.normpath(c) for c in (str(entry["context"]), *also)]


def reasons_to_build(
    rows: dict[str, dict],
    changed: list[str] | None,
    old_rows: dict[str, dict],
    published: dict[str, dict] | None = None,
) -> dict[str, str]:
    """image -> why it is built. An image that is not listed is unchanged.

    `published` holds the images of the manifest to copy from; None on a pull
    request, where nothing is copied.
    """
    if changed is None:
        return dict.fromkeys(rows, "nothing to compare with")
    everything = next((path for path in GLOBAL_INPUTS if path in changed), None)
    if everything:
        return dict.fromkeys(rows, f"{everything} changed")
    reasons = {}
    for image, entry in rows.items():
        prefixes = tuple(c + "/" for c in contexts(entry))
        inputs = [p for flag, paths in ROW_INPUTS.items() if entry.get(flag) for p in paths]
        hit = next((p for p in changed if p.startswith(prefixes) or p in inputs), None)
        if hit:
            reasons[image] = f"{hit} changed"
        elif old_rows.get(image) != entry:
            reasons[image] = f"its entry in {IMAGES_FILE} is new or changed"
        elif published is not None and image not in published:
            reasons[image] = "it was never published"
    return reasons


def gh_api(path: str) -> bytes:
    out = subprocess.run(["gh", "api", path], capture_output=True)
    if out.returncode != 0:
        raise RuntimeError(f"gh api {path}: {out.stderr.decode(errors='replace').strip()}")
    return out.stdout


def is_ancestor(commit: str, head: str, root: Path = ROOT) -> bool:
    return git("merge-base", "--is-ancestor", commit, head, root=root) is not None


def published_runs(repo: str, branch: str, api: Callable[[str], bytes] = gh_api) -> list[dict]:
    """The digest manifests published from `branch`, newest first."""
    found = json.loads(api(f"repos/{repo}/actions/artifacts?name={ARTIFACT}&per_page=100"))
    return [
        a
        for a in found["artifacts"]
        if not a["expired"]
        and a["workflow_run"]["head_branch"] == branch
        # A fork can have a branch called main too.
        and a["workflow_run"]["head_repository_id"] == a["workflow_run"]["repository_id"]
    ]


def read_manifest(repo: str, artifact: dict, api: Callable[[str], bytes] = gh_api) -> dict:
    """The manifest in `artifact`, or RuntimeError when it is not one of ours."""
    run_id, commit = artifact["workflow_run"]["id"], artifact["workflow_run"]["head_sha"]
    run = json.loads(api(f"repos/{repo}/actions/runs/{run_id}"))
    if run["path"].split("@")[0] != WORKFLOW or run["event"] == "pull_request":
        raise RuntimeError(f"run {run_id} is {run['path']} on {run['event']}")
    with zipfile.ZipFile(
        io.BytesIO(api(f"repos/{repo}/actions/artifacts/{artifact['id']}/zip"))
    ) as z:
        manifest = json.loads(z.read(f"{ARTIFACT}.json"))
    if manifest.get("schema") != 1 or manifest.get("commit") != commit or not manifest["images"]:
        raise RuntimeError(f"run {run_id} has no usable manifest for {commit}")
    return manifest


def last_published(
    repo: str,
    branch: str,
    head: str = "HEAD",
    root: Path = ROOT,
    api: Callable[[str], bytes] = gh_api,
) -> dict | None:
    """The manifest of the closest published ancestor of `head` (or of `head`)."""
    candidates = []
    for artifact in published_runs(repo, branch, api):
        commit = artifact["workflow_run"]["head_sha"]
        if is_ancestor(commit, head, root):
            behind = int(git("rev-list", "--count", f"{commit}..{head}", root=root) or 0)
            candidates.append((behind, artifact))
    # Stable sort: for one commit the newest manifest stays first.
    for _, artifact in sorted(candidates, key=lambda c: c[0])[:3]:
        try:
            return read_manifest(repo, artifact, api)
        except (RuntimeError, KeyError, ValueError, zipfile.BadZipFile) as exc:
            print(f"::warning::skipping a digest manifest: {exc}", file=sys.stderr)
    return None


def pr_base(fallback: str, root: Path = ROOT) -> str:
    """The commit a pull request's checkout is compared with.

    HEAD is GitHub's merge commit, whose first parent is the base branch as it
    was merged: the diff is exactly the pull request. The event's base SHA can
    be older and would add main's own changes. A pull request on another base
    can be pointed at main later: it is compared with main from the start.
    """
    if os.environ.get("GITHUB_BASE_REF", "main") not in ("", "main"):
        return (git("merge-base", "origin/main", "HEAD", root=root) or "").strip()
    parents = (git("rev-list", "--parents", "-n", "1", "HEAD", root=root) or "").split()[1:]
    return parents[0] if len(parents) == 2 else fallback


def make_plan(
    root: Path,
    event: str,
    repo: str,
    branch: str,
    full: bool = False,
    pr_base_sha: str = "",
    api: Callable[[str], bytes] = gh_api,
) -> tuple[dict[str, str], dict[str, dict], str]:
    """(image -> reason to build, image -> digest to copy, what it was compared with)."""
    rows = entries((root / IMAGES_FILE).read_text(encoding="utf-8"))
    if not rows:
        raise RuntimeError(f"no images in {IMAGES_FILE}")
    if full:
        return dict.fromkeys(rows, "full build"), {}, "nothing (full build)"
    manifest, base = None, ""
    if event == "pull_request":
        base = pr_base(pr_base_sha, root)
    else:
        try:
            manifest = last_published(repo, branch, root=root, api=api)
        except (RuntimeError, KeyError, ValueError) as exc:
            print(f"::warning::cannot list the published images: {exc}", file=sys.stderr)
        base = manifest["commit"] if manifest else ""
    changed = changed_files(base, root=root) if base else None
    old = entries(git("show", f"{base}:{IMAGES_FILE}", root=root)) if base else {}
    published = manifest["images"] if manifest else None
    reasons = reasons_to_build(rows, changed, old, published)
    copies = {
        image: {
            "digest": published[image]["digest"],
            "source_commit": published[image].get("source_commit", manifest["commit"]),
        }
        for image in rows
        if manifest and image not in reasons
    }
    return reasons, copies, base or "nothing"


def write_output(**values: str) -> None:
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.writelines(f"{key}={value}\n" for key, value in values.items())


def summary(text: str) -> None:
    print(text)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")


def run_plan(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    reasons, copies, base = make_plan(
        root,
        args.event,
        os.environ.get("GITHUB_REPOSITORY", ""),
        args.branch,
        full=args.full,
        pr_base_sha=args.pr_base,
    )
    rows = entries((root / IMAGES_FILE).read_text(encoding="utf-8"))
    # Without a commit to compare with, the sandbox checks run as well.
    changed = changed_files(base, root=root)
    sandbox = changed is None or any(p.startswith(("sandbox/", WORKFLOW)) for p in changed)
    lines = [f"### {len(reasons)} of {len(rows)} images to build", "", f"Compared with {base}.", ""]
    if reasons:
        lines += ["| image | why |", "|---|---|"]
        lines += [f"| `{image}` | {why} |" for image, why in reasons.items()]
    summary("\n".join(lines))
    # A row without these keys would leave `matrix.<key>` empty, which the
    # workflow treats as "no".
    write_output(
        count=str(len(reasons)),
        sandbox=str(sandbox).lower(),
        matrix=json.dumps({"include": [rows[image] for image in reasons]}),
        copies=json.dumps(copies),
    )
    return 0


# --------------------------------------------------------------------------
# publish
# --------------------------------------------------------------------------


def docker_retry(*args: str, attempts: int = 4, delay: int = 5) -> str:
    """stdout of a docker command. ghcr's read path can trail its write path by
    seconds, and single requests time out, hence the retries."""
    last = ""
    for attempt in range(1, attempts + 1):
        proc = subprocess.run(["docker", *args], capture_output=True, text=True)
        if proc.returncode == 0:
            return proc.stdout.strip()
        last = (proc.stderr or proc.stdout).strip()
        if attempt < attempts:
            time.sleep(delay * 2 ** (attempt - 1))
    raise RuntimeError(f"docker {' '.join(args)}: {last}")


def registry_digest(ref: str) -> str:
    """The digest `docker pull <ref>` resolves: the index for a multi-platform
    or attested push, exactly what build-push-action reports as `digest`."""
    return docker_retry("buildx", "imagetools", "inspect", ref, "--format", "{{.Manifest.Digest}}")


def registry_tag(repository: str, digest: str, tags: list[str]) -> None:
    """Point `tags` at a digest that is already in `repository`."""
    targets = [arg for tag in tags for arg in ("--tag", f"{repository}:{tag}")]
    docker_retry(
        "buildx", "imagetools", "create", "--prefer-index=false", *targets, f"{repository}@{digest}"
    )


def superseded(
    repo: str, branch: str, sha: str, api: Callable[[str], bytes] = gh_api
) -> str | None:
    """A newer commit on `branch` whose manifest is already published, if any."""
    for artifact in published_runs(repo, branch, api):
        other = artifact["workflow_run"]["head_sha"]
        if other == sha:
            continue
        status = json.loads(api(f"repos/{repo}/compare/{sha}...{other}?per_page=1"))["status"]
        # Newest first, so the first one that is not ahead ends the search.
        return other if status == "ahead" else None
    return None


def build_manifest(
    root: Path,
    owner: str,
    sha: str,
    copies: dict[str, dict],
    resolve: Callable[[str], str] = registry_digest,
    tag: Callable[[str, str, list[str]], None] = registry_tag,
    repository: str = "",
    run_id: str = "",
) -> dict:
    """Tag the unchanged images, resolve every image, and describe the result."""
    rows = images_mod.matrix_rows(root)
    services: dict[tuple[str, str], list[str]] = {}
    for b in images_mod.compose_builds(root):
        if b.context:
            services.setdefault((b.context, b.dockerfile), []).append(f"{b.file}:{b.service}")
    commit_tag = f"sha-{sha[:7]}"

    def one(row) -> dict:
        repo = f"{images_mod.REGISTRY}/{owner.lower()}/{images_mod.IMAGE_PREFIX}{row.image}"
        copy = copies.get(row.image)
        if copy:
            tag(repo, copy["digest"], [commit_tag])
        digest = resolve(f"{repo}:{commit_tag}")
        if not DIGEST.match(digest):
            raise RuntimeError(f"{row.image}: {digest!r} is not a sha256 digest")
        if copy and digest != copy["digest"]:
            raise RuntimeError(f"{row.image}: copied {copy['digest']} but the tag has {digest}")
        compose = {s for c in row.contexts for s in services.get((c, row.dockerfile), [])}
        return {
            "repository": repo,
            "digest": digest,
            "ref": f"{repo}@{digest}",
            "context": row.context,
            "compose_services": sorted(compose),
            # The commit this image was built from. Older than `commit` for an
            # image that did not change.
            "source_commit": copy["source_commit"] if copy else sha,
        }

    ordered = sorted(rows, key=lambda r: r.image)
    with ThreadPoolExecutor(max_workers=8) as pool:
        infos = list(pool.map(one, ordered))
    return {
        "schema": 1,
        "repository": repository,
        "commit": sha,
        "run_id": run_id,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "images": {row.image: info for row, info in zip(ordered, infos, strict=True)},
    }


def manifest_markdown(manifest: dict) -> str:
    built = sum(i["source_commit"] == manifest["commit"] for i in manifest["images"].values())
    lines = [
        f"### Image digests for `{manifest['commit'][:12]}`",
        "",
        f"{built} built from this commit, {len(manifest['images']) - built} unchanged.",
        "",
        "| image | ref | built from |",
        "|---|---|---|",
    ]
    for name, info in manifest["images"].items():
        lines.append(f"| `{name}` | `{info['ref']}` | `{info['source_commit'][:7]}` |")
    lines.append("")
    return "\n".join(lines)


def extra_tags(ref: str, ref_name: str, default_branch: str) -> list[str]:
    """The moving tags of a push: the branch or tag name, and `latest` on the
    default branch."""
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", ref_name).strip("-.")
    if ref == f"refs/heads/{default_branch}":
        return [name, "latest"]
    return [name] if name else []


def run_publish(args: argparse.Namespace) -> int:
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    manifest = build_manifest(
        args.root.resolve(),
        args.owner,
        args.sha,
        json.loads(os.environ.get("COPIES") or "{}"),
        repository=repo,
        run_id=os.environ.get("GITHUB_RUN_ID", ""),
    )
    tags = extra_tags(
        os.environ.get("GITHUB_REF", ""), os.environ.get("GITHUB_REF_NAME", ""), args.branch
    )
    newer = superseded(repo, args.branch, args.sha) if "latest" in tags else None
    if newer:
        print(f"{newer} is already published; leaving {' and '.join(tags)} on it")
    elif tags:
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(
                pool.map(
                    lambda i: registry_tag(i["repository"], i["digest"], tags),
                    manifest["images"].values(),
                )
            )
    args.out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary(manifest_markdown(manifest))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--branch", default="main", help="the default branch")
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME", "push"))
    p.add_argument("--full", action="store_true", help="build every image")
    p.add_argument("--pr-base", default="", help="the pull request event's base SHA")
    p.set_defaults(func=run_plan)
    p = sub.add_parser("publish")
    p.add_argument("--owner", required=True)
    p.add_argument("--sha", required=True)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(func=run_publish)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
