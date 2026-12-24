"""#3923: open-base-image-repin-pr.sh --auto, run by a timer, opens each re-pin once."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "open-base-image-repin-pr.sh"
REF = "ghcr.io/xore-inc/base-debian:trixie-slim@sha256:"
OLD, NEW = f"FROM {REF}{'a' * 64}", f"FROM {REF}{'b' * 64}"

# Answers the calls the script makes from files in $STUB, and logs `pr create`.
GH = """#!/usr/bin/env bash
case "$*" in
  *matching-refs*) cat "$STUB/branches" ;;
  *compare*) cat "$STUB/compare.json" ;;
  *contents*) cat "$STUB/main" ;;
  "pr list"*--head*) q="${@: -1}"; jq -r "$q" "$STUB/prs.json" ;;
  "pr list"*) ;;
  "pr create"*) echo created >>"$STUB/log"; echo https://example.invalid/pull/1 ;;
esac
"""


def run(tmp_path: Path, *, branches: str, prs: list, main: str) -> tuple[str, bool]:
    (tmp_path / "bin").mkdir()
    gh = tmp_path / "bin/gh"
    gh.write_text(GH)
    gh.chmod(0o755)
    patch = f"@@ -1 +1 @@\n-{OLD}\n+{NEW}"
    (tmp_path / "compare.json").write_text(
        json.dumps({"files": [{"filename": "a/Dockerfile", "patch": patch}]})
    )
    (tmp_path / "branches").write_text(branches)
    (tmp_path / "prs.json").write_text(json.dumps(prs))
    (tmp_path / "main").write_text(main + "\n")
    env = os.environ | {
        "PATH": f"{tmp_path}/bin:{os.environ['PATH']}",
        "STUB": str(tmp_path),
        "HOME": str(tmp_path),
    }
    out = subprocess.run(
        ["bash", str(SCRIPT), "--auto"], env=env, cwd=tmp_path, capture_output=True, text=True
    )
    assert out.returncode == 0, out.stderr
    return out.stdout, (tmp_path / "log").exists()


BRANCH = "refs/heads/ci/base-image-repin-12\n"
OURS = {"url": "u", "isCrossRepository": False}
FORK = {"url": "u", "isCrossRepository": True}


@pytest.mark.parametrize(
    ("branches", "prs", "main", "opened"),
    [
        (BRANCH, [], OLD, True),
        (BRANCH, [FORK], OLD, True),  # a fork's branch of the same name is not ours
        (BRANCH, [OURS], OLD, False),  # open, merged or closed: someone decided
        (BRANCH, [], NEW, False),  # reached main in another PR
        ("", [], OLD, False),
    ],
)
def test_auto(tmp_path, branches, prs, main, opened) -> None:
    out, created = run(tmp_path, branches=branches, prs=prs, main=main)
    assert created is opened, out


def test_images_opens_the_nightly_branch_with_the_text_of_its_commit(tmp_path) -> None:
    (tmp_path / "bin").mkdir()
    gh = tmp_path / "bin/gh"
    gh.write_text(
        GH.replace("created >>", '"$@" >>').replace(
            '"pr create"*)', '"pr create"*) cp "${@: -1}" "$STUB/body";'
        )
    )
    gh.chmod(0o755)
    (tmp_path / "branches").write_text(
        "refs/heads/ci/image-repin-9\nrefs/heads/ci/image-repin-12\n"
    )
    (tmp_path / "prs.json").write_text("[]")
    (tmp_path / "main").write_text(OLD + "\n")
    message = "subject\n\n| `galah` | new |\n"
    patch = f"@@ -1 +1 @@\n-{OLD}\n+{NEW}"
    (tmp_path / "compare.json").write_text(
        json.dumps(
            {
                "files": [{"filename": "a", "patch": patch}],
                "commits": [{"commit": {"message": message}}],
            }
        )
    )
    env = os.environ | {
        "PATH": f"{tmp_path}/bin:{os.environ['PATH']}",
        "STUB": str(tmp_path),
        "HOME": str(tmp_path),
    }
    out = subprocess.run(
        ["bash", str(SCRIPT), "--auto", "--images"],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert out.returncode == 0, out.stderr
    log = (tmp_path / "log").read_text()
    assert "--head ci/image-repin-12 --label image-repin" in log
    body = (tmp_path / "body").read_text()
    assert body.startswith("| `galah` | new |") and "actions/runs/12" in body
