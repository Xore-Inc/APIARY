"""Regression test for #2314: base-image digests that were replaced do not come back.

A tag moves on while its pinned digest stays, and the fixes never reach the image. Each
digest below was replaced by a newer build of the same tag or by a newer version. The
sensors' Dockerfiles are in Xore-Inc/apiary-sensors.
"""

import pathlib
import subprocess

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SELF_RELPATH = "tests/docs/test_2314_fix.py"

REPLACED = {
    "golang:1.26-alpine": (
        "sha256:0178a641fbb4858c5f1b48e34bdaabe0350a330a1b1149aabd498d0699ff5fb2",
    ),
    "python:3.14-slim": (
        "sha256:a7fb1e634c4a578f9e0bd6327f11a3cde11b7a9395f48e24360c0988bcc5c2bc",
        "sha256:cae66f2ef0ec51a9891263eeee7f987dacf0a9879e8aa9353d5606e0530619a5",
    ),
    "python:3.11-slim": (
        "sha256:90744cff8f32887f075c47d747a173ff333e9e98801667af93c357fa9f5e28ff",
        "sha256:1042b61448fef4ba92d16a8c7eb4996d027568ce64792a7877fd88511e0af7c6",
    ),
    "python:3.10-slim": (
        "sha256:63669fd2563fa90b0442fa7b568e66e3667755636cda086d7bcaaa895f66fe39",
        "sha256:38758a82a44d1acb9bae3dd5f7d2a55452fb44a5ceca7c4589f360f2c4aa3d0c",
    ),
    "python:3.12-slim": (
        "sha256:dd29372629eeba2dd003fd9e9d35a5b8236c44727875a0364254b5127af88e65",
        "sha256:09f7da3bc104798d0afb40bc08d23ab2da20a76130cec1f2ef170848f5d85217",
    ),
    "debian:bookworm-slim": (
        "sha256:abd67ffcfa541b485a3dff59865ab629aa048a6c613e639d36e7456b0b229241",
        "sha256:3783cc01769c7b2b1b83a5c5ad96c815348e28ed7da68e2e3687004faa906251",
    ),
    "valkey/valkey:9.1.2-alpine3.24": (
        "sha256:ee91f7a174ac4d6a6b0685b3a60e321f0a9dbbb691f9b0e285be2ba1d1be8328",
        "sha256:de31910896150d5e754a07d57d227cfdde4e258ddd0d1aa4607f2d2f95843715",
        "sha256:ccfa19b0d743e48927e1c8c14e39e0acb97b5cea347fef0bfe340247fea920cd",
    ),
    "postgres:18.6-bookworm": (
        "sha256:7d2695c3aa88e792e8b3b233e7e4adb296a20412c6c0ca361e3edaaacfada108",
        "sha256:1c59e2c3c818eaa0f0628f695b36e7c9e362d6b219b36a54a32df645cbd7e1af",
    ),
    "redis:7-alpine": (
        "sha256:e7723ff73d963f5cc6d9c4643ea3d989527a402a319239054e9472a7fb9219a2",
        "sha256:ff02b58f971e7d7d156a1267e283fcbbeee91773b6aa36c49dac28ecfe28eadf",
    ),
}


def test_no_replaced_digest_is_pinned_anywhere():
    tracked = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO_ROOT, check=True, capture_output=True, text=True
    ).stdout.split("\0")
    offenders = []
    for relpath in filter(None, tracked):
        path = REPO_ROOT / relpath
        build_file = path.name.startswith("Dockerfile") or path.suffix in {".yml", ".yaml", ".sh"}
        if relpath == SELF_RELPATH or not build_file or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        offenders += [
            f"{relpath}: {image}@{digest}"
            for image, digests in REPLACED.items()
            for digest in digests
            if digest in text
        ]
    assert not offenders, "replaced digests are pinned again:\n" + "\n".join(offenders)
