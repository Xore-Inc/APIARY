#!/usr/bin/env bash
# Rebuilds the reverse-engineering benchmark corpus from source inside the
# exact build environment the corpus's own provenance claims (README.md),
# and fails if the rebuild does not reproduce manifest.json byte-for-byte --
# the corpus's disassembly text and hashes are the actual evaluation
# artifact, so a stale or hand-edited manifest.json is exactly the kind of
# drift #159's "CI verifies ... reproducible generation" exists to catch.
#
# Also runs the fast structural/safety checks (validate_manifest.py) and the
# executable semantic checks (verify_semantics.py) against the freshly
# rebuilt corpus, so all three of #159's CI requirements -- provenance,
# fixture safety, and reproducible generation -- run from one entry point.
#
# Must run inside debian:trixie-slim (or be given the packages the
# "Rebuilding" section of README.md lists) as root -- the toolchain versions
# are part of the recorded provenance, and package installation needs root.
#
# Usage: from a debian:trixie-slim container with the repo checked out,
#   analysis/ghidra/benchmarks/corpus/ci_verify.sh
#
# CI splits this in two (#4995), because the toolchain is a 313 MB download:
#   --install-only         install the toolchain and stop; run as an image build
#                          step, so Docker reuses it until the base image or
#                          this file changes
#   --toolchain-installed  verify in a fresh container of that image
set -euo pipefail

# This script runs as root (it apt-installs a toolchain) against a bind-mounted
# checkout, so every python3 invocation below would drop root-owned
# __pycache__/*.pyc into the caller's working tree. On a self-hosted runner
# that is not cosmetic: actions/checkout's clean step then cannot unlink them,
#
#   ##[error]File was unable to be removed Error: EACCES: permission denied,
#   unlink '.../analysis/ghidra/benchmarks/__pycache__/polarity.cpython-313.pyc'
#
# and EVERY subsequent job on that runner fails at checkout until someone
# deletes the files by hand -- one green job poisons the runner for all of
# them. Seen live on 2026-09-05, where it took out most of two PRs' checks.
export PYTHONDONTWRITEBYTECODE=1

corpus_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

mode="${1:-}"
case "$mode" in
  "" | --install-only | --toolchain-installed) ;;
  *)
    echo "usage: ci_verify.sh [--install-only | --toolchain-installed]" >&2
    exit 2
    ;;
esac

if [ "$mode" != --toolchain-installed ]; then
  echo "::group::install toolchains"
  apt-get -o APT::Sandbox::User=root update -qq
  apt-get -o APT::Sandbox::User=root install -y -qq --no-install-recommends \
    gcc clang binutils python3 qemu-user \
    gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
    gcc-multilib-i686-linux-gnu \
    gcc-mipsel-linux-gnu libc6-dev-mipsel-cross \
    gcc-arm-linux-gnueabihf libc6-dev-armhf-cross
  echo "::endgroup::"
fi
if [ "$mode" = --install-only ]; then
  exit 0
fi

echo "::group::structural and safety validation"
python3 "$corpus_dir/validate_manifest.py"
echo "::endgroup::"

# Fixed paths, not mktemp: this always runs in a fresh, disposable CI
# container, so there is nothing to collide with and nothing worth cleaning
# up afterward.
rm -rf /src /harness /work
mkdir -p /src /harness /work/corpus
cp "$corpus_dir"/src/*.c /src/
cp "$corpus_dir"/harness/*.c /harness/
cp "$corpus_dir/build_corpus.py" /work/build_corpus.py
cp "$corpus_dir/verify_semantics.py" /work/verify_semantics.py

echo "::group::rebuild corpus and diff against the committed manifest"
python3 /work/build_corpus.py
if ! diff -q "$corpus_dir/manifest.json" /work/corpus/manifest.json >/dev/null; then
  echo "FAIL: a fresh rebuild does not reproduce the committed manifest.json byte-for-byte." >&2
  echo "Either the source/toolchain changed without regenerating manifest.json, or a build is not reproducible." >&2
  diff "$corpus_dir/manifest.json" /work/corpus/manifest.json | head -50 >&2
  exit 1
fi
echo "rebuild matches the committed manifest.json exactly"
echo "::endgroup::"

echo "::group::executable semantic checks"
python3 /work/verify_semantics.py
echo "::endgroup::"
