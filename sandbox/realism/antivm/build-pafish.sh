#!/usr/bin/env bash
# build-pafish.sh -- build pafish64.exe from the official source, pinned.
#
# pafish (https://github.com/a0rtega/pafish) is an anti-VM / anti-sandbox
# detection test. It is ONLY BUILT here and never executed on this host: it is
# meant to run inside the isolated Windows sandbox VM as a sample, to measure
# which of its checks the decoy-realism layer (#4182) defeats.
#
# Pin: tag v0.6 (a lightweight, unsigned tag) -> commit
#      b497899ff355ea7b9ecc1f5cd34a9fd1def02aec  (2021-11-09, "Update changelog").
# Upstream does not sign tags or commits, so the integrity anchor is the full
# commit SHA, verified after the clone. The GitHub release asset
# (pafish64.exe) is fetched for COMPARISON ONLY: its SHA-256 is recorded next
# to the local build so a reviewer can see how the two differ (different
# toolchain => different bytes is expected; the asset is never run).
#
# Toolchain: mingw-w64 (x86_64-w64-mingw32-gcc). Rocky/RHEL 10:
#   sudo dnf install --enablerepo=crb mingw64-gcc mingw64-winpthreads-static
#
# Usage:
#   build-pafish.sh [--out DIR] [--no-compare]
# Output: DIR/pafish64.exe, DIR/pafish64.exe.sha256, DIR/pafish-build.txt
set -euo pipefail

PAFISH_REPO="${PAFISH_REPO:-https://github.com/a0rtega/pafish.git}"
PAFISH_TAG="${PAFISH_TAG:-v0.6}"
PAFISH_COMMIT="${PAFISH_COMMIT:-b497899ff355ea7b9ecc1f5cd34a9fd1def02aec}"
ASSET_URL="https://github.com/a0rtega/pafish/releases/download/${PAFISH_TAG}/pafish64.exe"
CC="${CC:-x86_64-w64-mingw32-gcc}"

out="$HOME/apiary-rebuild-20261018/evidence/win-sandbox-antivm"
compare=1
while [ $# -gt 0 ]; do
  case "$1" in
    --out)
      out="$2"; shift 2
      ;;
    --no-compare)
      compare=0; shift
      ;;
    -h | --help)
      sed -n '2,24p' "$0"; exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2; exit 2
      ;;
  esac
done

command -v "$CC" >/dev/null || {
  echo "missing $CC (see header for the dnf line)" >&2; exit 1
}
command -v git >/dev/null || {
  echo "missing git" >&2; exit 1
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

git clone --quiet "$PAFISH_REPO" "$work/src"
git -C "$work/src" checkout --quiet --detach "$PAFISH_TAG"

got="$(git -C "$work/src" rev-parse HEAD)"
if [ "$got" != "$PAFISH_COMMIT" ]; then
  echo "SOURCE MISMATCH: $PAFISH_TAG is $got, expected $PAFISH_COMMIT -- refusing to build" >&2
  exit 1
fi

sig="unsigned (lightweight tag, no upstream signatures)"
if [ "$(git -C "$work/src" cat-file -t "refs/tags/$PAFISH_TAG")" = "tag" ]; then
  if git -C "$work/src" verify-tag "$PAFISH_TAG" >/dev/null 2>&1; then
    sig="tag signature verified"
  else
    sig="annotated tag, signature NOT verifiable"
  fi
fi

mkdir -p "$out"
(
  cd "$work/src/pafish"
  mkdir -p Objects/MingW Output/MingW
  # --no-insert-timestamp: zero the PE TimeDateStamp so two builds of the same
  # commit with the same toolchain are byte-identical.
  # -std=gnu17: pafish uses unprototyped `int (*)()` callbacks, which GCC 15
  # (default C23) rejects. The source is not modified.
  make -f Makefile64.linux CC="$CC" \
    CFLAGS="-Wall -Wextra -Wpedantic -O0 -Wno-cast-function-type -std=gnu17" \
    LINK="$CC" WINDRES="${CC%-gcc}-windres" \
    LIBS="-lwsock32 -liphlpapi -lsetupapi -lmpr -lole32 -lwbemuuid -loleaut32 -lws2_32 -s -Wl,--no-insert-timestamp" \
    >"$work/make.log" 2>&1 || {
      tail -30 "$work/make.log" >&2; exit 1
    }
)
exe="$work/src/pafish/Output/MingW/pafish64.exe"
[ -s "$exe" ] || {
  echo "build produced no pafish64.exe" >&2; exit 1
}
install -m 0644 "$exe" "$out/pafish64.exe"
(cd "$out" && sha256sum pafish64.exe >pafish64.exe.sha256)
sha="$(cut -d' ' -f1 "$out/pafish64.exe.sha256")"

asset_sha="not compared"
if [ "$compare" = 1 ]; then
  if curl -fsSL --max-time 120 -o "$work/asset.exe" "$ASSET_URL"; then
    asset_sha="$(sha256sum "$work/asset.exe" | cut -d' ' -f1)"
  else
    asset_sha="download failed"
  fi
fi

{
  echo "pafish tag:        $PAFISH_TAG"
  echo "pafish commit:     $got (verified against pin)"
  echo "signature:         $sig"
  echo "compiler:          $("$CC" --version | head -1)"
  echo "built pafish64:    $sha"
  echo "release asset:     $asset_sha  ($ASSET_URL, comparison only, never executed)"
  echo "built at:          $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} | tee "$out/pafish-build.txt"
