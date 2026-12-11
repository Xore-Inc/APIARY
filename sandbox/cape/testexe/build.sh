#!/usr/bin/env bash
# Builds appdata_probe.exe (#4106, #4110) with mingw-w64 from appdata_probe.c only.
# The result is a throwaway test binary for the CAPE VM; do not commit or copy it elsewhere.
# Usage: build.sh <output-dir>
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
out=${1:?usage: build.sh <output-dir>}
mkdir -p "$out"
x86_64-w64-mingw32-gcc -O2 -s -Wall -Wextra -o "$out/appdata_probe.exe" "$here/appdata_probe.c"
sha256sum "$out/appdata_probe.exe"
