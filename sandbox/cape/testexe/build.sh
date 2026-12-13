#!/usr/bin/env bash
# Builds appdata_probe.exe (#4106, #4110) and dialog_probe.exe (#4182) with mingw-w64 from their .c only.
# The result is a throwaway test binary for the CAPE VM; do not commit or copy it elsewhere.
# Usage: build.sh <output-dir>
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
out=${1:?usage: build.sh <output-dir>}
mkdir -p "$out"
x86_64-w64-mingw32-gcc -O2 -s -Wall -Wextra -o "$out/appdata_probe.exe" "$here/appdata_probe.c"
x86_64-w64-mingw32-gcc -O2 -s -Wall -Wextra -mwindows -o "$out/dialog_probe.exe" "$here/dialog_probe.c" -luser32
sha256sum "$out/appdata_probe.exe" "$out/dialog_probe.exe"
