#!/usr/bin/env bash
# shell-format.sh -- #4460: one shfmt style for every tracked shell script.
#
#   scripts/shell-format.sh          check only; prints a diff, exits 1 on drift
#   scripts/shell-format.sh --write  rewrite the files in place
#
# Style: two-space indent, indented `case` branches (`-i 2 -ci`). It is the
# shfmt setting closest to how the scripts were already written (the least
# churn of the options measured on #4460). .editorconfig carries the same
# settings for editors.
#
# Which files: every tracked *.sh / *.bash, plus tracked extensionless files
# whose shebang names a shell (the git hooks, honeypot-sandbox-netctl).
# Skipped: vendored trees (*/vendor/*), and *.sh files whose shebang names
# another interpreter (sandbox/windows/packer/pxe/*.sh are Python, named .sh
# for packer's calling convention), the same filter the ShellCheck row uses.
#
# shfmt comes from $SHFMT or PATH. CI installs a pinned, checksummed release.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

shfmt_bin="${SHFMT:-shfmt}"
if ! command -v "$shfmt_bin" >/dev/null 2>&1; then
  echo "shell-format: shfmt not found (set SHFMT or put it on PATH)" >&2
  exit 2
fi

mode=(-d)
case "${1:-}" in
  "") ;;
  --write) mode=(-w) ;;
  *)
    echo "usage: $0 [--write]" >&2
    exit 2
    ;;
esac

files=()
while IFS= read -r -d '' f; do
  case "$f" in
    */vendor/* | vendor/*) continue ;;
  esac
  [ -f "$f" ] || continue
  first=""
  IFS= read -r first <"$f" || true
  case "$f" in
    *.sh | *.bash)
      case "$first" in
        '#!'*python* | '#!'*perl* | '#!'*node*) continue ;;
      esac
      files+=("$f")
      ;;
    *)
      case "$first" in
        '#!'*/sh | '#!'*/bash | '#!'*'env sh' | '#!'*'env bash') files+=("$f") ;;
      esac
      ;;
  esac
done < <(git ls-files -z)

echo "shell-format: $("$shfmt_bin" --version), ${#files[@]} files"
"$shfmt_bin" -i 2 -ci "${mode[@]}" -- "${files[@]}"
