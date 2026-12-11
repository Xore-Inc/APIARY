#!/usr/bin/env bash
# python-locks.sh -- #4460: the hash-pinned lock each Python image installs.
#
#   scripts/python-locks.sh          check: every lock matches its requirements.txt
#   scripts/python-locks.sh --write  regenerate the locks after a requirements.txt change
#
# requirements.txt stays the file people and Dependabot edit: the top-level
# pins. requirements.lock next to it is `uv pip compile --generate-hashes`
# output: every package the image installs, transitive ones included, each
# with the sha256 of every distribution of that version. The Dockerfile
# installs the lock with `uv pip install --require-hashes`, so an image build
# can neither pick up a new transitive release nor a tampered file.
#
# Regenerating keeps the versions already in the lock (uv reads the output
# file as its preferences); only what requirements.txt changed moves. To move
# a transitive package on purpose (a CVE fix), run
#   uv pip compile ... --upgrade-package NAME
# with the flags below, or delete its lines from the lock and --write.
#
# The check regenerates each lock into a scratch copy and compares the
# package lines, not the header, so a different uv patch version does not
# turn it red. It needs uv and network access to the package indexes.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# Directory and any extra resolver flags. Every image here is built FROM
# python:3.15-slim on linux/amd64, so that is what the locks resolve for.
locks=(
  "auth-events-worker"
  "vault-worker"
  "llm-worker"
  # The PyTorch CPU index and PyPI both list some packages: pip's
  # resolution, best version across both, as Quality's install row does.
  "ml-worker --index-strategy unsafe-best-match"
  "arcane/home/honeypot-dashboard/analysis/es-results-importer"
  "arcane/home/honeypot-agent-intrusion-worker/analysis/agent-intrusion-corpus"
)

mode=check
case "${1:-}" in
  "") ;;
  --write) mode=write ;;
  *)
    echo "usage: $0 [--write]" >&2
    exit 2
    ;;
esac

if ! command -v uv >/dev/null 2>&1; then
  echo "python-locks: uv not found" >&2
  exit 2
fi
echo "python-locks: $(uv --version), ${#locks[@]} locks, mode $mode"

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

compile() { # dir out [extra flags...]
  local dir=$1 out=$2
  shift 2
  uv pip compile "$dir/requirements.txt" \
    --quiet \
    --generate-hashes \
    --emit-index-url \
    --python-version 3.15 \
    --python-platform x86_64-unknown-linux-gnu \
    --custom-compile-command "scripts/python-locks.sh --write" \
    "$@" \
    --output-file "$out"
}

packages() { grep -v '^#' "$1" | grep -v '^[[:space:]]*$'; }

drift=0
for entry in "${locks[@]}"; do
  read -r -a parts <<<"$entry"
  dir=${parts[0]}
  extra=("${parts[@]:1}")
  lock="$dir/requirements.lock"
  if [ "$mode" = write ]; then
    compile "$dir" "$lock" "${extra[@]}"
    echo "wrote $lock"
    continue
  fi
  if [ ! -f "$lock" ]; then
    echo "python-locks: $lock is missing (run scripts/python-locks.sh --write)" >&2
    drift=1
    continue
  fi
  tmp="$scratch/${dir//\//_}.lock"
  cp "$lock" "$tmp"
  compile "$dir" "$tmp" "${extra[@]}"
  if ! diff -u <(packages "$lock") <(packages "$tmp") >"$scratch/diff"; then
    echo "python-locks: $lock does not match $dir/requirements.txt:" >&2
    cat "$scratch/diff" >&2
    drift=1
  else
    echo "ok $lock"
  fi
done

if [ "$drift" -ne 0 ]; then
  echo "python-locks: regenerate with scripts/python-locks.sh --write and commit the locks" >&2
  exit 1
fi
