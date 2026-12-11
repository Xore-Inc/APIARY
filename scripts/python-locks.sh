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

# Each entry: a directory (its requirements.txt -> requirements.lock) or a
# requirements file (requirements.X.txt -> requirements.X.lock), then any
# extra resolver flags. The images build for linux/amd64 on
# python:3.15-slim unless the entry passes its own --python-version (the
# Debian-based images run trixie's python3, 3.13).
locks=(
  "auth-events-worker"
  "vault-worker"
  "llm-worker"
  # The PyTorch CPU index and PyPI both list some packages: pip's
  # resolution, best version across both, as Quality's install row does.
  "ml-worker --index-strategy unsafe-best-match"
  "arcane/home/honeypot-dashboard/analysis/es-results-importer"
  "arcane/home/honeypot-agent-intrusion-worker/analysis/agent-intrusion-corpus"
  # #4460 batch 2: the sensor and analysis images. Upstream projects cloned
  # at a pinned ref get their runtime requirements from a file here (see its
  # header for the upstream source); the project itself installs --no-deps.
  "arcane/home/honeypot-cowrie/cowrie/requirements.cowrie.txt --python-version 3.13"
  "arcane/home/honeypot-elasticpot/elasticpot/requirements.elasticpot.txt"
  "arcane/home/honeypot-tanner/tanner/tanner/requirements.tanner.txt"
  # snare's two build contexts must stay byte-identical
  # (scripts/check-swarm-images.py also_contexts), so their locks carry no
  # path annotations.
  "arcane/home/honeypot-tanner/snare/requirements.snare.txt --no-annotate"
  "arcane/home/honeypot-init/snare/requirements.snare.txt --no-annotate"
  "arcane/home/honeypot-mailoney/mailoney/requirements.mailoney.txt"
  "sandbox/netgw/requirements.txt --python-version 3.13 --override sandbox/netgw/overrides.txt"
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

compile() { # requirements out [extra flags...]
  local req=$1 out=$2
  shift 2
  local py=(--python-version 3.15)
  case " $* " in *" --python-version "*) py=() ;; esac
  uv pip compile "$req" \
    --quiet \
    --generate-hashes \
    --emit-index-url \
    "${py[@]}" \
    --python-platform x86_64-unknown-linux-gnu \
    --custom-compile-command "scripts/python-locks.sh --write" \
    "$@" \
    --output-file "$out"
}

packages() { grep -v '^#' "$1" | grep -v '^[[:space:]]*$'; }

drift=0
for entry in "${locks[@]}"; do
  read -r -a parts <<<"$entry"
  target=${parts[0]}
  extra=("${parts[@]:1}")
  if [ -d "$target" ]; then
    req="$target/requirements.txt"
    lock="$target/requirements.lock"
  else
    req=$target
    lock="${target%.txt}.lock"
  fi
  if [ "$mode" = write ]; then
    compile "$req" "$lock" "${extra[@]}"
    echo "wrote $lock"
    continue
  fi
  if [ ! -f "$lock" ]; then
    echo "python-locks: $lock is missing (run scripts/python-locks.sh --write)" >&2
    drift=1
    continue
  fi
  tmp="$scratch/${lock//\//_}"
  cp "$lock" "$tmp"
  compile "$req" "$tmp" "${extra[@]}"
  if ! diff -u <(packages "$lock") <(packages "$tmp") >"$scratch/diff"; then
    echo "python-locks: $lock does not match $req:" >&2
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
