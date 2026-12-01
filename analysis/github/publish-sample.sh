#!/usr/bin/env bash
# publish-sample.sh <sha256> [unused] -- request the GitHub analysis of one stored sample.
#
# Kept as the call site process-github-requests.sh uses, so the dry-run, denylist and
# daily-cap gates stay in front of it unchanged. The work is done by publish-archive.py
# (#4141): the per-sample archive is built from the encrypted store, pushed to
# Xore/Honeypot under the sorted layout, and recorded as pending for collect-artifacts.py.
#
# Exit codes pass through: 0 pushed, 3 already known upstream (terminal), other = error.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
env_file=${GITHUB_ANALYSIS_ENV_FILE:-/etc/honeypot-github.env}
if [[ -f $env_file ]]; then
  set -a   # export GH_PAT and the repo settings to publish-archive.py
  # shellcheck disable=SC1090
  source "$env_file"
  set +a
fi

sha256=${1:?usage: publish-sample.sh <sha256>}
exec python3 -I "$here/publish-archive.py" "$sha256"
