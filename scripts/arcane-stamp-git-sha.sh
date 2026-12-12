#!/usr/bin/env bash
# arcane-stamp-git-sha.sh: write the commit Arcane last synced into the
# GIT_SHA line of the stack that builds the backend image, so /healthz and
# the image label name the revision that was built (docs/ARCANE-GIT-SYNC.md,
# "Where the revision comes from").
#
# The backend's source reaches the host through the honeypot-dashboard
# GitOps sync, and Arcane's directory sync leaves .git behind, so the build
# cannot ask git. Arcane itself records the commit it synced
# (lastSyncCommit). Run this on the homeserver after syncing
# honeypot-dashboard and before building honeypot-dashboard-backend; the
# deploy order is in docs/ARCANE-GIT-SYNC.md.
#
# The API key is read from a file (ARCANE_API_KEY_FILE, mode 0600) and handed
# to curl on stdin, so it never appears on a command line. Each .env is
# backed up (.env.bak-gitsha-<UTC>) and only its GIT_SHA line changes; one
# without the line gets it appended. --check prints what would change.
set -euo pipefail

ARCANE_URL="${ARCANE_URL:-http://10.8.0.2:3552}"
ARCANE_API_KEY_FILE="${ARCANE_API_KEY_FILE:-}"
SOURCE_SYNC="${SOURCE_SYNC:-honeypot-dashboard}"
STACKS_DIR="${STACKS_DIR:-/var/dockge/stacks}"
# The one stack that builds apiary-backend:latest; every other backend
# container runs that image (pull_policy: never).
STACKS=(honeypot-dashboard-backend)

usage() {
  cat <<'EOF'
usage: ARCANE_API_KEY_FILE=<file> arcane-stamp-git-sha.sh [--check]

Reads the honeypot-dashboard GitOps sync's lastSyncCommit from Arcane and
sets GIT_SHA=<commit> in honeypot-dashboard-backend/.env under STACKS_DIR
(default /var/dockge/stacks).

Environment:
  ARCANE_URL           Arcane base URL (default http://10.8.0.2:3552)
  ARCANE_API_KEY_FILE  file holding the Arcane API key (required)
  SOURCE_SYNC          sync name or id whose commit is the source (default honeypot-dashboard)
  STACKS_DIR           stack directories (default /var/dockge/stacks)
EOF
}

check=false
case "${1:-}" in
  --check) check=true ;;
  -h | --help)
    usage
    exit 0
    ;;
  '') ;;
  *)
    usage >&2
    exit 2
    ;;
esac

if [[ -z "$ARCANE_API_KEY_FILE" || ! -r "$ARCANE_API_KEY_FILE" ]]; then
  echo "arcane-stamp-git-sha: set ARCANE_API_KEY_FILE to a readable key file" >&2
  exit 2
fi

# The sync list, the key on stdin as a header line.
key_header() {
  printf 'X-API-Key: '
  cat "$ARCANE_API_KEY_FILE"
}
syncs=$(key_header | curl -sS -f -m 60 -H @- "${ARCANE_URL%/}/api/agents/0/gitops/syncs?limit=100")

commit=$(SOURCE_SYNC="$SOURCE_SYNC" python3 -c '
import json, os, sys
body = json.load(sys.stdin)
rows = body.get("data", body) if isinstance(body, dict) else body
want = os.environ["SOURCE_SYNC"]
hits = [r for r in rows if want in (r.get("id"), r.get("name"))]
if len(hits) != 1:
    sys.exit(f"arcane-stamp-git-sha: {len(hits)} syncs named {want!r}")
print(hits[0].get("lastSyncCommit") or "")
' <<<"$syncs")

if [[ ! "$commit" =~ ^[0-9a-f]{40}$ ]]; then
  echo "arcane-stamp-git-sha: sync $SOURCE_SYNC reports no commit (got '$commit')" >&2
  exit 1
fi

stamp=$(date -u +%Y%m%dT%H%M%SZ)
for stack in "${STACKS[@]}"; do
  env_file="$STACKS_DIR/$stack/.env"
  if [[ ! -f "$env_file" ]]; then
    echo "$stack: no .env, skipped"
    continue
  fi
  current=$(grep -m1 '^GIT_SHA=' "$env_file" | cut -d= -f2- || true)
  if [[ "$current" == "$commit" ]]; then
    echo "$stack: GIT_SHA already $commit"
    continue
  fi
  echo "$stack: GIT_SHA ${current:-<unset>} -> $commit"
  "$check" && continue
  cp -p "$env_file" "$env_file.bak-gitsha-$stamp"
  if grep -q '^GIT_SHA=' "$env_file"; then
    sed -i "s|^GIT_SHA=.*|GIT_SHA=$commit|" "$env_file"
  else
    printf 'GIT_SHA=%s\n' "$commit" >>"$env_file"
  fi
  # Only the GIT_SHA line may differ from the backup.
  if ! diff <(grep -v '^GIT_SHA=' "$env_file.bak-gitsha-$stamp") <(grep -v '^GIT_SHA=' "$env_file") >/dev/null; then
    cp -p "$env_file.bak-gitsha-$stamp" "$env_file"
    echo "$stack: more than the GIT_SHA line changed; restored the backup" >&2
    exit 1
  fi
done
