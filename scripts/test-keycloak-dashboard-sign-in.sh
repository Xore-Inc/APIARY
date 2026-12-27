#!/usr/bin/env bash
# APIARY#4691: the dashboard's own sign-in check, run against this repository's
# realm file and the Keycloak image its stack runs, so that a change of either
# is tried against the application before it is merged. The check itself is
# apiary-dashboard's e2e/keycloak/run.ts: the built application, a disposable
# Keycloak and made-up accounts. No production settings are read.
#
# Usage: test-keycloak-dashboard-sign-in.sh <apiary-dashboard checkout>
# Needs docker and bun; fetches a browser if the machine has no Chrome.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
dashboard=$(cd "${1:?an apiary-dashboard checkout}" && pwd)
realm=$root/arcane/home/honeypot-keycloak/keycloak/realm/apiary-realm.json

# The dashboard tests its own changes against its copy of the realm. A copy
# that is behind means those runs prove nothing about this realm.
copy_is_current=1
cmp -s "$realm" "$dashboard/contracts/realm/apiary-realm.json" || copy_is_current=0

image=$(grep -oE 'ghcr\.io/xore-inc/base-keycloak:[0-9.]+@sha256:[0-9a-f]{64}' "$root/swarm/stacks/keycloak/stack.yml")

cd "$dashboard"
bun install --frozen-lockfile
[[ -x /usr/bin/google-chrome ]] || bunx playwright-core install chromium
bun run build
REALM_FILE=$realm KEYCLOAK_IMAGE=$image bun e2e/keycloak/run.ts

if ((! copy_is_current)); then
  echo "apiary-dashboard's contracts/realm/apiary-realm.json is not this realm." >&2
  echo "Bring the file over there first, then move the dashboard commit in .github/workflows/quality.yml." >&2
  exit 1
fi
