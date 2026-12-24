#!/usr/bin/env bash
# sync-client-secrets.sh -- after a fresh `--import-realm` (apiary-realm.json
# pins no client "secret", so Keycloak generates a new random one for every
# confidential client on each import), fetches the 5 VPS oauth2-proxy gateway
# clients' fresh secrets from Keycloak on the homeserver and writes them into
# the matching `vps/secrets/oidc/<client>/client-secret` file on the VPS,
# then restarts each gateway. Replaces the fully-manual per-client procedure
# in docs/KEYCLOAK-OPERATIONS.md -- run this instead of copy-pasting kcadm
# commands five times by hand.
#
# The realm has 8 confidential clients total (#2368, #3578, #3834, #4152); the other 3 are NOT
# handled here because none of them sit behind a VPS oauth2-proxy gateway.
# Each of those has its own idempotent provisioner script and must be run
# separately, alongside this one, as part of the same clean-rebuild pass --
# see docs/KEYCLOAK-OPERATIONS.md §7:
#   apiary-dashboard-rewrite  the dashboard's own client (#3578, native OIDC,
#                        no VPS gateway) -- provision-dashboard-oidc-secret.sh
#   arcane               Arcane's own OIDC login; reads its secret from a
#                        homeserver .env file, not a VPS secrets file --
#                        provision-arcane-oidc-secret.sh
#   auth-events-poller   service-account-only client with a Keycloak role
#                        grant, never an interactive login --
#                        provision-events-poller.sh
#
# Run from the homeserver as root (root's ~/.ssh/config carries the `vps`
# alias) with SSH access to the VPS. #3824: authenticates with the permanent
# admin client (secrets/admin-client-secret) through lib-admin.sh instead of a
# kcadm password on the command line. Each secret goes from a 0600 file in a
# private temp dir straight into ssh's stdin -- never a command-line argument,
# never printed.
set -euo pipefail

# shellcheck source-path=SCRIPTDIR source=lib-admin.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/lib-admin.sh"

REALM="${KEYCLOAK_REALM:-apiary}"
VPS_HOST="${VPS_HOST:-vps}"
VPS_SECRETS_DIR="${VPS_SECRETS_DIR:-/root/vps/secrets/oidc}"
ADMIN_ID="${KEYCLOAK_ADMIN_CLIENT_ID:-apiary-ops-admin}"

# client id -> the swarm service that runs its oauth2-proxy gateway
# (swarm/stacks/edge-*, vps-edge; traefik-dashboard's is vps-edge_oidc-traefik).
# The gateway mounts the secrets directory, so after the write it only needs a
# restart. A gateway that is retired must leave this map in the same change:
# stale rows blocked the restart of every valid gateway twice (#2195, #2368).
# The pre-flight check below aborts before any write when the realm no longer
# has a listed client.
declare -A CLIENT_SERVICES=(
  [kibana]=edge-kibana_oidc
  [evebox]=edge-evebox_oidc
  [arkime]=edge-arkime_oidc
  [tanner]=edge-tanner_oidc
  ["traefik-dashboard"]=vps-edge_oidc-traefik
)
CLIENTS=("${!CLIENT_SERVICES[@]}")

kc_login "${ADMIN_ID}" "${KEYCLOAK_SECRETS_DIR}/admin-client-secret"

# #2195: validate the hand-maintained map against the realm's own client
# list BEFORE syncing anything. A listed-but-decommissioned client used to
# fail silently: every run printed "SKIP <client>" and exited 1 forever after,
# so a real missing-client SKIP could never stand out. When this fires the map
# above has drifted from the realm and needs editing, not a rerun.
realm_clients="$(kc_api GET "/${REALM}/clients" | kc_json '"\n".join(c["clientId"] for c in d)')"
missing=()
for client in "${CLIENTS[@]}"; do
  grep -qxF "$client" <<<"$realm_clients" || missing+=("$client")
done
if ((${#missing[@]})); then
  printf 'ABORT: listed in CLIENT_SERVICES but absent from realm %s: %s\n' \
    "$REALM" "${missing[*]}" >&2
  exit 2
fi

fail=0
synced_services=()
for client in "${CLIENTS[@]}"; do
  uuid="$(kc_client_uuid "${REALM}" "${client}")"
  if [[ -z "$uuid" ]]; then
    echo "SKIP $client: no such client in realm $REALM" >&2
    fail=1
    continue
  fi
  kc_write_secret "${REALM}" "${uuid}" "${kc_tmp}/${client}.secret" root:root 600

  # #787: <<<"$secret" (a herestring) always appends exactly one trailing
  # newline to whatever it feeds a command's stdin -- that's herestring
  # syntax, not something $secret itself carries (command substitution
  # already stripped any trailing newline off it). `cat` on the receiving
  # end writes that byte to the file verbatim, so every synced secret file
  # actually held the real secret plus a spurious trailing \n. Found live:
  # oauth2-proxy reads --client-secret-file raw and does not trim it, so
  # the client_secret it POSTed to Keycloak's token endpoint never matched
  # what Keycloak had, and every gateway login failed with
  # unauthorized_client/invalid_client_credentials after a rotation --
  # masked until now by secrets rarely actually being rotated post-setup.
  # printf '%s' (no \n) is exact-bytes; piping it in instead of using a
  # herestring is what actually avoids the injected newline.
  # #787's lesson holds: the file carries the exact secret bytes, no newline.
  ssh "$VPS_HOST" "install -d -m 750 '${VPS_SECRETS_DIR}/${client}' && \
    umask 077 && cat > '${VPS_SECRETS_DIR}/${client}/client-secret' && \
    chown root:65532 '${VPS_SECRETS_DIR}/${client}/client-secret' && \
    chmod 440 '${VPS_SECRETS_DIR}/${client}/client-secret'" <"${kc_tmp}/${client}.secret"
  rm -f "${kc_tmp}/${client}.secret"
  synced_services+=("${CLIENT_SERVICES[$client]}")
  echo "synced $client"
done

# #2195: restart ONLY gateways whose secret actually changed hands this run. A
# service that is missing is reported and doesn't stop the others (#2368).
if ((${#synced_services[@]})); then
  ssh "$VPS_HOST" "rc=0
    for svc in ${synced_services[*]}; do
      if docker service update --force --quiet \"\$svc\" >/dev/null; then
        echo \"restarted \$svc\"
      else
        echo \"FAILED to restart \$svc\" >&2; rc=1
      fi
    done
    exit \$rc" || fail=1
else
  echo "no secrets synced; nothing to restart" >&2
fi

exit "$fail"
