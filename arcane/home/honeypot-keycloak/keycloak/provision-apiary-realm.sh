#!/usr/bin/env bash
# provision-apiary-realm.sh -- hold the live apiary realm to the sign-in rules
# of realm/apiary-realm.json. --import-realm skips a realm that exists, so a
# change to that file reaches a running Keycloak only through this script.
#
#   provision-apiary-realm.sh                      show what differs, change nothing
#   provision-apiary-realm.sh --check              the same, exit 1 on a difference
#   provision-apiary-realm.sh --apply              bring the realm to the rules
#   provision-apiary-realm.sh --restore FILE       show what going back would change
#   provision-apiary-realm.sh --restore FILE --apply
#   ... --only PART[,PART]                         only these parts
#
# Parts, in the order they are applied:
#   token-roles     a token carries only the roles of the client it is for
#   admin-role      the dashboard administrator role holds no rights over the realm
#   password-grant  no client takes a user name and password without the sign-in page
#   second-factor   the one-time code is asked of every account
#   password-reset  "Forgot password" is off (an operator resets passwords)
#   accounts        no account or group of the realm administers the realm; that
#                   is done from the master realm. Refused while master has no
#                   person who is an administrator with a one-time code.
#   kibana-access   only administrators open Kibana: the role apiary-admin and
#                   the group administrators carry it, nothing else does. Shows
#                   which accounts open it now and then. Refused while an
#                   administrator would lose it.
#
# --apply first saves the present settings (no secret in them) to
# KEYCLOAK_RULES_STATE_DIR (default /var/lib/apiary-keycloak-rules) and prints
# the file name: that file is the way back. It reads the realm again afterwards
# and fails if it is not as asked. Idempotent.
#
# Authenticates with the permanent admin client from provision-admin-client.sh
# (secrets/admin-client-secret); none of this can lock that client out. Run on
# the homeserver as root. Order for a realm in use:
# docs/KEYCLOAK-OPERATIONS.md, "Sign-in rules of the apiary realm".
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib-admin.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/lib-admin.sh"

python3 -I "${kc_lib_dir}/realm-rules.py" \
  --url "${KEYCLOAK_ADMIN_URL}" \
  --realm "${KEYCLOAK_REALM:-apiary}" \
  --client-id "${KEYCLOAK_ADMIN_CLIENT_ID:-apiary-ops-admin}" \
  --secret-file "${KEYCLOAK_SECRETS_DIR}/admin-client-secret" \
  --state-dir "${KEYCLOAK_RULES_STATE_DIR:-/var/lib/apiary-keycloak-rules}" \
  "$@"
