#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
realm_file="${script_dir}/apiary-realm.json"

command -v jq >/dev/null || {
  printf 'jq is required\n' >&2; exit 1
}

# verifyEmail: false and no VERIFY_EMAIL default action -- no SMTP is
# configured for this realm, and the second factor is a one-time code from
# an app, not an emailed code or link. Caught live: a real admin-created account had no
# email set, then got one added later -- Keycloak's realm-level
# verifyEmail flag auto-queued VERIFY_EMAIL on the account regardless of
# the required-action's own defaultAction setting, and login broke
# outright trying (and failing) to send a verification email.
jq -e '
  .realm == "apiary" and
  .enabled == true and
  .registrationAllowed == false and
  .verifyEmail == false and
  .loginTheme == "apiary" and
  .rememberMe == false and
  .bruteForceProtected == true and
  .ssoSessionIdleTimeout == 3600 and
  .ssoSessionMaxLifespan == 43200 and
  ([.requiredActions[] | select(.alias == "CONFIGURE_TOTP" and .enabled and .defaultAction)] | length == 1) and
  ([.requiredActions[] | select(.alias == "VERIFY_EMAIL" and .defaultAction)] | length == 0) and
  # The one-time code is asked of every account: the step sits in the browser
  # login as REQUIRED, with nothing in it that could skip it. An account without
  # a code is sent to set one up. provision-apiary-realm.sh holds a live realm
  # to the same rules (docs/KEYCLOAK-OPERATIONS.md, "Sign-in rules of the
  # apiary realm").
  .browserFlow == null and
  ([.authenticationFlows[] | select(.alias == "browser") | .authenticationExecutions[] |
    select(.requirement != "DISABLED") | (.authenticator // .flowAlias)] | sort ==
    ["Organization", "auth-cookie", "forms", "identity-provider-redirector"]) and
  ([.authenticationFlows[] | select(.alias == "forms") | .authenticationExecutions[] |
    [(.authenticator // .flowAlias), .requirement]] == [
      ["auth-username-password-form", "REQUIRED"],
      ["Browser - Conditional 2FA", "REQUIRED"]]) and
  ([.authenticationFlows[] | select(.alias == "Browser - Conditional 2FA") |
    .authenticationExecutions[] | select(.requirement != "DISABLED") |
    [.authenticator, .requirement]] == [["auth-otp-form", "REQUIRED"]]) and
  .resetPasswordAllowed == false and
  # A token carries the roles of the client it is for and nothing else (they are
  # always in its scope). Only the events poller needs a role of another client.
  (all(.clients[]; .fullScopeAllowed == false)) and
  .clientScopeMappings == {"realm-management": [{"client": "auth-events-poller", "roles": ["view-events"]}]} and
  ((.scopeMappings // []) == []) and
  # No role or group of the platform hands out rights over the realm itself.
  ([.roles.realm[], (.roles.client[][])] | all(.composites.client["realm-management"]? == null)) and
  (all(.groups[]; .clientRoles["realm-management"]? == null)) and
  ([.clients[].clientId] | sort == ["apiary-dashboard-rewrite", "arcane", "arkime", "auth-events-poller", "evebox", "kibana", "tanner", "traefik-dashboard"]) and
  (all(.clients[] | select(.clientId != "auth-events-poller");
    .publicClient == false and
    .standardFlowEnabled == true and
    .implicitFlowEnabled == false and
    .directAccessGrantsEnabled == false and
    .serviceAccountsEnabled == false and
    .attributes["pkce.code.challenge.method"] == "S256" and
    (.redirectUris | length == 1) and
    (all(.redirectUris[]; startswith("https://") and (contains("*") | not))) and
    (.webOrigins | length == 1) and
    (all(.webOrigins[]; startswith("https://") and (contains("*") | not)))
  )) and
  # #3578: the dashboard client (apiary-dashboard-rewrite) carries the
  # access/admin roles: client roles, the realm-role composites that carry
  # them, and both groups. Without these a fresh realm signs everyone in as a
  # viewer.
  (.roles.client["apiary-dashboard-rewrite"] | map(.name) | sort == ["access", "admin"]) and
  (.roles.realm[] | select(.name == "apiary-user") | .composites.client["apiary-dashboard-rewrite"] == ["access"]) and
  (.roles.realm[] | select(.name == "apiary-admin") | .composites.client["apiary-dashboard-rewrite"] == ["admin"]) and
  (.groups[] | select(.name == "users") | .clientRoles["apiary-dashboard-rewrite"] == ["access"]) and
  (.groups[] | select(.name == "administrators") | .clientRoles["apiary-dashboard-rewrite"] == ["access", "admin"]) and
  # Kibana is for administrators: only their role and their group carry its
  # client role. The gateway (swarm/stacks/edge-kibana) asks for it.
  ([.roles.realm[] | select(.composites.client.kibana? != null) | .name] == ["apiary-admin"]) and
  ([.groups[] | select(.clientRoles.kibana? != null) | .name] == ["administrators"]) and
  (.roles.realm[] | select(.name == "apiary-admin") | .composites.client.kibana == ["access"]) and
  ([.roles.client[][] | select(.composites.client.kibana? != null)] | length == 0) and
  (.clients[] | select(.clientId == "apiary-dashboard-rewrite") |
    # #3834: production only; the beta soak origin and the legacy
    # apiary-dashboard client are gone.
    (.redirectUris == ["https://honeypot.example.invalid/auth/callback"]) and
    (.webOrigins == ["https://honeypot.example.invalid"]) and
    (.attributes["post.logout.redirect.uris"] | contains("beta.") | not)
  ) and
  # auth-events-poller (#1066) is deliberately shaped differently -- a
  # machine-only service-account client with no browser flow, so none of
  # the redirect/webOrigin/PKCE assertions above apply to it. Its own
  # narrower shape is asserted here instead of just excluding it silently.
  (.clients[] | select(.clientId == "auth-events-poller") |
    .publicClient == false and
    .standardFlowEnabled == false and
    .implicitFlowEnabled == false and
    .directAccessGrantsEnabled == false and
    .serviceAccountsEnabled == true and
    ((.redirectUris // []) | length == 0) and
    ((.webOrigins // []) | length == 0)
  ) and
  (has("users") | not) and
  ([paths |
    select((length == 4 and .[0] == "authenticatorConfig" and .[2] == "config" and .[3] == "credentials") | not) |
    .[-1] | tostring | ascii_downcase |
    select(. == "secret" or . == "credentials")] | length == 0)
' "${realm_file}" >/dev/null

if jq -e '.. | strings | select(test("localhost|127\\.0\\.0\\.1|http://"))' "${realm_file}" >/dev/null; then
  printf 'Realm contains a development or plaintext URL\n' >&2
  exit 1
fi

# Keycloak's KEYCLOAK_ROLE and CLIENT tables both store name/description in
# character varying(255) columns. jq's own static checks above never caught
# either -- confirmed live against a real Postgres, twice: a 263-char role
# description (#1040) and, separately, a 315-char client description
# (#1066's first CI run) both made the real `kc.sh start --import-realm`
# bootstrap path (the same one arcane/home/honeypot-keycloak/compose.yml uses on every
# fresh install) fail its batch update and crash-loop the container
# outright. Checks both object classes together now instead of only roles,
# so this bug class can't silently recur a third time on a field neither
# pass happens to cover.
if jq -e '
  [(.roles.realm // [])[], (.roles.client // {} | to_entries[] | .value[]), (.clients // [])[]] |
  any(.name != null and (.name | length) > 255 or (.description != null and (.description | length) > 255))
' "${realm_file}" >/dev/null; then
  printf 'A realm, client, or role name/description exceeds Keycloak schema'"'"'s 255-character limit\n' >&2
  exit 1
fi

printf 'Realm static validation passed: %s\n' "${realm_file}"
