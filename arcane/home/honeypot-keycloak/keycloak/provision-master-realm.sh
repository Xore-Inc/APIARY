#!/usr/bin/env bash
# provision-master-realm.sh (#3824) -- apply the repo's master-realm settings
# (realm/master-realm-settings.json) after a fresh database.
#
# --import-realm cannot carry master: Keycloak creates master before the import
# runs, and the import skips any realm that already exists. So the settings that
# are not Keycloak defaults (theme, passkey policy, brute-force protection,
# password policy, events) live in that file and are applied here as a partial
# realm update, plus:
#   - the browser login always asks for a one-time code; an account without one
#     has to set it up first, and so does every new account;
#   - admin-cli gets no password grant (the scripts use the admin client);
#   - with KEYCLOAK_MASTER_URL set, the realm's own address (frontendUrl) is that
#     private one. The admin console signs in at the realm's address, and the
#     public host refuses the master realm (docs/KEYCLOAK-OPERATIONS.md, "Admin
#     access").
#
# An existing password that does not meet the policy keeps working; the policy
# applies to the next change.
#
# Authenticates with the permanent admin client from provision-admin-client.sh
# (secrets/admin-client-secret), which none of this can lock out. Idempotent. Run
# on the homeserver as root.
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib-admin.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/lib-admin.sh"

ADMIN_ID="${KEYCLOAK_ADMIN_CLIENT_ID:-apiary-ops-admin}"
SETTINGS="${kc_lib_dir}/realm/master-realm-settings.json"

case "${KEYCLOAK_PUBLIC_DOMAIN}" in
  "" | *[!A-Za-z0-9.-]*)
    echo "invalid KEYCLOAK_PUBLIC_DOMAIN" >&2; exit 1
    ;;
esac

kc_login "${ADMIN_ID}" "${KEYCLOAK_SECRETS_DIR}/admin-client-secret"

MASTER_URL="${KEYCLOAK_MASTER_URL:-$(kc_env KEYCLOAK_MASTER_URL)}"
case "${MASTER_URL}" in
  "" | http://* | https://*) ;;
  *)
    echo "invalid KEYCLOAK_MASTER_URL" >&2; exit 1
    ;;
esac

kc_api GET /master >"${kc_tmp}/current.json"
python3 - "${SETTINGS}" "${KEYCLOAK_PUBLIC_DOMAIN}" "${kc_tmp}/current.json" "${MASTER_URL%/}" >"${kc_tmp}/master.json" <<'EOF'
import json, sys
settings, domain, current, master_url = sys.argv[1:]
text = open(settings).read().replace("example.invalid", domain)
rep = {k: v for k, v in json.loads(text).items() if not k.startswith("_")}
rep["attributes"] = json.load(open(current)).get("attributes", {}) | rep["attributes"]
if master_url:
    rep["attributes"]["frontendUrl"] = master_url
print(json.dumps(rep))
EOF
kc_api PUT /master "${kc_tmp}/master.json" >/dev/null
echo "applied $(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "${kc_tmp}/master.json") master realm settings"
# The realm's address is part of every token's issuer.
kc_login "${ADMIN_ID}" "${KEYCLOAK_SECRETS_DIR}/admin-client-secret"

flow_path="/master/authentication/flows/browser/executions"
kc_api GET "${flow_path}" >"${kc_tmp}/execs.json"
# One JSON body per line. The code form first: with the conditions already off
# and the form still optional, a login in between would skip the second factor.
python3 - "${kc_tmp}/execs.json" >"${kc_tmp}/steps" <<'EOF'
import json, sys
execs = json.load(open(sys.argv[1]))
start = [i for i, e in enumerate(execs) if e["displayName"] == "Browser - Conditional 2FA"]
if len(start) != 1:
    sys.exit("the browser flow has no single 'Browser - Conditional 2FA' step")
level = execs[start[0]]["level"]
inside = [execs[start[0]]]
for e in execs[start[0] + 1:]:
    if e["level"] <= level:
        break
    inside.append(e)
want = [
    ("auth-otp-form", "REQUIRED"),
    (None, "REQUIRED"),
    ("webauthn-authenticator", "DISABLED"),
    ("conditional-user-configured", "DISABLED"),
    ("conditional-credential", "DISABLED"),
]
for provider, requirement in want:
    hit = [e for e in inside if e.get("providerId") == provider] if provider else [inside[0]]
    if len(hit) != 1:
        sys.exit(f"expected one {provider} step in the browser flow, found {len(hit)}")
    if hit[0]["requirement"] != requirement:
        print(json.dumps(hit[0] | {"requirement": requirement}))
EOF
while read -r step; do
  printf '%s' "${step}" >"${kc_tmp}/step.json"
  kc_api PUT "${flow_path}" "${kc_tmp}/step.json" >/dev/null
done <"${kc_tmp}/steps"

kc_api GET /master/authentication/required-actions/CONFIGURE_TOTP |
  python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin) | {"enabled": True, "defaultAction": True}))' >"${kc_tmp}/totp.json"
kc_api PUT /master/authentication/required-actions/CONFIGURE_TOTP "${kc_tmp}/totp.json" >/dev/null

cli="$(kc_client_uuid master admin-cli)"
kc_api GET "/master/clients/${cli}" |
  python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin) | {"directAccessGrantsEnabled": False}))' >"${kc_tmp}/cli.json"
kc_api PUT "/master/clients/${cli}" "${kc_tmp}/cli.json" >/dev/null

kc_api GET /master | python3 -c '
import json, sys
d = json.load(sys.stdin)
for k in ("loginTheme", "webAuthnPolicyRpId", "bruteForceProtected", "failureFactor", "eventsEnabled", "adminEventsEnabled"):
    print(f"master: {k}={d.get(k)}")
print("master: passwordPolicy=" + ("set" if d.get("passwordPolicy") else "MISSING"))
print("master: address=" + (d["attributes"].get("frontendUrl") or "the public host"))'
kc_api GET "${flow_path}" | kc_json '"second factor: " + ", ".join(e["displayName"] + "=" + e["requirement"] for e in d if e["level"] >= 1)'
