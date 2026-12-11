#!/usr/bin/env bash
# Mint one short-lived service assertion (#4422) and print it on stdout, for
# the caller to hand to curl through its stdin config (never argv).
#
#   mint-service-assertion.sh <caller> <METHOD> <PATH> [--aud AUDIENCE]
#
# --aud names the one backend instance the request goes to (its
# IDENTITY_AUDIENCE, #4424, e.g. apiary-backend:api); another instance refuses
# the assertion. Without it the generic apiary-backend, which an instance with
# its own audience logs and, under IDENTITY_MODE=strict, refuses.
#
# #4432: the VPS export pull (caller vps-export) signs for the dashboard's own
# export route instead: PATH /export/portbridge-manual-blackhole.txt with
# --aud apiary-dashboard:export, verified by the dashboard
# (src/server/exportIdentity.ts), not the backend.
#
# Reads the caller's current key id from $SERVICE_IDENTITY_DIR/<caller>.kid and
# its private key from $SERVICE_IDENTITY_DIR/<kid>.key (root 0600, made by
# issue-service-identity.sh). The JWS is EdDSA with a kid, claims iss, sub,
# aud, iat, nbf, exp (60 s), a random jti, and htm/htu binding it to this one
# request, exactly what backend-service `service_identity::verify_service`
# checks. One assertion per request: the backend refuses a replayed jti.
set -euo pipefail

dir=${SERVICE_IDENTITY_DIR:-/etc/apiary/service-identities}
caller=${1:?caller}
method=${2:?METHOD}
path=${3:?PATH}
aud=apiary-backend
case "${4:-}" in
  --aud) aud=${5:?--aud needs an audience} ;;
  "") ;;
  *)
    echo "unknown option ${4}" >&2; exit 2
    ;;
esac
[[ "$aud" =~ ^[A-Za-z0-9._:-]{1,64}$ ]] || {
  echo "bad audience" >&2; exit 2
}
[[ "$caller" =~ ^[a-z][a-z0-9-]{0,31}$ ]] || {
  echo "bad caller name" >&2; exit 2
}
[[ "$method" =~ ^(GET|HEAD|POST|PUT|PATCH|DELETE)$ ]] || {
  echo "bad method" >&2; exit 2
}
[[ "$path" =~ ^/api/v1/[A-Za-z0-9._~%/-]*$ || "$path" =~ ^/export/[A-Za-z0-9._-]+$ ]] || {
  echo "bad path (no query, no quotes)" >&2; exit 2
}
kid=$(head -1 "$dir/$caller.kid" 2>/dev/null || true)
[[ "$kid" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || {
  echo "no service identity for $caller in $dir (run issue-service-identity.sh)" >&2; exit 2
}
key="$dir/$kid.key"
[[ -r "$key" ]] || {
  echo "the key for $kid is not readable" >&2; exit 2
}

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
now=$(date -u +%s)
jti=$(openssl rand -hex 16)
header=$(printf '{"alg":"EdDSA","typ":"JWT","kid":"%s"}' "$kid" | b64url)
claims=$(printf '{"iss":"%s","sub":"service:%s","aud":"%s","iat":%d,"nbf":%d,"exp":%d,"jti":"%s","htm":"%s","htu":"%s"}' \
  "$caller" "$caller" "$aud" "$now" "$now" "$((now + 60))" "$jti" "$method" "$path" | b64url)
input="$header.$claims"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s' "$input" >"$work/input"
signature=$(openssl pkeyutl -sign -inkey "$key" -rawin -in "$work/input" | b64url)
printf '%s.%s\n' "$input" "$signature"
