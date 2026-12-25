#!/usr/bin/env bash
# Issue a signed service identity for one machine caller of the Rust backend
# (#4422, apiary-backend's docs/BACKEND-TRUST-BOUNDARY.md "Service identities").
#
# Run as root on the host where the caller runs. It generates an Ed25519 key
# pair, keeps the private key root 0600 in $SERVICE_IDENTITY_DIR (never in a
# container, an env file, a log or a command line), points <caller>.kid at
# the new key id, and prints only public data: the registry line the backend
# needs and the key's fingerprint (what a denylist line revokes it by).
#
#   issue-service-identity.sh <caller> [--registry FILE]
#   issue-service-identity.sh <caller> --activate <kid>
#
# --registry appends the line to the backend's SERVICE_IDENTITIES_FILE on this
# host (the backend picks it up within seconds, no redeploy) and makes the new
# kid the one the minter signs with. Without it the new key is not used yet:
# register the printed line on the backend first, then --activate the kid, so
# the caller never signs with a key the backend does not know. Rotation: issue
# a new one (the old key stays until you remove its line or denylist its kid).
#
# vps-export (#4432) is the VPS pull of the dashboard's blocklist export. Run
# this on the VPS without --registry: the public line goes into the
# dashboard's EXPORT_IDENTITIES_FILE on the homeserver (the dashboard, not the
# backend, verifies it), then --activate the kid here.
#
# The dashboard (#4424) signs inside its own container, so it is the one
# caller whose key leaves this directory: a read-only copy goes into the
# dashboard's secrets mount (apiary-backend's docs/BACKEND-TRUST-BOUNDARY.md, "The dashboard's
# service identity"), and its kid into the dashboard's SERVICE_ASSERTION_KID.
set -euo pipefail

dir=${SERVICE_IDENTITY_DIR:-/etc/apiary/service-identities}
caller=${1:-}
registry=
activate=
case "${2:-}" in
  --registry) registry=${3:?--registry needs a file} ;;
  --activate) activate=${3:?--activate needs a kid} ;;
  "") ;;
  *)
    echo "unknown option ${2}" >&2; exit 2
    ;;
esac
case "$caller" in
  diagnostics | dashboard | vps-export) ;;
  *)
    echo "usage: $0 <caller> [--registry FILE]; known callers: diagnostics, dashboard (trust::Caller), vps-export (the dashboard's EXPORT_CALLERS)" >&2; exit 2
    ;;
esac
if [[ $(id -u) -ne 0 && -z "${SERVICE_IDENTITY_ALLOW_NONROOT:-}" ]]; then
  echo "run as root: the private key must be root 0600" >&2
  exit 2
fi

umask 077
install -d -m 0700 "$dir"
point_at() {
  printf '%s\n' "$1" >"$dir/$caller.kid.tmp"
  chmod 0600 "$dir/$caller.kid.tmp"
  mv -f "$dir/$caller.kid.tmp" "$dir/$caller.kid"
}
if [[ -n "$activate" ]]; then
  [[ "$activate" =~ ^$caller-[0-9]{8}-[0-9a-f]{6}$ && -f "$dir/$activate.key" ]] || {
    echo "no key $activate for $caller in $dir" >&2; exit 2
  }
  point_at "$activate"
  echo "activated $activate: the minter now signs with it"
  exit 0
fi
kid="$caller-$(date -u +%Y%m%d)-$(openssl rand -hex 3)"
key="$dir/$kid.key"
openssl genpkey -algorithm ed25519 -out "$key" 2>/dev/null
chmod 0600 "$key"
public=$(openssl pkey -in "$key" -pubout -outform DER | base64 -w0)
print=$(openssl pkey -in "$key" -pubout -outform DER | tail -c 32 | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | cut -c1-22)

line="$kid $caller $public"
if [[ -n "$registry" ]]; then
  install -d -m 0755 "$(dirname "$registry")"
  tmp=$(mktemp "$registry.XXXXXX")
  {
    [[ -f "$registry" ]] && cat "$registry"
    printf '%s\n' "$line"
  } >"$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$registry"
  echo "registered $kid in $registry"
  point_at "$kid"
  echo "activated $kid"
elif [[ "$caller" == vps-export ]]; then
  echo "not active yet: add the line below to the dashboard's EXPORT_IDENTITIES_FILE (not the backend registry), then run: $0 $caller --activate $kid"
else
  echo "not active yet: register the line below on the backend, then run: $0 $caller --activate $kid"
fi
echo "kid: $kid"
echo "fingerprint: ed25519:$print"
echo "registry line: $line"
