#!/usr/bin/env bash
# Bring the certificate of the DNS token names (*.TOKEN_TLS_ZONE) from this
# host's Traefik to the VPS, where the token edge serves it (#4861). Only the
# certificate and its key travel; the DNS credential stays here. The token edge
# reads the files again when they change.
#
# Ends with a check of what the VPS really serves: trusted, for a token name, and
# valid for 20 more days (Traefik renews at 30). A failing run opens an alarm
# issue (ops/alarms).
set -euo pipefail
umask 077
env=${ADMIN_TLS_ENV:-/etc/apiary/admin-tls.env}
store=${ACME_STORE:-/var/lib/private/apiary-admin-tls/acme.json}
vps=${TOKEN_TLS_VPS:-vps}
remote=/root/vps/secrets/token-edge
zone=$(sed -n 's/^TOKEN_TLS_ZONE=//p' "$env")
[[ $zone =~ ^[a-z0-9-]+(\.[a-z0-9-]+)+$ ]] || {
  echo "TOKEN_TLS_ZONE in $env is not a domain" >&2
  exit 1
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for part in certificate key; do
  jq -er --arg name "*.$zone" --arg part "$part" \
    '[.[].Certificates[]? | select(.domain.main == $name)][0][$part]' "$store" |
    base64 -d >"$work/$part" || {
      echo "Traefik holds no certificate for *.$zone: journalctl -u apiary-admin-tls" >&2
      exit 1
    }
done
[[ $(openssl x509 -in "$work/certificate" -noout -pubkey) == "$(openssl pkey -in "$work/key" -pubout)" ]] || {
  echo "certificate and key do not belong together" >&2
  exit 1
}

sum=$(sha256sum <"$work/certificate" | cut -d' ' -f1)
if [[ $(ssh -o BatchMode=yes "$vps" "sha256sum < $remote/tls.crt" 2>/dev/null | cut -d' ' -f1) != "$sum" ]]; then
  # The key first: the edge looks at the certificate's time to see a change.
  tar -C "$work" -cf - key certificate | ssh -o BatchMode=yes "$vps" "set -eu; umask 077
    mkdir -p $remote; cd $remote; tar -xf - --no-same-owner; touch certificate
    printf '%s\\n' '$zone' > zone.new; mv -f zone.new zone
    mv -f key tls.key; mv -f certificate tls.crt"
  echo "copied the certificate to the VPS"
fi

name=$(printf 'a%.0s' {1..25}).$zone
ssh -o BatchMode=yes "$vps" "openssl s_client -connect 127.0.0.1:18443 -servername $name \
  -verify_hostname $name -verify_return_error </dev/null 2>/dev/null" >"$work/served" || {
  echo "the token edge on the VPS does not serve a trusted certificate for the token names" >&2
  exit 1
}
openssl x509 -in "$work/served" -noout -checkend $((20 * 86400)) >/dev/null || {
  echo "the certificate the VPS serves ends within 20 days" >&2
  exit 1
}
echo "the VPS serves a trusted certificate for the token names"
