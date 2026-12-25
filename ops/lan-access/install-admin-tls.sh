#!/usr/bin/env bash
# Install or update apiary-admin-tls.service on the homeserver: HTTPS with a
# publicly trusted certificate for Arcane and the Keycloak admin console
# (README.md). Root, idempotent. Needs these two root-only files (0600):
#
#   /etc/apiary/admin-tls.env          ADMIN_TLS_DOMAIN=int.example.org
#                                      TOKEN_TLS_ZONE=t.example.org (optional: the
#                                      zone of the DNS tokens, README.md)
#   /etc/apiary/cloudflare-acme-token  a token that may edit that zone's DNS
#
# Then run install.sh, which opens the port.
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "run as root" >&2
  exit 1
}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
libexec=/usr/local/libexec/apiary-admin-tls
# shellcheck source=scripts/lib/announce.sh
. "$here/../../scripts/lib/announce.sh"
for file in /etc/apiary/admin-tls.env /etc/apiary/cloudflare-acme-token; do
  [[ -s $file && $(stat -c '%a %u' "$file") == "600 0" ]] || {
    echo "$file is missing, empty or not root-only (0600)" >&2
    exit 1
  }
done
grep -Eq '^ADMIN_TLS_DOMAIN=[a-z0-9-]+(\.[a-z0-9-]+)+$' /etc/apiary/admin-tls.env || {
  echo "ADMIN_TLS_DOMAIN in /etc/apiary/admin-tls.env is not a domain" >&2
  exit 1
}

image=$(sed -n 's/^# image: //p' "$here/apiary-admin-tls.service")
[[ $image == *@sha256:* ]]
container=$(docker create "$image")
trap 'docker rm -f "$container" >/dev/null; rm -f "$libexec/.traefik.new"' EXIT
put_dir 0755 "$libexec"
docker cp -q "$container:/usr/local/bin/traefik" "$libexec/.traefik.new"
chown root:root "$libexec/.traefik.new"
chmod 0755 "$libexec/.traefik.new"
"$libexec/.traefik.new" version
announce "$libexec/traefik" --from "$libexec/.traefik.new" --mode 0755
mv -f "$libexec/.traefik.new" "$libexec/traefik"

put 0644 "$here/admin-tls.yml" /etc/apiary/admin-tls.yml
put 0755 "$here/apiary-admin-tls-check.sh" "$libexec/check"
put 0755 "$here/apiary-token-tls.sh" "$libexec/token-tls"
for unit in apiary-admin-tls.service apiary-admin-tls-check.{service,timer} apiary-token-tls.{service,timer}; do
  put 0644 "$here/$unit" "/etc/systemd/system/$unit"
done
if command -v restorecon >/dev/null; then
  restorecon -R "$libexec" /etc/apiary/admin-tls.yml /etc/systemd/system/apiary-{admin,token}-tls*
fi
systemctl daemon-reload
announce_enable apiary-admin-tls.service apiary-admin-tls-check.timer apiary-token-tls.timer
systemctl enable apiary-admin-tls.service
systemctl restart apiary-admin-tls.service
systemctl enable --now apiary-admin-tls-check.timer
if grep -q '^TOKEN_TLS_ZONE=.' /etc/apiary/admin-tls.env; then
  systemctl enable --now apiary-token-tls.timer
fi

domain=$(sed -n 's/^ADMIN_TLS_DOMAIN=//p' /etc/apiary/admin-tls.env)
for _ in $(seq 60); do
  if curl -fsS -o /dev/null -m 5 --resolve "arcane.$domain:9443:127.0.0.1" \
    "https://arcane.$domain:9443/api/health" 2>/dev/null; then
    echo "certificate and route work"
    exit 0
  fi
  sleep 5
done
echo "no trusted answer after 5 minutes: journalctl -u apiary-admin-tls" >&2
exit 1
