#!/usr/bin/env bash
# Both admin UIs answer over HTTPS with a trusted certificate that is valid for
# 20 more days. Traefik renews at 30, so a failure here means renewing has not
# worked for ten days. A failing run opens an alarm issue (ops/alarms).
set -euo pipefail
domain=$(sed -n 's/^ADMIN_TLS_DOMAIN=//p' /etc/apiary/admin-tls.env)
for host in arcane keycloak; do
  curl -sS -o /dev/null -m 10 --resolve "$host.$domain:9443:10.8.0.2" "https://$host.$domain:9443/"
  openssl s_client -connect 10.8.0.2:9443 -servername "$host.$domain" </dev/null 2>/dev/null |
    openssl x509 -noout -checkend $((20 * 86400)) >/dev/null || {
      echo "$host: the certificate ends within 20 days" >&2
      exit 1
    }
done
echo "both admin UIs: certificate fine"
