#!/bin/sh
set -eu

# #3595 (#3587 phase H step 4): writes gateway.cfg for every VPS oauth2-proxy
# gateway, next to its client-secret and cookie-secret in
# $OIDC_SECRETS_DIR/<client>. The gateways run as swarm services
# (swarm/stacks/edge-{kibana,evebox,arkime,tanner}, vps-edge's oidc-traefik)
# and read it with --config. It holds the three settings that name the public
# domain, which the Compose gateways took from this .env and which must not
# be in git: the issuer, the logout URL and the redirect URL.
#
# Run on the VPS as root: once on a new VPS (before the stacks start), and
# again after OIDC_ISSUER_URL or OIDC_PUBLIC_DOMAIN changes, then restart the
# gateways (docker service update --force <service>). Idempotent: a file whose
# content would not change is left alone. Nothing is printed except names.

cd "${VPS_DIR:-/root/vps}"
env_file="${ENV_FILE:-.env}"

env_get() {
  # Last assignment wins, as in Compose; surrounding quotes are dropped.
  sed -n "s/^$1=//p" "$env_file" | tail -n 1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}

issuer="$(env_get OIDC_ISSUER_URL)"
domain="$(env_get OIDC_PUBLIC_DOMAIN)"
secrets_dir="$(env_get OIDC_SECRETS_DIR)"
secrets_dir="${secrets_dir:-./secrets/oidc}"

# The values become TOML strings; refuse anything that could break out of one.
case "$issuer" in
  https://*) ;;
  *)
    echo "oidc-gateway-config: OIDC_ISSUER_URL is unset or not https://" >&2
    exit 1
    ;;
esac
for value in "$issuer" "$domain"; do
  if [ -z "$value" ] || printf '%s' "$value" | grep -q '["\\[:space:]]'; then
    echo "oidc-gateway-config: OIDC_ISSUER_URL/OIDC_PUBLIC_DOMAIN empty or not a plain URL/host" >&2
    exit 1
  fi
done

# client directory -> public subdomain (the gateway's redirect host)
for pair in kibana:kibana evebox:evebox arkime:arkime tanner:tanner traefik-dashboard:traefik; do
  client="${pair%%:*}"
  host="${pair#*:}"
  dir="$secrets_dir/$client"
  if [ ! -d "$dir" ]; then
    echo "oidc-gateway-config: $dir missing (docs/KEYCLOAK-OPERATIONS.md); skipped" >&2
    continue
  fi
  tmp="$(mktemp "$dir/.gateway.cfg.XXXXXX")"
  {
    printf '# Written by vps/oidc-gateway-config.sh from the VPS .env; do not edit.\n'
    printf 'oidc_issuer_url = "%s"\n' "$issuer"
    printf 'backend_logout_url = "%s/protocol/openid-connect/logout?id_token_hint={id_token}"\n' "$issuer"
    printf 'redirect_url = "https://%s.%s/oauth2/callback"\n' "$host" "$domain"
  } >"$tmp"
  chown root:65532 "$tmp"
  chmod 0440 "$tmp"
  if [ -f "$dir/gateway.cfg" ] && cmp -s "$tmp" "$dir/gateway.cfg"; then
    rm -f "$tmp"
    echo "oidc-gateway-config: $client unchanged"
  else
    mv -f "$tmp" "$dir/gateway.cfg"
    echo "oidc-gateway-config: $client written"
  fi
done
