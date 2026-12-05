#!/usr/bin/env bash
# Installs the scheduled upstream feed sync (#4339) on the homeserver: the feed
# scripts under /usr/local/libexec/apiary-feeds (root-owned copies; systemd
# cannot execute from /home under SELinux), the apiary-sigma image (pySigma,
# hash-pinned), and the daily / weekly / Sigma-run timers. Re-run after a
# `git pull` that changes any of them. Files it replaces are kept as
# <file>.bak-feeds-<UTC timestamp>.
#
#   sudo scripts/install-upstream-feeds.sh            # install + enable timers
#   sudo scripts/install-upstream-feeds.sh --no-start # install, enable, do not run now
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"
bin=/usr/local/libexec/apiary-feeds
units=/etc/systemd/system
ts=$(date -u +%Y%m%dT%H%M%SZ)
start=1
[ "${1:-}" = "--no-start" ] && start=0

backup_install() { # backup_install <mode> <src> <dst>
  if [ -e "$3" ] && ! cmp -s "$2" "$3"; then
    sudo -n cp -p "$3" "$3.bak-feeds-$ts"
  fi
  sudo -n install -m "$1" -o root -g root "$2" "$3"
}

sudo -n install -d -m 0755 -o root -g root "$bin" /var/lib/apiary/knowledge /var/lib/apiary/rules
for f in upstream-knowledge-sync.py upstream-rule-feeds.py upstream-reputation-feeds.py sigma_feeds.py; do
  backup_install 0644 "$here/$f" "$bin/$f"
done
backup_install 0755 "$here/apiary-feeds-run.sh" "$bin/apiary-feeds-run.sh"

# The Sigma image, tagged by the hash of what it is built from, so a changed
# requirements file is a new image and an unchanged one is not rebuilt.
tag=$(cat "$repo/analysis/sigma/Dockerfile" "$repo/analysis/sigma/requirements.txt" | sha256sum | cut -c1-12)
image="apiary-sigma:$tag"
if ! sudo -n docker image inspect "$image" >/dev/null 2>&1; then
  sudo -n docker build -q -t "$image" "$repo/analysis/sigma" >/dev/null
fi
printf '%s\n' "$image" > "/tmp/apiary-sigma-image.$$"
backup_install 0644 "/tmp/apiary-sigma-image.$$" "$bin/sigma-image"
rm -f "/tmp/apiary-sigma-image.$$"

# The fleet's own addresses and domains, from the stacks' .env files (the same
# HONEYPOT_SELF_IPS / ES_HOME_NET / PUBLIC_IP / HONEYPOT_DOMAIN the deployment
# already uses). The reputation feeds never look these up and never load a
# blocklist row that covers them. Values are public-address and domain names of
# our own fleet; the files are not secret but are not committed either.
# /etc/apiary/feeds-own-ips.extra is the operator's own list (the VPS's public
# addresses, which no stack on this host knows) and is never touched here.
own_ips=$( { ip -o addr show scope global | awk '{print $4}'; sudo -n sh -c 'cat /var/dockge/stacks/*/.env 2>/dev/null'; } | sed -n -E 's/^(HONEYPOT_SELF_IPS|ES_HOME_NET|PUBLIC_IP)=(.*)$/\2/p;/^[0-9a-fA-F:.]+\/[0-9]+$/s#/.*##p' | tr ',' '\n' | sed 's/ //g; s#/.*##' | grep -E '^[0-9a-fA-F:.]+$' | sort -u || true)
own_domains=$(sudo -n sh -c 'cat /var/dockge/stacks/*/.env 2>/dev/null' | sed -n -E 's/^(HONEYPOT_DOMAIN|KEYCLOAK_PUBLIC_DOMAIN|CANARY_PUBLIC_HOSTNAME)=(.*)$/\2/p' | grep -E '^[A-Za-z0-9.-]+\.[A-Za-z]+$' | tr 'A-Z' 'a-z' | sort -u || true)
printf '%s\n' "$own_ips" > "/tmp/apiary-own-ips.$$"
printf '%s\n' "$own_domains" > "/tmp/apiary-own-domains.$$"
backup_install 0644 "/tmp/apiary-own-ips.$$" /etc/apiary/feeds-own-ips
backup_install 0644 "/tmp/apiary-own-domains.$$" /etc/apiary/feeds-own-domains
rm -f "/tmp/apiary-own-ips.$$" "/tmp/apiary-own-domains.$$"

for u in apiary-feeds-daily apiary-feeds-weekly apiary-sigma-run apiary-reputation-lookup; do
  backup_install 0644 "$here/$u.service" "$units/$u.service"
  backup_install 0644 "$here/$u.timer" "$units/$u.timer"
done
sudo -n systemctl daemon-reload
sudo -n systemctl enable apiary-feeds-daily.timer apiary-feeds-weekly.timer apiary-sigma-run.timer apiary-reputation-lookup.timer
if [ "$start" = 1 ]; then
  sudo -n systemctl start apiary-feeds-daily.timer apiary-feeds-weekly.timer apiary-sigma-run.timer apiary-reputation-lookup.timer
fi
echo "upstream feeds installed: $bin, $image, timers $(systemctl list-timers --all --no-legend 'apiary-feeds-*' 'apiary-sigma-*' 'apiary-reputation-*' | wc -l)"
