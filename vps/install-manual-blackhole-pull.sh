#!/usr/bin/env bash
# #4432: install the signed manual-blackhole pull on the VPS host.
#
#   install-manual-blackhole-pull.sh [--minter PATH] [--url URL] [--env-file FILE]
#   install-manual-blackhole-pull.sh --refresh
#
# --refresh only re-copies the refresh script (and the minter, when found)
# into /usr/local/libexec/apiary; deploy.yml runs it after each rsync so the
# timer never runs a stale copy. The URL defaults to the dashboard the VPS
# .env names (DASHBOARD_CANDIDATE_HOST/PORT, #3648), else 10.8.0.2:19092. The
# list's directory is taken from portbridge's own /blackhole mount, so it is
# always the volume portbridge reads.
#
# Run as root on the VPS, from a copy of the repo's vps/ directory, with the
# minter (scripts/service-identity/mint-service-assertion.sh) copied alongside
# or named by --minter. It installs the minter and the refresh script into
# /usr/local/libexec/apiary (root 0755), writes /etc/apiary/manual-blackhole-pull.env
# (the dashboard URL and the volume path of manual.txt, no secret), installs
# apiary-manual-blackhole-pull.{service,timer}, and enables the timer.
#
# It does not issue the key: run issue-service-identity.sh vps-export first
# (root 0600 in /etc/apiary/service-identities), register its public line in
# the dashboard's EXPORT_IDENTITIES_FILE, then --activate the kid. It does not
# stop the old sidecar either: that is a compose change (the service is gone
# from vps/docker-compose.yml), done with a backup when the timer takes over,
# so the two never run together. See docs/BACKEND-TRUST-BOUNDARY.md, "The VPS
# export pull's identity".
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
minter=
for candidate in "$here/mint-service-assertion.sh" "$here/../scripts/service-identity/mint-service-assertion.sh"; do
  [[ -r "$candidate" ]] && {
    minter=$candidate; break
  }
done
url=
env_file="$here/.env"
refresh=
while [[ $# -gt 0 ]]; do
  case "$1" in
    --minter)
      minter=${2:?--minter needs a path}; shift 2
      ;;
    --url)
      url=${2:?--url needs a URL}; shift 2
      ;;
    --env-file)
      env_file=${2:?--env-file needs a path}; shift 2
      ;;
    --refresh)
      refresh=1; shift
      ;;
    *)
      echo "unknown option $1" >&2; exit 2
      ;;
  esac
done
[[ $(id -u) -eq 0 ]] || {
  echo "run as root" >&2; exit 2
}

install -d -m 0755 /usr/local/libexec/apiary
install -m 0755 -o root -g root "$here/portbridge-manual-blackhole-refresh.sh" /usr/local/libexec/apiary/portbridge-manual-blackhole-refresh.sh
if [[ -n "$minter" ]]; then
  install -m 0755 -o root -g root "$minter" /usr/local/libexec/apiary/mint-service-assertion.sh
elif [[ -z "$refresh" ]]; then
  echo "no minter found (copy scripts/service-identity/mint-service-assertion.sh next to this script or pass --minter)" >&2
  exit 2
fi
if [[ -n "$refresh" ]]; then
  echo "refreshed the libexec copies"
  exit 0
fi

# The dashboard the VPS .env names, read as data (never sourced).
if [[ -z "$url" ]]; then
  host=10.8.0.2
  port=19092
  if [[ -r "$env_file" ]]; then
    value=$(sed -n 's/^DASHBOARD_CANDIDATE_HOST=//p' "$env_file" | tail -1)
    [[ -n "$value" ]] && host=$value
    value=$(sed -n 's/^DASHBOARD_CANDIDATE_PORT=//p' "$env_file" | tail -1)
    [[ -n "$value" ]] && port=$value
  fi
  url="http://$host:$port/export/portbridge-manual-blackhole.txt"
fi
[[ "$url" =~ ^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?/export/portbridge-manual-blackhole\.txt$ ]] || {
  echo "unexpected URL" >&2; exit 2
}
# The directory portbridge reads the list from: the volume behind its
# /blackhole mount. #3595: portbridge runs as the vps-portbridge stack, which
# mounts the Compose project's volume vps_portbridge-blackhole by name, so the
# volume is looked up directly rather than through the (stopped, eventually
# removed) hp-portbridge container.
data=$(docker volume inspect vps_portbridge-blackhole --format '{{.Mountpoint}}')
[[ -n "$data" && -d "$data" && "$data" == /* ]] || {
  echo "no vps_portbridge-blackhole volume on this host" >&2; exit 2
}
[[ "$data" =~ ^[A-Za-z0-9/_.-]+$ ]] || {
  echo "unexpected volume path" >&2; exit 2
}

install -d -m 0755 /etc/apiary
umask 022
tmp=$(mktemp /etc/apiary/manual-blackhole-pull.env.XXXXXX)
printf 'MANUAL_BLACKHOLE_URL=%s\nBLACKHOLE_MANUAL_LIST=%s/manual.txt\n' "$url" "$data" >"$tmp"
chmod 0644 "$tmp"
mv -f "$tmp" /etc/apiary/manual-blackhole-pull.env
install -m 0644 "$here/apiary-manual-blackhole-pull.service" /etc/systemd/system/apiary-manual-blackhole-pull.service
install -m 0644 "$here/apiary-manual-blackhole-pull.timer" /etc/systemd/system/apiary-manual-blackhole-pull.timer
install -d -m 0755 /etc/systemd/system/apiary-manual-blackhole-pull.service.d
printf '[Service]\nReadWritePaths=%s\n' "$data" >/etc/systemd/system/apiary-manual-blackhole-pull.service.d/volume.conf
chmod 0644 /etc/systemd/system/apiary-manual-blackhole-pull.service.d/volume.conf
systemctl daemon-reload
systemctl enable --now apiary-manual-blackhole-pull.timer
echo "installed: apiary-manual-blackhole-pull.timer (every 5 min), list $data/manual.txt"
