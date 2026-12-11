#!/usr/bin/env bash
# install-netgw.sh: the per-run network modes of the Linux sandbox and CAPE
# (#4102 phase 3). Idempotent. Installs the gateway tool, the gate and the egress
# verdict, builds the gateway image (on this host, which has internet; the
# containers it starts have none or only the guarded egress), creates the
# interception CA and the egress network, and loads the host egress guard.
#
#   sudo SBX_UPLINK=ens9f0 sandbox/install-netgw.sh
#   sudo sandbox/install-netgw.sh --files-only     # only the scripts (with backups), nothing else
#
# Nothing here enables a mode: a mode is offered only after verify-netgw.py has
# passed for it on this exact configuration (netgw.py proof).
#
# The images are built here only when missing. An existing :local image is never rebuilt by
# this script: the proofs bind the image IDs, so a silent rebuild turns every mode off (#4363).
# Rebuild them with sandbox/rebuild-netgw-images.sh, which proves the new images first.
set -euo pipefail
files_only=0
[[ ${1:-} != --files-only ]] || files_only=1

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
src=$script_dir/netgw
target=/usr/local/libexec/honeypot-sandbox
command -v nft >/dev/null && command -v docker >/dev/null && command -v conntrack >/dev/null && command -v nsenter >/dev/null || {
  echo "nft, docker, conntrack and nsenter are required" >&2
  exit 1
}
install -d -m 0755 -o root -g root "$target"
for file in netgw.py verify-netgw.py egress-verdict.py; do
  [[ -f $target/$file ]] && cp -p -- "$target/$file" "$target/$file.bak-$(date -u +%Y%m%dT%H%M%SZ)" || true
  install -m 0755 -o root -g root "$src/$file" "$target/$file"
done
for file in image-smoke.sh dns-burst.pl; do
  install -m 0755 -o root -g root "$src/$file" "$target/$file"
done
install -m 0755 -o root -g root "$script_dir/rebuild-netgw-images.sh" "$target/rebuild-netgw-images.sh"
install -m 0755 -o root -g root "$src/honeypot-sandbox-netctl" /usr/local/sbin/honeypot-sandbox-netctl
install -m 0755 -o root -g root "$script_dir/install-guest-ca.sh" "$target/install-guest-ca.sh"
# verify-netgw.py reuses the CAPE agent helpers of the CAPE gate for its in-guest probe.
install -m 0755 -o root -g root "$script_dir/cape/verify-cape-isolation.py" "$target/verify-cape-isolation.py"
if [[ $files_only = 1 ]]; then
  echo "Scripts installed (backups *.bak-<stamp>); nothing else touched."
  exit 0
fi
# The INetSim image the fake modes use is built by install-worker.sh; the
# gateway image carries Tor, the resolver and mitmproxy. Built only when missing.
if ! docker image inspect honeypot-sandbox-inetsim:local >/dev/null 2>&1; then
  docker build -t honeypot-sandbox-inetsim:local "$script_dir/windows/gateway/inetsim"
fi
if ! docker image inspect honeypot-sandbox-netgw:local >/dev/null 2>&1; then
  docker build -t honeypot-sandbox-netgw:local "$src"
else
  echo "honeypot-sandbox-netgw:local exists and is kept (rebuild with sandbox/rebuild-netgw-images.sh)"
fi
uplink_args=()
[[ -z ${SBX_UPLINK:-} ]] || uplink_args=(--uplink "$SBX_UPLINK")
python3 -I "$target/netgw.py" install "${uplink_args[@]}"
install -m 0644 -o root -g root "$src/honeypot-sandbox-netgw-guard.service" /etc/systemd/system/honeypot-sandbox-netgw-guard.service
# #4394: the guard loads after this host's wg-quick tunnels, so their endpoints are in the
# own-address deny set from boot. Regenerated on every install from the enabled instances.
dropin=/etc/systemd/system/honeypot-sandbox-netgw-guard.service.d
wg_units=$(find /etc/systemd/system -path '*.wants/wg-quick@*.service' -printf '%f\n' 2>/dev/null | sort -u | tr '\n' ' ')
install -d -m 0755 -o root -g root "$dropin"
if [[ -n ${wg_units// /} ]]; then
  printf '[Unit]\n# Written by install-netgw.sh: the enabled wg-quick instances on this host.\nAfter=%s\n' "$wg_units" >"$dropin/10-wireguard.conf"
  chmod 0644 "$dropin/10-wireguard.conf"
else
  rm -f "$dropin/10-wireguard.conf"
fi
systemctl daemon-reload
systemctl enable honeypot-sandbox-netgw-guard.service
python3 -I "$target/netgw.py" guard verify
# The GHOSTS bridge's DHCP (the gateway itself is started per run by netgw.py).
install -d -m 0755 -o root -g root /usr/local/libexec/honeypot-ghosts
install -m 0644 -o root -g root "$script_dir/ghosts/ghosts-gateway.compose.yml" /usr/local/libexec/honeypot-ghosts/ghosts-gateway.compose.yml
install -m 0644 -o root -g root "$script_dir/cape/cape-dhcp.pl" /usr/local/libexec/honeypot-ghosts/cape-dhcp.pl
install -m 0644 -o root -g root "$script_dir/ghosts/honeypot-ghosts-dhcp.service" /etc/systemd/system/honeypot-ghosts-dhcp.service
systemctl daemon-reload
echo "Network modes installed. Run verify-netgw.py <linux|cape> <mode> --guest --evidence DIR for each mode before its first detonation."
