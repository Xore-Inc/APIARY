#!/usr/bin/env bash
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
command -v tcpdump >/dev/null || {
  echo "tcpdump is required; rerun sandbox/install-host.sh" >&2; exit 1
}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
bash "$script_dir/extract-linux-boot.sh"
target=/usr/local/libexec/honeypot-sandbox
install -d -m 0755 -o root -g root "$target"
for file in honeypot-sandbox-purge.py run-linux-sample.sh guest-runner.sh guest-pe-forensics.py guest-payload-classifier.py guest-clean-strings.py guest-interact.py guest-monitor.py linux-runner.service worker.sh process-web-requests.sh export-result.py status-export.py cleanup.sh linux-isolation.sh bridge-isolation.sh seal-linux-base.sh egress-summary.py; do
  install -m 0755 -o root -g root "$script_dir/$file" "$target/$file"
done
# #4182: the desktop guest's domain renderer and runner unit.
install -d -m 0755 -o root -g root "$target/linux-desktop"
install -m 0755 -o root -g root "$script_dir/linux-desktop/render-linux-domain.py" "$target/linux-desktop/render-linux-domain.py"
install -m 0644 -o root -g root "$script_dir/linux-desktop/linux-runner.service" "$target/linux-desktop/linux-runner.service"
install -m 0644 -o root -g root "$script_dir/linux-desktop/guest/files/blacklist-hypervisor.conf" "$target/linux-desktop/blacklist-hypervisor.conf"
install -d -m 0755 -o root -g root "$target/linux-arm" "$target/linux-android"
install -m 0755 -o root -g root "$script_dir/linux-arm/render-arm-domain.py" "$target/linux-arm/render-arm-domain.py"
install -m 0755 -o root -g root "$script_dir/linux-android/android-guest.sh" "$target/linux-android/android-guest.sh"
install -m 0644 -o root -g root "$script_dir/isolation-lib.sh" "$target/isolation-lib.sh"
# #5002: worker.sh sources it to find the running Arkime capture task.
install -m 0644 -o root -g root "$script_dir/../scripts/lib/task-container.sh" "$target/task-container.sh"
install -m 0644 -o root -g root "$script_dir/honeypot-sandbox-base.mount" "$target/honeypot-sandbox-base.mount"
# #4048: the Windows bridges' tables sit next to bridge-isolation.sh.
install -m 0644 -o root -g root "$script_dir/cape/cape-isolation.nft" "$target/cape-isolation.nft"
install -m 0644 -o root -g root "$script_dir/windows/setup/windows-isolation.nft" "$target/windows-isolation.nft"
install -m 0644 -o root -g root "$script_dir/ghosts/ghosts-isolation.nft" "$target/ghosts-isolation.nft"
# run-linux-sample.sh sources this helper relative to its own directory, so it
# has to sit next to the installed copy too (#4041).
install -d -m 0755 -o root -g root "$target/windows/setup"
install -m 0644 -o root -g root "$script_dir/windows/setup/host-paths.sh" "$target/windows/setup/host-paths.sh"
for file in linux-isolation.nft linux-inetsim.compose.yml linux-inetsim.conf; do
  install -m 0644 -o root -g root "$script_dir/$file" "$target/$file"
done
bash "$script_dir/apply-network-filter.sh"

# #4047/#4048: kernel settings for the detonation bridges, applied by udev when
# a bridge appears and re-pinned by the runners before every boot.
install -m 0644 -o root -g root "$script_dir/90-apiary-sandbox-bridges.conf" /etc/sysctl.d/90-apiary-sandbox-bridges.conf
# #4047: the bridge belongs in firewalld's DROP zone. The network XML names the
# zone, so redefine it and restart it when nothing is attached.
# shellcheck source=isolation-lib.sh
. "$script_dir/isolation-lib.sh"
redefine_idle_network honeypot-sandbox "$script_dir/network.xml" virbr-hpsbx
# #4047: base image root-owned 0444 on a read-only bind mount.
bash "$script_dir/seal-linux-base.sh" seal

# #4041: host egress-deny for virbr-hpsbx, loaded now and at every boot before
# libvirt and the queue. run-linux-sample.sh refuses to boot a guest without it.
install -m 0644 -o root -g root "$script_dir/honeypot-sandbox-isolation.service" /etc/systemd/system/honeypot-sandbox-isolation.service
systemctl daemon-reload
systemctl enable honeypot-sandbox-isolation.service
systemctl restart honeypot-sandbox-isolation.service
"$target/linux-isolation.sh" verify

# #4041: the per-job INetSim uses the same image as the Windows gateway. Built
# here, on the host with internet; the container itself never gets a route.
if ! docker image inspect honeypot-sandbox-inetsim:local >/dev/null 2>&1; then
  docker build -t honeypot-sandbox-inetsim:local "$script_dir/windows/gateway/inetsim"
fi
install -m 0755 -o root -g root "$script_dir/submit-capture.sh" /usr/local/sbin/honeypot-sandbox-submit
if [[ ! -e /etc/default/honeypot-sandbox ]]; then
  install -m 0644 -o root -g root "$script_dir/sandbox.env.example" /etc/default/honeypot-sandbox
fi
for unit in honeypot-sandbox-purge.service honeypot-sandbox-purge.path honeypot-sandbox-worker.service honeypot-sandbox-worker.path honeypot-sandbox-web-requests.service honeypot-sandbox-web-requests.path honeypot-sandbox-cleanup.service honeypot-sandbox-cleanup.timer; do
  install -m 0644 -o root -g root "$script_dir/$unit" "/etc/systemd/system/$unit"
done
install -d -m 0700 -o root -g root /var/lib/honeypot-sandbox/inbox/{queued,running,completed,failed,samples}
install -d -m 0700 -o root -g root /var/lib/honeypot-sandbox/requests/{pending,rejected}
install -d -m 0750 -o root -g xore /var/lib/honeypot-sandbox/export
# The dashboard backend and the ES importer read export/ as uid 65534 (#4024,
# #4041). Default ACL so every new report, pcap and status.json is readable too.
setfacl -m u:65534:rx,d:u:65534:rx /var/lib/honeypot-sandbox/export
setfacl -R -m u:65534:rX /var/lib/honeypot-sandbox/export
# Backfill bounded captures for retained reports so older investigations gain
# the same administrator-only Wireshark downloads as new worker results.
shopt -s nullglob
for report in /var/lib/honeypot-sandbox/export/{linux,windows}-*.json; do
  job=$(basename "$report" .json)
  result="/var/lib/honeypot-sandbox/results/$job"
  [[ -d $result ]] || continue
  for capture in network.pcap guest-network.pcap; do
    [[ -f $result/$capture && ! -L $result/$capture ]] || continue
    size=$(stat -c %s "$result/$capture")
    ((size <= 67108864)) || continue
    suffix=host
    [[ $capture == guest-network.pcap ]] && suffix=guest
    install -m 0640 -o root -g xore "$result/$capture" \
      "/var/lib/honeypot-sandbox/export/$job.$suffix.pcap"
    setfacl -m u:65534:r "/var/lib/honeypot-sandbox/export/$job.$suffix.pcap"
  done
done
systemctl daemon-reload
systemctl reset-failed honeypot-sandbox-worker.service honeypot-sandbox-web-requests.service 2>/dev/null || true
systemctl enable --now honeypot-sandbox-worker.path honeypot-sandbox-web-requests.path honeypot-sandbox-purge.path honeypot-sandbox-cleanup.timer
# #4443: a running path unit keeps its old watch after daemon-reload; restart it
# so a changed trigger (PathExistsGlob on inbox/queued/*.json) takes effect.
systemctl restart honeypot-sandbox-worker.path
/usr/local/libexec/honeypot-sandbox/status-export.py --worker-state idle
systemctl start --no-block honeypot-sandbox-web-requests.service honeypot-sandbox-worker.service
# #4102 phase 3: the per-run network modes (gateway tool, gate, image, CA, egress guard).
bash "$script_dir/install-netgw.sh"
echo "Sandbox queues installed. Dashboard requests and direct hash submissions are enabled."
echo "Submit from the CLI only by hash: sudo honeypot-sandbox-submit <hash>"
systemctl --no-pager --plain is-active honeypot-sandbox-worker.path honeypot-sandbox-web-requests.path honeypot-sandbox-cleanup.timer
