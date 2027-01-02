#!/usr/bin/env bash
# Install the watch scripts and one systemd timer per row of watches.txt for this
# host (#4999, ops/alarms/README.md). Re-run after a change to one of the scripts.
#
#   sudo ops/alarms/install-watches.sh homeserver|backup-host
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "run as root" >&2
  exit 1
}
role=${1:-}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../.." && pwd)
root=/usr/local/libexec/apiary-watch
systemd=/etc/systemd/system

mapfile -t rows < <(awk -v role="$role" '{sub(/#.*/, "")} $1 == role {print $2, $3}' "$here/watches.txt")
[[ ${#rows[@]} -gt 0 ]] || {
  echo "no watches for role '$role' in watches.txt" >&2
  exit 2
}

# compose-drift-watch.py finds the manifest and Arcane's compose file next to
# itself, so the copy keeps the repository's layout.
install -d -m 0755 "$root" "$root/bin" "$root/scripts" "$root/scripts/lib" "$root/arcane/manifests"
install -m 0644 "$repo/scripts/lib/watch_outcome.py" "$root/scripts/lib/"
install -m 0755 "$here/apiary-watch" "$root/apiary-watch"
install -m 0755 "$here/bin/gh" "$root/bin/gh"
install -m 0644 "$repo"/scripts/{container-memory,disk-usage,compose-drift,es-doc-count,feed-freshness,pcap-flow,sensor-upload,ci-queue,main-health,host-updates}-watch.py "$root/scripts/"
install -m 0644 "$repo"/scripts/{nightly-image-build,own_limits}.py "$root/scripts/"
# pcap-flow-watch.py reads it: the copier's rule for what a recording is.
install -D -m 0644 "$repo/swarm/stacks/elk/configs/pcap-recording.ere" "$root/swarm/stacks/elk/configs/pcap-recording.ere"
# From apiary-build, at the commit modules/lock.json pins.
PYTHONPATH="$repo/ops/swarm" python3 - "$repo" >"$root/scripts/bump-pr.sh" <<'PY'
import module_pins, pathlib, sys
commit = module_pins.lock(pathlib.Path(sys.argv[1]))["apiary-build"]["commit"]
sys.stdout.buffer.write(module_pins.show("apiary-build", commit, "tools/bump-pr.sh"))
PY
chmod 0644 "$root/scripts/bump-pr.sh"
install -m 0644 "$repo/docker-compose.arcane.yml" "$root/"
install -m 0644 "$repo/arcane/manifests/home-production.json" "$root/arcane/manifests/"
install -m 0644 "$here/units/apiary-watch@.service" "$systemd/"

names=()
for row in "${rows[@]}"; do
  read -r name every <<<"$row"
  names+=("apiary-watch@$name.timer")
  cat >"$systemd/apiary-watch@$name.timer" <<UNIT
[Unit]
Description=Run the watch script $name every $every (#4999)

[Timer]
OnBootSec=5min
OnUnitActiveSec=$every
RandomizedDelaySec=60
AccuracySec=30s

[Install]
WantedBy=timers.target
UNIT
done
if command -v restorecon >/dev/null; then
  restorecon -R "$root" "$systemd"/apiary-watch@*
fi
systemctl daemon-reload
for old in "$systemd"/apiary-watch@*.timer; do
  if [[ " ${names[*]} " != *" $(basename "$old") "* ]]; then
    systemctl disable --now "$(basename "$old")"
    rm -f "$old"
  fi
done
systemctl enable --now "${names[@]}"
echo "${#names[@]} watch timer(s) installed for $role"
