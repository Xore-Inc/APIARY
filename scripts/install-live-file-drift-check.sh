#!/usr/bin/env bash
# install-live-file-drift-check.sh -- enable the live compose drift check (#4264)
# on the backup host.
#
# The check (scripts/live-file-drift-check.py) compares the compose files live
# on the VPS and the homeserver with origin/main and opens a
# `live-file-drift-alarm` issue on drift. It needs what the backup host has: ssh
# aliases `vps` and `homeserver`, the Arcane key in
# ~/.config/apiary/arcane-api-key (only to list the stacks), and a logged-in gh.
#
# Same install shape as scripts/install-backup-essentials.sh: the script is
# copied to /usr/local/libexec (SELinux lets init_t exec bin_t, not files under
# /home) with a sha256 stamp, and re-running this after a git pull updates it.
#
# Run once, as root:   sudo scripts/install-live-file-drift-check.sh
# Env: RUN_AS  user the timer runs as (default: the invoking sudo user)
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
run_as=${RUN_AS:-${SUDO_USER:-xore}}
id "$run_as" >/dev/null 2>&1 || {
  echo "user '$run_as' does not exist" >&2; exit 1
}
run_group=$(id -gn "$run_as")
libexec=/usr/local/libexec/apiary-live-file-drift-check.py

home=$(getent passwd "$run_as" | cut -d: -f6)
[[ -r $home/.config/apiary/arcane-api-key ]] || echo "note: $home/.config/apiary/arcane-api-key is missing; the homeserver stacks cannot be listed until it exists (the VPS file is still checked)" >&2

install -d -m 0755 -o root -g root /usr/local/libexec
# The check loads watch_outcome.py from beside itself.
install -m 0644 -o root -g root "$script_dir/lib/watch_outcome.py" /usr/local/libexec/watch_outcome.py
install -m 0755 -o root -g root "$script_dir/live-file-drift-check.py" "$libexec"
sha256sum "$script_dir/live-file-drift-check.py" | cut -d' ' -f1 |
  install -m 0644 -o root -g root /dev/stdin "$libexec.src-sha256"
command -v restorecon >/dev/null && restorecon "$libexec" 2>/dev/null || true

tmp_unit=$(mktemp)
trap 'rm -f "$tmp_unit"' EXIT
sed -e "s|^User=.*|User=$run_as|" -e "s|^Group=.*|Group=$run_group|" \
  "$script_dir/apiary-live-file-drift-check.service" >"$tmp_unit"
install -m 0644 -o root -g root "$tmp_unit" /etc/systemd/system/apiary-live-file-drift-check.service
install -m 0644 -o root -g root "$script_dir/apiary-live-file-drift-check.timer" \
  /etc/systemd/system/apiary-live-file-drift-check.timer

if [[ ! -f /etc/default/apiary-live-file-drift-check ]]; then
  cat >/etc/default/apiary-live-file-drift-check <<'ENV'
# Optional overrides for apiary-live-file-drift-check.service
#LIVE_DRIFT_REPO=Xore-Inc/APIARY
#LIVE_DRIFT_GRACE_HOURS=24
# Comma-separated watch names with a known, accepted difference:
#LIVE_DRIFT_IGNORE=
ENV
  chmod 0644 /etc/default/apiary-live-file-drift-check
fi

systemctl daemon-reload
systemctl reset-failed apiary-live-file-drift-check.service 2>/dev/null || true
systemctl enable --now apiary-live-file-drift-check.timer

echo "apiary-live-file-drift-check.timer installed and enabled -- every 6 hours."
echo "  runs as:  $run_as"
echo "  from:     $libexec (re-run this installer after a git pull)"
echo "  run now:  systemctl start apiary-live-file-drift-check.service"
echo "  dry run:  $libexec --dry-run"
echo "  logs:     journalctl -u apiary-live-file-drift-check.service"
