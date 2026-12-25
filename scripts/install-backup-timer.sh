#!/usr/bin/env bash
# install-backup-timer.sh — enable the daily stack-config backup
# (#1413; since that removal story the script backs up config, secrets,
# the Keycloak dump and small volumes only -- no Elasticsearch snapshot).
# Modelled on sandbox/install-worker.sh and
# Xore-Inc/apiary-analysis:github/install-github-publisher.sh's own unit-install shape.
#
# backup-honeypot.sh and its two helpers (the operator-state exporter and the
# container resolver) are copied to /usr/local/libexec (#4250), like
# scripts/install-backup-essentials.sh does. This used to run the script in
# place from the checkout it backs up, on the argument that a copy would drift.
# The opposite happened: /opt/stacks/apiary is the 2026-10-18 tree and nothing
# updates it, so the in-place script and exporter were stale and the export
# failed every night. What the script backs up (STACK_DIR's config directories)
# is data and stays where it is; the code it runs is now installed from a
# current checkout, stamped with its sha256, and the script warns when the
# copy differs from REPO_DIR's (see /etc/default/honeypot-backup) or is older
# than STALE_AFTER_DAYS (default 45). Re-run this installer after a pull.
#
# Needs a checkout with scripts/es-operator-state-backup.py
# and scripts/lib/task-container.sh. SELinux: /usr/local/libexec files are bin_t,
# which the unit can exec.
#
# Failure posture, kept deliberately (#2348): both units are Type=oneshot
# with no Restart= and no OnFailure= hook -- a failed run waits until the
# next day's timer (+30m jitter). Persistent=true covers missed STARTS
# while the box was off, not failed runs. Two facts make that acceptable
# rather than accidental: retention running FIRST (#2025) removed the one
# failure mode that used to self-perpetuate past a manual fix (a full disk
# aborting every run before pruning could free anything), and this fleet
# has no operator alert channel OnFailure= could notify even if we wanted
# one. Revisit if either fact changes.
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

repo_dir=$(cd -- "$script_dir/.." && pwd)
libexec=/usr/local/libexec
# shellcheck source=scripts/lib/announce.sh
. "$script_dir/lib/announce.sh"
stamp=$(mktemp)
trap 'rm -f "$stamp"' EXIT
install -d -m 0755 -o root -g root "$libexec"
# source file : installed name
for pair in "$script_dir/backup-honeypot.sh:apiary-backup-honeypot.sh" \
  "$repo_dir/scripts/es-operator-state-backup.py:apiary-es-operator-state-backup.py" \
  "$repo_dir/scripts/lib/task-container.sh:apiary-task-container.sh"; do
  src=${pair%%:*}
  dst="$libexec/${pair#*:}"
  [[ -f $src ]] || {
    echo "missing $src (run from a full checkout layout)" >&2; exit 1
  }
  mode=0755
  [[ $dst == *task-container.sh ]] && mode=0644
  put "$mode" "$src" "$dst"
  sha256sum "$src" | cut -d' ' -f1 >"$stamp"
  put 0644 "$stamp" "$dst.src-sha256"
  command -v restorecon >/dev/null && restorecon "$dst" 2>/dev/null || true
done
# The old in-place run is gone; say so if something still points at it.
if [[ -f /etc/default/honeypot-backup ]] && ! grep -q '^REPO_DIR=' /etc/default/honeypot-backup; then
  echo "note: set REPO_DIR in /etc/default/honeypot-backup to a maintained checkout to enable the sha256 staleness check" >&2
fi

for unit in backup-honeypot.service backup-honeypot.timer; do
  put 0644 "$script_dir/$unit" "/etc/systemd/system/$unit"
done

install -d -m 0700 -o root -g root /opt/backups/honeypot

systemctl daemon-reload
systemctl reset-failed backup-honeypot.service 2>/dev/null || true
announce_enable backup-honeypot.timer
systemctl enable --now backup-honeypot.timer

echo "backup-honeypot.timer installed and enabled -- daily, +/-30m random delay."
echo "  runs:  $libexec/apiary-backup-honeypot.sh (copied from $repo_dir; re-run after a git pull)"
echo "  check: $libexec/apiary-backup-honeypot.sh --check"
