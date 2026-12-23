#!/usr/bin/env bash
# Host basics: security updates at night, file integrity check, malware scan,
# password rules. Re-run after a change; README.md explains each part.
#
#   sudo ops/host-baseline/install.sh [updates] [guard] [passwords]   default: all
#
# `guard` needs /etc/apiary/malware-scan.conf, `passwords` needs
# /etc/apiary/faillock.conf (private; *.example.conf are the templates).
# Files it replaces are kept once as *.before-apiary.
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "run as root" >&2
  exit 1
}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
systemd=/etc/systemd/system

put() { # MODE SOURCE TARGET
  if [[ -e $3 && ! -e $3.before-apiary ]] && ! cmp -s "$2" "$3" && [[ $3 == /etc/dnf/* || $3 == /etc/security/* ]]; then
    cp -p "$3" "$3.before-apiary"
  fi
  install -D -m "$1" "$2" "$3"
  restorecon "$3"
}

updates() {
  rpm -q dnf-automatic >/dev/null || dnf -y -q install dnf-automatic
  put 0644 "$here/automatic.conf" /etc/dnf/automatic.conf
  put 0755 "$here/apiary-host-updates" /usr/local/libexec/apiary-host-updates
  put 0644 "$here/units/dnf-automatic-time.conf" "$systemd/dnf-automatic.timer.d/10-apiary.conf"
  systemctl daemon-reload
  systemctl enable --now dnf-automatic.timer
}

guard() {
  [[ -s /etc/apiary/malware-scan.conf ]] || {
    echo "write /etc/apiary/malware-scan.conf first (malware-scan.example.conf)" >&2
    exit 1
  }
  rpm -q aide clamav clamav-freshclam >/dev/null || dnf -y -q install aide clamav clamav-freshclam
  put 0644 "$here/aide.conf" /etc/apiary/aide.conf
  put 0755 "$here/apiary-host-guard" /usr/local/libexec/apiary-host-guard
  local unit timers=()
  for unit in "$here"/units/apiary-*; do
    put 0644 "$unit" "$systemd/$(basename "$unit")"
    [[ $unit != *.timer ]] || timers+=("$(basename "$unit")")
  done
  systemctl daemon-reload
  # Enabled before the baseline is taken: the links are system files too.
  systemctl enable "${timers[@]}"
  [[ -e /var/lib/apiary-host-guard/aide.db.gz ]] ||
    nice -n 19 ionice -c 3 /usr/local/libexec/apiary-host-guard init
  systemctl start "${timers[@]}"
}

passwords() {
  [[ -s /etc/apiary/faillock.conf ]] || {
    echo "write /etc/apiary/faillock.conf first (faillock.example.conf)" >&2
    exit 1
  }
  put 0644 "$here/pwquality.conf" /etc/security/pwquality.conf.d/50-apiary.conf
  put 0644 /etc/apiary/faillock.conf /etc/security/faillock.conf
  if ! authselect check >/dev/null 2>&1; then
    echo "note: this host's PAM files are not managed by authselect; lockout not switched on" >&2
    return
  fi
  authselect enable-feature with-faillock
}

[[ $# -gt 0 ]] || set -- updates guard passwords
for part; do
  case $part in
    updates | guard | passwords) "$part" ;;
    *)
      sed -n '2,10p' "$0" >&2
      exit 2
      ;;
  esac
done
