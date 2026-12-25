#!/usr/bin/env bash
# Host basics: security updates at night, file integrity check, malware scan,
# password rules. Re-run after a change; README.md explains each part.
#
#   sudo ops/host-baseline/install.sh [updates] [scanner] [integrity] [passwords] [audit]   default: all but audit
#
# `scanner` needs /etc/apiary/malware-scan.conf, `passwords` needs
# /etc/apiary/faillock.conf (private; *.example.conf are the templates).
# `scanner` holds about 1.5 GB while it runs: leave it out on a small host.
# Files it replaces are kept once as *.before-apiary.
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "run as root" >&2
  exit 1
}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
systemd=/etc/systemd/system
# shellcheck source=scripts/lib/announce.sh
. "$here/../../scripts/lib/announce.sh"

put() { # MODE SOURCE TARGET
  if [[ -e $3 && ! -e $3.before-apiary ]] && ! cmp -s "$2" "$3" && [[ $3 == /etc/dnf/* || $3 == /etc/security/* ]]; then
    announce "$3.before-apiary" --backup-of "$3"
    cp -p "$3" "$3.before-apiary"
  fi
  [[ -d ${3%/*} ]] || announce "${3%/*}" --dir --mode 0755
  announce "$3" --from "$2" --mode "$1"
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

# The units of one check, enabled before the baseline is taken: the links are
# system files too.
units() {
  local unit
  put 0755 "$here/apiary-host-guard" /usr/local/libexec/apiary-host-guard
  for unit in "$@"; do
    put 0644 "$here/units/$unit.service" "$systemd/$unit.service"
    put 0644 "$here/units/$unit.timer" "$systemd/$unit.timer"
  done
  systemctl daemon-reload
  announce_enable "${@/%/.timer}"
  systemctl enable --now "${@/%/.timer}"
}

scanner() {
  [[ -s /etc/apiary/malware-scan.conf ]] || {
    echo "write /etc/apiary/malware-scan.conf first (malware-scan.example.conf)" >&2
    exit 1
  }
  rpm -q clamav clamav-freshclam >/dev/null || dnf -y -q install clamav clamav-freshclam
  units apiary-malware-scan apiary-malware-scan-full
}

integrity() {
  rpm -q aide >/dev/null || dnf -y -q install aide
  put 0644 "$here/aide.conf" /etc/apiary/aide.conf
  units apiary-file-integrity
  [[ -e /var/lib/apiary-host-guard/aide.db.gz ]] ||
    nice -n 19 ionice -c 3 /usr/local/libexec/apiary-host-guard init
}

# Not part of the default: hosts with the log agent have these rules from it.
audit() {
  put 0640 "$here/audit.rules" /etc/audit/rules.d/50-apiary.rules
  augenrules --load >/dev/null
}

passwords() {
  [[ -s /etc/apiary/faillock.conf ]] || {
    echo "write /etc/apiary/faillock.conf first (faillock.example.conf)" >&2
    exit 1
  }
  ! grep -qE '^[[:space:]]*(even_deny_root|root_unlock_time)' /etc/apiary/faillock.conf || {
    echo "/etc/apiary/faillock.conf would lock root too; nothing installed" >&2
    exit 1
  }
  put 0644 "$here/pwquality.conf" /etc/security/pwquality.conf.d/50-apiary.conf
  put 0644 /etc/apiary/faillock.conf /etc/security/faillock.conf
  if ! authselect check >/dev/null 2>&1; then
    "$here/pam-faillock.sh"
    return
  fi
  authselect enable-feature with-faillock
}

[[ $# -gt 0 ]] || set -- updates scanner passwords integrity
for part; do
  case $part in
    updates | scanner | passwords | integrity | audit) "$part" ;;
    *)
      sed -n '2,11p' "$0" >&2
      exit 2
      ;;
  esac
done
