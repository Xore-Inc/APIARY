#!/usr/bin/env bash
# Install the failure recorder on this host and give every service in the list an
# OnFailure= drop-in (#4999, ops/alarms/README.md). Re-run after a change: it
# replaces its own entries and removes the drop-in of a service that left the list.
# An entry without our drop-in was added by another installer and stays.
#
#   sudo ops/alarms/install-unit-alarm.sh ops/alarms/hosts/<host>.txt
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "run as root" >&2
  exit 1
}
[[ $# -eq 1 && -r $1 ]] || {
  echo "usage: $0 ops/alarms/hosts/<host>.txt" >&2
  exit 2
}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
systemd=/etc/systemd/system
list=/etc/apiary/alarm-units.txt
# shellcheck source=scripts/lib/announce.sh
. "$here/../../scripts/lib/announce.sh"
dropin=10-apiary-alarm.conf

services() { awk '{sub(/#.*/, "")} NF {print $1}' "$1"; }

# The entries another installer added to the list on this host.
others() {
  local line unit
  [[ -e $list ]] || return 0
  while read -r line || [[ -n $line ]]; do
    unit=${line%%[[:space:]#]*}
    if [[ -n $unit && ! -e $systemd/$unit.d/$dropin ]] && ! services "$1" | grep -Fx -- "$unit" >/dev/null; then
      printf '%s\n' "$line"
    fi
  done <"$list"
}

# systemd may not run a script under /home (SELinux), hence /usr/local/libexec.
install -d -m 0755 /usr/local/libexec /etc/apiary /var/lib/apiary-alarm
put 0755 "$here/apiary-unit-alarm" /usr/local/libexec/apiary-unit-alarm
put 0644 "$here/units/apiary-unit-alarm@.service" "$systemd/apiary-unit-alarm@.service"
kept=$(others "$1")
{
  cat "$1"
  [[ -z $kept ]] || printf '%s\n' "$kept"
} >"$list.new"
announce "$list" --from "$list.new" --mode 0644
chmod 0644 "$list.new"
mv "$list.new" "$list"
if command -v restorecon >/dev/null; then
  restorecon /usr/local/libexec/apiary-unit-alarm "$systemd/apiary-unit-alarm@.service"
fi

mapfile -t units < <(services "$1")
for old in "$systemd"/*.service.d/"$dropin"; do
  [[ -e $old ]] || continue
  unit=$(basename "$(dirname "$old")" .d)
  if [[ " ${units[*]} " != *" $unit "* ]]; then
    rm -f "$old" "/var/lib/apiary-alarm/$unit.json"
    rmdir --ignore-fail-on-non-empty "$(dirname "$old")"
    echo "removed: $unit"
  fi
done
for unit in "${units[@]}"; do
  put_dir 0755 "$systemd/$unit.d"
  put 0644 "$here/units/$dropin" "$systemd/$unit.d/$dropin"
done
systemctl daemon-reload

for unit in "${units[@]}"; do
  if [[ $(systemctl show -p LoadState --value "$unit") == not-found ]]; then
    echo "note: $unit is not installed on this host"
  elif [[ $(systemctl show -p OnFailure --value "$unit") != *"apiary-unit-alarm@$unit.service"* ]]; then
    echo "FAIL: $unit has no alarm" >&2
    exit 1
  elif systemctl is-failed --quiet "$unit" && [[ ! -e /var/lib/apiary-alarm/$unit.json ]]; then
    # It failed before it had an alarm.
    /usr/local/libexec/apiary-unit-alarm record "$unit"
    echo "already failed: $unit"
  fi
done
echo "${#units[@]} service(s) watched${kept:+, kept from other installers: $(wc -l <<<"$kept")}"
