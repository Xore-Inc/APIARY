#!/usr/bin/env bash
# Install the alarm collector on the backup host (#4987, #4999, ops/alarms/README.md).
#
#   sudo ops/alarms/install-collector.sh
#
# /etc/apiary/alarm-collect.json names the public URLs, so it is not in git: copy
# alarm-collect.example.json there and fill it in first.
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "run as root" >&2
  exit 1
}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
systemd=/etc/systemd/system
config=/etc/apiary/alarm-collect.json

[[ -f $config ]] || {
  echo "$config is missing (see alarm-collect.example.json)" >&2
  exit 1
}
if grep -q 'honeypot\.example' "$config"; then
  echo "$config still names the example domain" >&2
  exit 1
fi
install -m 0755 "$here/apiary-alarm-collect.py" /usr/local/libexec/apiary-alarm-collect.py
install -m 0644 "$here"/units/apiary-alarm-collect.{service,timer} "$systemd/"
if command -v restorecon >/dev/null; then
  restorecon /usr/local/libexec/apiary-alarm-collect.py "$systemd"/apiary-alarm-collect.*
fi
systemctl daemon-reload
systemctl enable --now apiary-alarm-collect.timer
echo "alarm collector installed, runs every 2 minutes"
