#!/usr/bin/env bash
# install-payload-samples-store.sh: install the encrypted sample store job on the store host.
# Idempotent. Copies the scripts to /usr/local/libexec (systemd cannot exec from /home on SELinux
# hosts) and enables the timer. Does not create the passphrase: it must already exist, root-only,
# mode 0600 (its own passphrase, separate from the backup set; see docs/PAYLOAD-EXPORT.md).
set -euo pipefail
SRC=$(cd "$(dirname "$0")" && pwd)
DEST=/usr/local/libexec/apiary-payload-store
[[ $EUID -eq 0 ]] || {
  echo "run as root" >&2; exit 1
}
[[ -s /etc/apiary-payload-store-v2.pass ]] || {
  echo "/etc/apiary-payload-store-v2.pass missing" >&2; exit 1
}
install -d -m 0755 "$DEST"
install -m 0755 "$SRC/payload-samples-store-sync.sh" "$DEST/"
install -m 0644 "$SRC/payload-samples-store.py" "$SRC/export-payload-samples.py" "$DEST/"
install -m 0644 "$SRC/../docs/PAYLOAD-EXPORT.md" "$DEST/"
install -m 0644 "$SRC/payload-samples-store.service" "$SRC/payload-samples-store.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now payload-samples-store.timer
systemctl restart payload-samples-store.timer # pick up a changed schedule on re-install
systemctl list-timers payload-samples-store.timer --no-pager | head -3
