#!/usr/bin/env bash
# Install the emulator VM on the sensor host (README.md). Re-run after a change,
# also for a new pin in image.txt: it restarts the VM only if something changed.
#
#   sudo ops/emulator-vm/install.sh
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "run as root" >&2
  exit 1
}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
systemd=/etc/systemd/system
changed=0

put() { # MODE SOURCE TARGET
  cmp -s "$2" "$3" || changed=1
  install -D -m "$1" "$2" "$3"
  restorecon "$3"
}

[[ -s $here/image.txt ]] || {
  echo "image.txt has no pin" >&2
  exit 1
}
put 0755 "$here/emulator-vm.py" /usr/local/libexec/apiary-emulator-vm
put 0644 "$here/image.txt" /etc/apiary/emulator-vm-image.txt
put 0644 "$here/apiary-emulator.tmpfiles.conf" /etc/tmpfiles.d/apiary-emulator.conf
for unit in "$here"/units/*; do
  put 0644 "$unit" "$systemd/$(basename "$unit")"
done
systemd-tmpfiles --create /etc/tmpfiles.d/apiary-emulator.conf
systemctl daemon-reload
systemctl enable apiary-emulator-vm.service apiary-emulator-relay.socket apiary-emulator-check.timer
if ((changed)); then
  systemctl restart apiary-emulator-vm.service
  systemctl restart apiary-emulator-relay.socket
  systemctl try-restart apiary-emulator-relay.service
fi
systemctl start apiary-emulator-vm.service apiary-emulator-relay.socket apiary-emulator-check.timer
systemctl start apiary-emulator-check.service
echo "the emulator VM runs and starts containers"
