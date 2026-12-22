#!/usr/bin/env bash
# install-canary-benchmark.sh: the weekly canarytoken benchmark (APIARY#4522) as
# a user timer on the workstation that holds the dev credential pair
# (~/.config/apiary/dev-service-token and dev-actor-signing-key.pem, 0600) and
# an ssh alias for the homeserver. Copies the scripts and the cells file to
# ~/.local/libexec/apiary-canary-benchmark/ (a later edit of the checkout does
# not change what the timer runs until this is run again), installs the units
# and enables the timer. Needs `loginctl enable-linger` for the user so the
# timer runs while nobody is logged in.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dest="$HOME/.local/libexec/apiary-canary-benchmark"
units="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
for secret in dev-service-token dev-actor-signing-key.pem; do
  [[ -f $HOME/.config/apiary/$secret ]] || {
    echo "missing ~/.config/apiary/$secret (the dev credential pair, #3866)" >&2
    exit 1
  }
done
install -d -m 0755 "$dest" "$units"
install -m 0755 "$here/canary-benchmark.py" "$here/canary-benchmark-timer.sh" "$here/task-forward.py" "$dest/"
install -m 0644 "$here/canary-benchmark.cells" "$dest/"
install -m 0644 "$here/apiary-canary-benchmark.service" "$here/apiary-canary-benchmark.timer" "$units/"
systemctl --user daemon-reload
systemctl --user enable --now apiary-canary-benchmark.timer
systemctl --user list-timers apiary-canary-benchmark.timer --no-pager
