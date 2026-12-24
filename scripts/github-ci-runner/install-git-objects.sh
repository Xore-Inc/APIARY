#!/usr/bin/env bash
# Install the local copy of main's git objects on a runner host (#5184), as root:
# an account of its own, the updater, its timer, and the first copy.
set -euo pipefail
[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2
  exit 1
}
here="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
account=ci-git-objects
id "$account" >/dev/null 2>&1 ||
  useradd --system --no-create-home --home-dir /var/lib/github-runner-data/git-objects --shell /usr/sbin/nologin "$account"
install -d -m 0755 /var/lib/github-runner-data
install -d -m 0755 -o "$account" -g "$account" /var/lib/github-runner-data/git-objects
install -d -m 0755 -o root -g root /opt/github-ci-runner-helpers
install -m 0755 -o root -g root "$here/git-objects-update.sh" /opt/github-ci-runner-helpers/git-objects-update.sh
install -m 0644 -o root -g root "$here/ci-git-objects.service" "$here/ci-git-objects.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now ci-git-objects.timer
systemctl start ci-git-objects.service
git --git-dir=/var/lib/github-runner-data/git-objects/main.git log -1 --format='local git objects at %h %s' refs/heads/main
