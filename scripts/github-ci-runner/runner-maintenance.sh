#!/usr/bin/env bash
# runner-maintenance.sh -- weekly hygiene for the self-hosted runner hosts (#4372).
#
# Installed root-owned in /opt/github-ci-runner-helpers/ and run by
# ci-runner-maintenance.timer (install-ci-runner.sh writes both units). It only
# ever removes things a runner re-creates on demand:
#
#   per runner (skipped while that runner has a job: a Runner.Worker process
#   owned by its user):
#     _diag/        runner and worker logs older than RUNNER_DIAG_DAYS (default 7)
#     _work/_update the runner's self-update staging copy (the next update
#                   downloads it again)
#     _work/_temp   job scratch files older than 2 days
#
#   docker (the daemon is shared with production stacks on the homeserver, so
#   this never runs `image prune -a`, `volume prune`, `container prune` or
#   `system prune`: an unused image can be the one a stopped stack starts from,
#   e.g. apiary-backend:latest with pull_policy: never):
#     builder cache older than 7 days beyond BUILDER_RESERVED_SPACE (default 60GB)
#     dangling images older than 7 days
#
#   the engine of each CI account (provision-rootless-docker.sh), which nothing
#   but that runner's jobs uses: images and builder cache older than 7 days
#
# The per-user toolchains and package caches (~/.rustup, ~/.cargo,
# _work/_tool) are the warm caches that make these runners fast; they are
# deliberately left alone. DRY_RUN=1 prints what would be removed.
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "runner-maintenance: run as root" >&2; exit 1
}

root=${RUNNERS_ROOT:-/var/lib/github-runners}
diag_days=${RUNNER_DIAG_DAYS:-7}
temp_days=${RUNNER_TEMP_DAYS:-2}
reserved=${BUILDER_RESERVED_SPACE:-60GB}
until_h=${DOCKER_PRUNE_UNTIL:-168h}
dry=${DRY_RUN:-0}

say() { echo "runner-maintenance: $*"; }
run() { if [[ $dry == 1 ]]; then say "would: $*"; else "$@"; fi; }

avail() { df -h --output=avail "$1" 2>/dev/null | tail -1 | tr -d ' '; }
say "free before: runners $(avail "$root"), docker $(avail "${DOCKER_ROOT:-/var/lib/docker}")"

shopt -s nullglob
for dir in "$root"/github-*runner*; do
  [[ -d $dir && ! -L $dir && -d $dir/_work ]] || continue
  user=$(stat -c %U "$dir")
  if pgrep -u "$user" -f 'Runner\.Worker' >/dev/null 2>&1; then
    say "$(basename "$dir") ($user) has a job running, skipped"
    continue
  fi
  if [[ -d $dir/_diag ]]; then
    n=$(find "$dir/_diag" -type f -mtime +"$diag_days" | wc -l)
    [[ $n -eq 0 ]] || {
      say "$(basename "$dir"): $n log file(s) older than ${diag_days}d"
      run find "$dir/_diag" -type f -mtime +"$diag_days" -delete
    }
  fi
  if [[ -d $dir/_work/_update ]]; then
    say "$(basename "$dir"): removing _work/_update"
    run rm -rf --one-file-system "$dir/_work/_update"
  fi
  if [[ -d $dir/_work/_temp ]]; then
    run find "$dir/_work/_temp" -mindepth 1 -mtime +"$temp_days" -delete 2>/dev/null || true
  fi
  socket=/run/user/$(id -u "$user")/docker.sock
  if [[ -S $socket ]]; then
    say "$(basename "$dir"): pruning its own engine"
    run runuser -u "$user" -- env DOCKER_HOST="unix://$socket" docker image prune -af --filter "until=$until_h" | tail -1
    run runuser -u "$user" -- env DOCKER_HOST="unix://$socket" docker builder prune -f --filter "until=$until_h" | tail -1
  fi
done

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  run docker builder prune -f --filter "until=$until_h" --reserved-space "$reserved" | tail -1
  run docker image prune -f --filter "until=$until_h" | tail -1
else
  say "docker not available, skipped"
fi

say "free after: runners $(avail "$root"), docker $(avail "${DOCKER_ROOT:-/var/lib/docker}")"
