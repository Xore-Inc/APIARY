#!/usr/bin/env bash
# Leave a runner account as clean as the job found it (#5184).
#
# Installed root-owned next to the job hooks and called by both of them:
# job-started-hook.sh before the first step, job-completed-hook.sh after the
# last one. Runs as the runner account.
#
# Removed: the checkout (with its .git) and everything beside it, tool settings
# and logins in the home directory, commands installed for the user, the
# account's files in /tmp, and the containers, networks and volumes of the account's own engine.
#
# Kept, because they make the builds fast and are keyed by what they hold:
# downloaded toolchains (_work/_tool, .rustup, .cargo/bin, uv's Pythons),
# package and build caches (.cargo/registry, go, .cache; the Rust target
# directory is per ref and toolchain), /var/buildx-cache/<runner>, and the
# engine's images. Only runs on main and release tags start here, so all of
# them are written by the same trust level that reads them.
#
# Exit status 1 means that the work folder is not empty; the job must not start.
# Leftovers elsewhere, such as another account's file in the shared /tmp, are
# reported and do not stop a job.
set -uo pipefail

[[ -n "${HOME:-}" && "$HOME" == /* && ${EUID} -ne 0 ]] || {
  echo "job-clean: no home directory, or running as root" >&2
  exit 1
}

# Containers write files as ids of the account's subordinate range; only a
# user namespace with that range can remove them.
remove() {
  rm -rf -- "$@" 2>/dev/null && return 0
  unshare --map-root-user --map-auto rm -rf -- "$@" 2>/dev/null && return 0
  printf 'job-clean: not removed: %s\n' "$@" >&2
  return 1
}

rc=0   # the work folder: a leftover there stops the job
rest=0 # everything else: a leftover is only reported

# <runner>/_work/<repo>/<repo>: empty <repo>, keep the workspace directory
# itself, which the runner has already created for the job.
workspace="${GITHUB_WORKSPACE:-}"
if [[ "$workspace" =~ /_work/([^/]+)/([^/]+)$ && -d "$workspace" ]]; then
  parent="$(dirname "$workspace")"
  while IFS= read -r -d '' entry; do
    remove "$entry" || rc=1
  done < <(find "$parent" -mindepth 1 -maxdepth 1 ! -path "$workspace" -print0)
  while IFS= read -r -d '' entry; do
    remove "$entry" || rc=1
  done < <(find "$workspace" -mindepth 1 -maxdepth 1 -print0)
fi

for entry in \
  .bash_profile .bash_login .bash_logout .bashrc .profile .zshenv \
  .docker .gitconfig .netrc .npmrc .pypirc .ssh .gnupg \
  .config/git .config/go .config/pip .config/uv .config/containers .config/systemd .config/environment.d \
  .cargo/config .cargo/config.toml .cargo/credentials.toml \
  .local/bin .local/lib .local/share/systemd; do
  if [[ -e "$HOME/$entry" || -L "$HOME/$entry" ]]; then
    remove "$HOME/$entry" || rest=1
  fi
done

# An account runs one job at a time, so its files here are from an earlier one.
# .dotnet and the named pipes and sockets belong to the runner service itself.
# Only the installed copy looks at the host's directories.
temp_dirs=()
case "$0" in
  /opt/github-ci-runner-helpers/*) temp_dirs=(/tmp /var/tmp /dev/shm) ;;
  *) [[ -z "${JOB_CLEAN_TEMP_DIR:-}" ]] || temp_dirs=("$JOB_CLEAN_TEMP_DIR") ;;
esac
if ((${#temp_dirs[@]})); then
  while IFS= read -r -d '' entry; do
    remove "$entry" || rest=1
  done < <(find "${temp_dirs[@]}" -mindepth 1 -maxdepth 1 -user "$(id -u)" \
    \( -type f -o -type d -o -type l \) ! -name .dotnet -print0 2>/dev/null)
fi

# A gpg-agent of an earlier job; it ends when its socket is gone.
agents="/run/user/$(id -u)/gnupg"
if [[ "$0" == /opt/github-ci-runner-helpers/* && -e "$agents" ]]; then
  remove "$agents" || rest=1
fi

# Only ever the engine that belongs to this account, never the host's.
socket="/run/user/$(id -u)/docker.sock"
if [[ "${DOCKER_HOST:-}" == "unix://$socket" && -S "$socket" ]]; then
  mapfile -t containers < <(timeout 30 docker ps -aq 2>/dev/null)
  if ((${#containers[@]})); then
    timeout 60 docker rm -fv "${containers[@]}" >/dev/null || rest=1
  fi
  timeout 60 docker network prune -f >/dev/null || rest=1
  timeout 60 docker volume prune -af >/dev/null || rest=1
fi

((rest == 0)) || echo "job-clean: leftovers outside the work folder stay, see above" >&2
((rc == 0)) || echo "job-clean: the work folder could not be emptied" >&2
exit "$rc"
