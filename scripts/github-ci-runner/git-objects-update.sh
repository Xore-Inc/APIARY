#!/usr/bin/env bash
# Keep a local copy of main's git objects for the runners of this host (#5184).
#
# Every job starts without a checkout (job-clean.sh), so it would download the
# whole tree again. job-started-hook.sh gives the empty work folder a copy of
# these objects, and actions/checkout then fetches only what is newer. Runs as
# its own account (ci-git-objects.timer); the runner accounts can only read it.
# The repository is public: no credentials.
set -euo pipefail

repo="${CI_GIT_OBJECTS_REPO:-https://github.com/Xore-Inc/APIARY}"
dir="${CI_GIT_OBJECTS_DIR:-/var/lib/github-runner-data/git-objects}"
export GIT_TERMINAL_PROMPT=0

umask 022
cd "$dir"
# A job copies under a shared lock, so it never sees half an update.
exec 9>>"$dir/lock"
flock -w 300 9

if [[ ! -f main.git/HEAD ]]; then
  rm -rf main.git.new
  git init -q --bare -b main main.git.new
  git -C main.git.new config gc.autoDetach false
  git -C main.git.new fetch -q --no-tags "$repo" +refs/heads/main:refs/heads/main
  mv main.git.new main.git
else
  git -C main.git fetch -q --no-tags "$repo" +refs/heads/main:refs/heads/main
fi
git -C main.git gc -q --auto
