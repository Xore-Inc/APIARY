#!/usr/bin/env bash
# Runner-side job-started hook for the self-hosted runners.
#
# ci-router.yml decides where a job runs, but a workflow file always comes from
# the revision that triggered it. This hook applies the same rule on the runner
# host, independent of the revision: it is installed root-owned and registered
# through the systemd unit (ACTIONS_RUNNER_HOOK_JOB_STARTED, see
# install-ci-runner.sh), and the runner executes it before any step of any job,
# checkout included. A non-zero exit ends the job there.
#
# Policy: a job runs here only when both the ref of the run and the workflow
# file it uses come from main or from a release tag (v*). Pull-request events
# never run here, from a fork or not. Anything that cannot be established
# (missing ref, unexpected repository) is refused.
set -euo pipefail

event="${GITHUB_EVENT_NAME:-}"
ref="${GITHUB_REF:-}"
workflow_ref="${GITHUB_WORKFLOW_REF:-}"

deny() {
  echo "::error::job-started hook: refusing '${event:-unknown}' job: $1" >&2
  exit 1
}

case "$event" in
  "") deny "the event is not known" ;;
  pull_request*) deny "pull requests run on GitHub-hosted runners" ;;
esac

case "$ref" in
  refs/heads/main | refs/tags/v*) ;;
  *) deny "the run is on '${ref:-no ref}'; only main and release tags run on this host (start it on main, or let the router pick a GitHub-hosted runner)" ;;
esac

# owner/repo/.github/workflows/<file>@<ref>
case "$workflow_ref" in
  *@refs/heads/main | *@refs/tags/v*) ;;
  *) deny "the workflow file is not the one of main or a release tag" ;;
esac

# Start on an empty work folder and without the previous job's settings.
"$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/job-clean.sh" ||
  deny "the work folder could not be emptied"

# Give the empty work folder main's git objects from the host's own copy
# (git-objects-update.sh), so that the checkout fetches only what is newer.
# Without a copy, or if anything here fails, the checkout downloads it all.
objects="${CI_GIT_OBJECTS_DIR:-/var/lib/github-runner-data/git-objects}"
workspace="${GITHUB_WORKSPACE:-}"
seed() {
  local sha
  flock -s -w 20 9 || return 1
  sha="$(cat "$objects/main.git/refs/heads/main" 2>/dev/null)" ||
    sha="$(sed -n 's# refs/heads/main$##p' "$objects/main.git/packed-refs")"
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || return 1
  git init -q -b main "$workspace" &&
    git -C "$workspace" remote add origin "https://github.com/$GITHUB_REPOSITORY" &&
    cp -r --reflink=auto --no-preserve=mode,ownership "$objects/main.git/objects/." "$workspace/.git/objects/" &&
    git -C "$workspace" update-ref refs/remotes/origin/main "$sha" &&
    git -C "$workspace" update-ref --no-deref HEAD "$sha"
}
if [[ "${GITHUB_REPOSITORY:-}" == Xore-Inc/APIARY && -r "$objects/lock" &&
  "$workspace" =~ /_work/[^/]+/[^/]+$ && -d "$workspace" ]]; then
  seed 9<"$objects/lock" || {
    echo "job-started hook: no local git objects, the checkout downloads them" >&2
    rm -rf "$workspace/.git"
  }
fi
