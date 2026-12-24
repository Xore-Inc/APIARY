#!/usr/bin/env bash
# Runner-side job-completed hook: clean up after the last step (job-clean.sh).
# Registered like job-started-hook.sh. It never changes the result of a job:
# the next job's started hook cleans again and refuses to start on a leftover.
set -uo pipefail

"$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/job-clean.sh" ||
  echo "::warning::job-completed hook: the work folder is not completely clean"
exit 0
