#!/usr/bin/env bash
# #4995: run a command again when it fails, with a growing pause in between.
#
# For steps whose failure is nearly always the network: registry logins, image
# pulls, tag copies. Do not wrap tests or builds of our own code in it -- a
# retry there hides a flaky check instead of reporting it.
#
# Usage: ci-retry.sh [--attempts N] [--delay SECONDS] -- COMMAND [ARG...]
#   --attempts  how often to try in total (default 4)
#   --delay     pause before the second try; doubles each time (default 5)
#
# Exit status: the command's own, from the last try. 2 on a usage error.
# The command must not read stdin: a second try would find it empty.
set -euo pipefail

attempts=4
delay=5
while [ "$#" -gt 0 ]; do
  case "$1" in
    --attempts)
      attempts="${2:?--attempts needs a number}"
      shift 2
      ;;
    --delay)
      delay="${2:?--delay needs a number}"
      shift 2
      ;;
    --)
      shift
      break
      ;;
    *)
      echo "ci-retry.sh: unknown argument $1 (put -- before the command)" >&2
      exit 2
      ;;
  esac
done
if [ "$#" -eq 0 ] || ! [[ "$attempts" =~ ^[1-9][0-9]*$ && "$delay" =~ ^[0-9]+$ ]]; then
  echo "usage: ci-retry.sh [--attempts N] [--delay SECONDS] -- COMMAND [ARG...]" >&2
  exit 2
fi

for ((try = 1; ; try++)); do
  status=0
  "$@" </dev/null || status=$?
  [ "$status" -ne 0 ] || exit 0
  if [ "$try" -ge "$attempts" ]; then
    echo "::error::$1 failed $attempts times (last exit status $status)" >&2
    exit "$status"
  fi
  echo "::warning::$1 failed with exit status $status (try $try of $attempts); again in ${delay}s" >&2
  sleep "$delay"
  delay=$((delay * 2))
done
