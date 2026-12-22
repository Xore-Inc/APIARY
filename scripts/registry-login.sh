#!/usr/bin/env bash
# #4995: `docker login` that survives a registry hiccup.
#
# One push to main logged in to two registries once per image, over 110 times,
# and a single TLS handshake timeout turned main red. docker/login-action has
# no retry, so the workflows log in through this script and log out again in
# an `if: always()` step (the self-hosted runners keep their home directory).
#
# Usage: registry-login.sh login REGISTRY    (REGISTRY: ghcr.io, docker.io)
#        registry-login.sh logout REGISTRY...
# Environment (login only):
#   REGISTRY_USER, REGISTRY_PASSWORD   the password goes to docker on stdin
#   REGISTRY_RETRY_DELAY               first pause in seconds (default 5)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mode="${1:-}"
[ "$#" -ge 2 ] || {
  echo "usage: registry-login.sh login REGISTRY | logout REGISTRY..." >&2
  exit 2
}
shift

case "$mode" in
  login)
    : "${REGISTRY_USER:?REGISTRY_USER is not set}"
    : "${REGISTRY_PASSWORD:?REGISTRY_PASSWORD is not set}"
    export REGISTRY="$1"
    # shellcheck disable=SC2016  # expanded by the inner shell, on every try
    "$here/ci-retry.sh" --delay "${REGISTRY_RETRY_DELAY:-5}" -- bash -c \
      'printf %s "$REGISTRY_PASSWORD" | docker login --username "$REGISTRY_USER" --password-stdin "$REGISTRY"'
    ;;
  logout)
    for registry in "$@"; do
      docker logout "$registry" || true
    done
    ;;
  *)
    echo "registry-login.sh: unknown mode $mode" >&2
    exit 2
    ;;
esac
