#!/usr/bin/env bash
# Installed root:root 0755 at /opt/github-ci-runner-helpers/ by
# install-deploy-runner.sh and run via its NOPASSWD sudoers grant (#3312).
#
# Diagnostics' pipeline section needs backend-service's source-health. Since
# #4422 it asks with its own signed service identity: an Ed25519 key, root
# 0600 under /etc/apiary/service-identities (issue-service-identity.sh
# diagnostics), from which mint-service-assertion.sh signs one short-lived
# assertion for exactly GET /api/v1/source-health. The backend's allow-list
# for the diagnostics identity is that one read (no other route, no
# mutation, no actor, answer redacted as a viewer's), and a captured
# assertion is useless for any other request or a second time. The private
# key never leaves this host and never enters a container, an env file,
# argv or a log; the runner gets only the source-health JSON. Before #4422 it
# sent the unsigned scoped bearer BACKEND_DIAGNOSTICS_TOKEN (#4235), which
# the backend refuses under IDENTITY_MODE=enforce. It takes no arguments on
# purpose, so the grant cannot aim the identity at another host or route.
set -euo pipefail

container=hp-apiary-backend
minter=/opt/github-ci-runner-helpers/mint-service-assertion.sh
# #4424: addressed to this instance's own audience, so the assertion is no
# good at the other backend instance. Unset there: the generic audience.
aud=$(docker exec "$container" printenv IDENTITY_AUDIENCE 2>/dev/null || true)
aud=${aud:-apiary-backend}
assertion=$("$minter" diagnostics GET /api/v1/source-health --aud "$aud") || {
  echo "cannot mint the diagnostics service assertion (issue one: scripts/service-identity/issue-service-identity.sh diagnostics; see docs/BACKEND-TRUST-BOUNDARY.md, #4422)" >&2
  exit 2
}

# Header via curl's stdin config, not -H, so the assertion is not visible in
# the process list (host or container) while the request runs.
# The address is the container's own LISTEN_ADDR: since #4129 the backend
# binds only its honeynet address (172.16.6.200:8081), so 127.0.0.1 is
# refused (curl exit 7, #4235). A wildcard bind is asked on loopback.
printf 'header = "X-Service-Assertion: %s"\n' "$assertion" \
  | docker exec -i "$container" sh -c \
      'host=${LISTEN_ADDR%:*}; case "$host" in ""|0.0.0.0|"[::]") host=127.0.0.1 ;; esac; curl -fsS --max-time 15 -K - "http://$host:${LISTEN_ADDR##*:}/api/v1/source-health"'
