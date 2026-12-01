#!/usr/bin/env bash
# Installed root:root 0755 at /opt/github-ci-runner-helpers/ by
# install-deploy-runner.sh and run via its NOPASSWD sudoers grant (#3312).
#
# Diagnostics' pipeline section needs backend-service's source-health. Since
# #4235 it asks with its own scoped token, BACKEND_DIAGNOSTICS_TOKEN, which
# the backend accepts for GET /api/v1/source-health and nothing else (no
# other route, no mutation, no actor, answer redacted as a viewer's) -- not
# the dashboard's BFF credential, which reaches every route. The token lives
# in the backend stack's .env (0600, not readable by github-deploy-runner);
# this helper reads it as root and returns only the source-health JSON, so
# the token never reaches the runner's environment, argv or logs. It takes
# no arguments on purpose, so the grant cannot aim the token at another host.
set -euo pipefail

# #3749: this used to go through dashboard-next's /bff passthrough on 19090.
# That frontend is gone, so the helper asks the backend itself: the token comes
# from the backend stack's own .env, and the request runs inside the backend
# container (it publishes no port), with the header on curl's stdin.
env_file=/var/dockge/stacks/honeypot-dashboard-backend/.env
container=hp-apiary-backend
# No fallback to DASHBOARD_SERVICE_TOKEN (#4235): a missing scoped token is a
# provisioning gap to fix, not a reason to borrow the BFF's credential.
token=$(sed -n 's/^BACKEND_DIAGNOSTICS_TOKEN=//p' "$env_file" 2>/dev/null | head -1)
if [ -z "$token" ]; then
  echo "no BACKEND_DIAGNOSTICS_TOKEN in $env_file (see docs/BACKEND-TRUST-BOUNDARY.md, #4235)" >&2
  exit 2
fi

# Header via curl's stdin config, not -H, so the token is not visible in
# the process list (host or container) while the request runs.
# The address is the container's own LISTEN_ADDR: since #4129 the backend
# binds only its honeynet address (172.16.6.200:8081), so 127.0.0.1 is
# refused (curl exit 7, #4235). A wildcard bind is asked on loopback.
printf 'header = "X-Service-Token: %s"\n' "$token" \
  | docker exec -i "$container" sh -c \
      'host=${LISTEN_ADDR%:*}; case "$host" in ""|0.0.0.0|"[::]") host=127.0.0.1 ;; esac; curl -fsS --max-time 15 -K - "http://$host:${LISTEN_ADDR##*:}/api/v1/source-health"'
