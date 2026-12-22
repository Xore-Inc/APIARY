#!/usr/bin/env bash
# install-analysis-host.sh — stand up the Ghidra analysis backend on this host.
#
# The containers are the swarm stack `ghidra` (swarm/stacks/ghidra, #4974),
# deployed by Arcane from the admin workstation:
#
#   ghidra       the headless Ghidra REST service (analysis/ghidra/service)
#   statictools  ssdeep/tlsh fuzzy hashing, lief, capa and floss (#138)
#   revdeck      Rev·Deck, the analyst chat the worker drives (#4078)
#   ollama-loopback  127.0.0.1:11434 -> the `llm` stack's Ollama (#3594)
#
# All four are reachable from this host only, on 127.0.0.1: the host port
# guard's loopback list drops every other path (home-swarm-host-guard.sh).
# Between them they hold captured malware and every string, fuzzy hash and
# structural fact extracted from it, and the triage prompts are that text --
# so the model has to be on this host, and the worker refuses to talk to one
# that is not (see endpoint_is_local in worker/ghidra-worker.py).
#
# This script installs the host-side worker and its units, and checks that
# the stack answers. It no longer builds or starts containers; the Compose
# file docker-compose.ghidra.yml is the legacy rollback.
#
# Idempotent: safe to re-run after a pull, a model change, or a reboot. An
# existing /etc/default/honeypot-ghidra is never overwritten.
#
# Usage:
#   sudo analysis/ghidra/install-analysis-host.sh          # check stack + worker
#   analysis/ghidra/install-analysis-host.sh --containers-only
#
# Options:
#   --containers-only  Only check that the ghidra stack answers, then stop.
#                      Needs docker but not root.
#   --host-files-only  The inverse of --containers-only: skip the stack check
#                      and only re-install the worker/systemd-unit half. Needs
#                      root. CI re-syncs ghidra-worker.py and siblings this way
#                      on a routine deploy (#1406).
#   --model NAME       Model to expect (default qwen3:14b, or GHIDRA_TRIAGE_MODEL
#                      from /etc/default/honeypot-ghidra if that file exists).
#                      Models live in the llm stack; nothing is pulled here.
#   --no-gpu, --skip-pull, --stack-dir PATH
#                      Accepted for old callers and ignored: they configured
#                      the Compose containers this script no longer starts.
#   -h, --help         This text.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
env_file=/etc/default/honeypot-ghidra
target=/opt/honeypot-ghidra
# Rev·Deck (#4078): the upstream commit the image is built from. The stack's
# image (analysis/ghidra/revdeck-proxyfix/Dockerfile) and the legacy Compose
# build pin the same commit; scripts/tests/test_3587_revdeck_image.py checks
# the Dockerfile against this line. Bump both together.
# shellcheck disable=SC2034 # read by the test and the docs, not by this script
REVDECK_REF="741520f4756f0e0758eba0faa0cd12a58220deca"

CONTAINERS_ONLY=0
HOST_FILES_ONLY=0
USE_GPU=auto
SKIP_PULL=0
MODEL=""
STACK_DIR_SET=""

while [ $# -gt 0 ]; do
  case "$1" in
    --containers-only)
      CONTAINERS_ONLY=1; shift
      ;;
    --host-files-only)
      HOST_FILES_ONLY=1; shift
      ;;
    --model)
      MODEL="${2:?--model needs a value}"; shift 2
      ;;
    --no-gpu)
      USE_GPU=no; shift
      ;;
    --skip-pull)
      SKIP_PULL=1; shift
      ;;
    --stack-dir)
      : "${2?--stack-dir needs a value}"
      STACK_DIR_SET=1; shift 2
      ;;
    # The header comment is the help text, printed up to the first line that
    # is not one - so editing the header cannot leave --help quoting code.
    -h | --help)
      awk 'NR>1 && !/^#/{exit} NR>1{sub(/^# ?/,""); print}' "$0"; exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2; exit 2
      ;;
  esac
done

say() { printf '\n== %s\n' "$*"; }
die() {
  echo "error: $*" >&2; exit 1
}

# The model name defaults to whatever the worker is already configured to use.
# A script that pulls qwen3:14b onto a host configured for something else leaves
# several GB on disk and triage still not working.
# Read it only if the file is there: under `set -e` with pipefail, sed's exit 2
# on a missing file kills the script inside the assignment, and 2>/dev/null
# hides even the reason. That is how this script first ran on a fresh host —
# silently, doing nothing, exiting 0 to its caller.
if [ -z "$MODEL" ] && [ -r "$env_file" ]; then
  MODEL="$(sed -n 's/^GHIDRA_TRIAGE_MODEL=//p' "$env_file" | tail -n1)"
  MODEL="${MODEL%\"}"
  MODEL="${MODEL#\"}" # tolerate a quoted value
fi
MODEL="${MODEL:-qwen3:14b}"

if [ "$HOST_FILES_ONLY" != 1 ]; then

  # ── Containers: the ghidra swarm stack (#4974) ──────────────────────────────
  # ghidra, statictools, revdeck and the Ollama relay on 127.0.0.1:11434 are
  # the swarm stack `ghidra` (swarm/stacks/ghidra), deployed by Arcane from the
  # admin workstation with `ops/swarm/stackctl.py deploy ghidra`. Images come
  # from GHCR by digest; the model is the `llm` stack's Ollama. This script no
  # longer builds or starts containers: docker-compose.ghidra.yml is the legacy
  # rollback (every service behind the `legacy` profile, see
  # swarm/stacks/ghidra/README.md). It checks that the stack answers on the
  # loopback ports the worker uses, and that the triage model is present.
  command -v docker >/dev/null 2>&1 || die "docker is required"
  command -v curl >/dev/null 2>&1 || die "curl is required (the readiness checks use it)"
  docker info >/dev/null 2>&1 ||
    die "cannot talk to the docker daemon (not running, or this user is not in the docker group)"
  if [ "$USE_GPU" != auto ] || [ "$SKIP_PULL" != 0 ] || [ -n "$STACK_DIR_SET" ]; then
    echo "note: --no-gpu, --skip-pull and --stack-dir no longer apply: the containers are the ghidra stack" >&2
  fi
  docker service inspect ghidra_ghidra >/dev/null 2>&1 ||
    die "the ghidra stack is not deployed; run ops/swarm/stackctl.py deploy ghidra from the admin workstation (swarm/stacks/ghidra/README.md)"

  say "waiting for the ghidra stack to answer on 127.0.0.1"
  wait_for() {
    local service="$1" url="$2" tries=120
    while [ "$tries" -gt 0 ]; do
      if curl -sf -m 3 "$url" >/dev/null 2>&1; then
        echo "  $service is up"
        return 0
      fi
      tries=$((tries - 1))
      sleep 5
    done
    docker service ls --filter label=com.docker.stack.namespace=ghidra >&2 || true
    die "$service did not answer at $url after 10 minutes"
  }
  wait_for ghidra http://127.0.0.1:9090/v1/health
  wait_for ollama http://127.0.0.1:11434/api/tags
  wait_for statictools http://127.0.0.1:9091/v1/health
  wait_for revdeck http://127.0.0.1:19500/healthz

  # The models live in the llm stack's volume (swarm/stacks/llm/README.md,
  # "Model volume"); its overlay has no egress, so nothing is pulled here.
  if curl -sf -m 10 http://127.0.0.1:11434/api/tags | grep -qF "\"name\":\"$MODEL\""; then
    echo "  model $MODEL is present"
  else
    echo "warning: model $MODEL is not in the llm stack's Ollama; add it per swarm/stacks/llm/README.md" >&2
  fi

  if [ "$CONTAINERS_ONLY" = 1 ]; then
    say "containers only - stopping here"
    echo "The worker half needs root:"
    echo "  sudo $0"
    exit 0
  fi

fi # HOST_FILES_ONLY

# ── Host-side worker ─────────────────────────────────────────────────────────
[ "$(id -u)" -eq 0 ] || die "installing the worker needs root; re-run with sudo, or pass --containers-only"

# #796: the worker's build_call_graph() shells out to `dot` (graphviz) to
# render the call graph SVG the dashboard's Ghidra detail page shows -- this
# step never existed anywhere in this script, so every install silently left
# the dashboard showing "no call graph was rendered" forever, with only the
# raw .dot file ever written. graphviz is a small, common package; installing
# it unconditionally here is cheaper than making it a flag.
say "installing graphviz (call-graph rendering)"
# Distro-aware since the homeserver moved to Rocky (#1609's rebuild): this was
# an unconditional apt-get, which is exit 127 on EL -- and under `set -e` that
# aborted this script *before* it installed the worker at all. The Ghidra
# containers then come up healthy while triage does nothing, which is #636's
# failure mode exactly: nothing errors, no analysis ever completes. Confirmed
# live on 2026-09-05, when install-homeserver.sh's ghidra-worker-install step
# failed with 127 on this line.
#
# Non-fatal: graphviz only affects call-graph SVG rendering (#796), and losing
# the whole worker install over a missing renderer is the trade that caused
# this bug.
if command -v apt-get >/dev/null 2>&1; then
  apt-get install -y graphviz || say "WARNING: graphviz install failed -- call graphs will not render"
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y graphviz || say "WARNING: graphviz install failed -- call graphs will not render"
else
  say "WARNING: no apt-get or dnf -- install graphviz by hand or call graphs will not render"
fi

# #3974: the Ghidra service answers nothing but its health check without a
# token. The worker leaves its queue intact until the file is there.
if [ ! -s /etc/apiary/ghidra-service-token ]; then
  echo "warning: /etc/apiary/ghidra-service-token is missing; create it per swarm/stacks/ghidra/README.md, \"Service tokens\"" >&2
fi

say "installing the worker into $target"
install -d -m 0755 -o root -g root "$target" "$target/worker" "$target/models" "$target/report"
install -m 0755 -o root -g root "$here/worker/ghidra-worker.py" "$target/worker/ghidra-worker.py"
# gpu_queue.py is vendored (not shared by import across containers/hosts --
# see its own module docstring) into both ghidra-worker.py's deployment
# target here and llm-worker's container image separately.
install -m 0755 -o root -g root "$here/worker/gpu_queue.py" "$target/worker/gpu_queue.py"
install -m 0755 -o root -g root "$here/worker/gpu-queue-drain.py" "$target/worker/gpu-queue-drain.py"
# #4173: Rev·Deck transcript and automatic next steps; ghidra-worker.py imports it as a sibling.
install -m 0644 -o root -g root "$here/worker/revdeck_followup.py" "$target/worker/revdeck_followup.py"
# #4245 phase 3: local-LLM YARA rule generation; gpu-queue-drain.py imports it as a sibling.
install -m 0644 -o root -g root "$here/worker/llm_rules.py" "$target/worker/llm_rules.py"
# #4146: the run report's summary and Sigma jobs (gpu-queue-drain.py imports
# report_llm.py); sigma_lint.py runs inside the apiary-sigma image.
install -m 0644 -o root -g root "$here/worker/report_llm.py" "$target/worker/report_llm.py"
install -m 0644 -o root -g root "$here/worker/static_stages.py" "$target/worker/static_stages.py"
install -m 0644 -o root -g root "$here/worker/sigma_lint.py" "$target/worker/sigma_lint.py"
install -m 0644 -o root -g root "$here/worker/sigma_events.py" "$target/worker/sigma_events.py"
# #4417: apiary/custom for Sigma. A rule that passes the gate is written to custom-sigma/ by
# sigma_lint.py inside the apiary-sigma image (uid 10941), so the directory is that user's.
# YARA (#4339): written by llm_rules.py from the drain unit (see its ReadWritePaths).
install -d -m 0755 -o root -g root /var/lib/apiary/rules/custom
install -d -m 0755 -o 10941 -g 10941 /var/lib/apiary/rules/custom-sigma
# #4338 part C: Rev·Deck profiles; ghidra-worker.py imports it as a sibling.
install -m 0644 -o root -g root "$here/worker/revdeck_profiles.py" "$target/worker/revdeck_profiles.py"
# ghidra-worker.py's generate_report() imports this as a local sibling
# (report_dir = .../worker/../report), never a pip dependency -- found
# missing entirely on a live host (#498): every analysis completed with
# report_pdf: null and "ModuleNotFoundError: No module named
# 'generate_report'" in the worker log, because this install step never
# copied the report/ directory at all.
install -m 0755 -o root -g root "$here/report/generate_report.py" "$target/report/generate_report.py"
install -m 0755 -o root -g root "$here/models/model-governance.py" "$target/models/model-governance.py"
install -m 0755 -o root -g root "$here/models/model-status-adapter.py" "$target/models/model-status-adapter.py"
# #3334: the host-side runner for the llm-worker prompt-injection corpus. It
# lives next to the governance tools because that is where the approved pin it
# checks against already lives.
install -m 0755 -o root -g root "$here/models/run-llm-injection-suite.sh" "$target/models/run-llm-injection-suite.sh"
install -m 0644 -o root -g root \
  "$here/models/approved-models.json" "$target/models/approved-models.json"
# honeypot-llm-injection-suite.path watches this copy next to the manifest, so
# the pin-change leg fires whichever of the two moved. The runner still refuses
# a digest that disagrees with the manifest; installing it here is what makes
# that disagreement visible without a manual poll.
install -m 0644 -o root -g root \
  "$here/../../llm-worker/docker-compose.synthetic-canary.yml" \
  "$target/models/llm-worker-synthetic-canary.yml"
install -m 0644 -o root -g root \
  "$here/models/session-schema.json" "$target/models/session-schema.json"
install -m 0644 -o root -g root \
  "$here/../../docs/analysis/ghidra/models/approval-record.md" "$target/models/approval-record.md"
install -m 0644 -o root -g root "$here/../../docs/analysis/ghidra/models/README.md" "$target/models/README.md"
# The unit files point Documentation= at this, and it is the only description
# of the result format an operator on the host can read.
install -m 0644 -o root -g root "$here/../../docs/analysis/ghidra/DASHBOARD_INTEGRATION_PLAN.md" "$target/DASHBOARD_INTEGRATION_PLAN.md"

if [ ! -e "$env_file" ]; then
  install -m 0644 -o root -g root "$here/worker/honeypot-ghidra.default.example" "$env_file"
  echo "  wrote $env_file from the example"
else
  echo "  kept the existing $env_file (compare against worker/honeypot-ghidra.default.example)"
fi

# 0700: the request spool is a list of hashes the dashboard wants analysed and
# the results are full string dumps of live malware. Same posture as the
# sandbox spools.
install -d -m 0700 -o root -g root \
  /var/lib/honeypot-ghidra/requests/pending /var/lib/honeypot-ghidra/results

# The dashboard backend (uid 65534, nobody) reads the results spool to see
# whether Ghidra is up (status.json) and to reconcile finished jobs. Without
# this grant every read fails: Ghidra shows "status is stale" and its results
# are skipped, so runs stay queued. Read and traverse only, for that uid; the
# default ACL covers results written later (the worker's UMask is 0077). The
# requests spool already carries the same grant.
setfacl -m u:65534:rx,mask::rx,d:u:65534:rx,d:mask::rx /var/lib/honeypot-ghidra/results
setfacl -m u:65534:r,mask::r /var/lib/honeypot-ghidra/results/status.json 2>/dev/null || true

# #4338 part C: payloads extracted from samples (nested images, archives),
# stored by SHA-256 with a <sha>.json parent link; never executed on the host.
# Same posture and read grant as the results spool.
install -d -m 0700 -o root -g root /var/lib/honeypot-ghidra/embedded
setfacl -m u:65534:rx,mask::rx,d:u:65534:rx,d:mask::rx /var/lib/honeypot-ghidra/embedded

# Standalone Rev·Deck spool (#78), same posture as above. Created
# unconditionally, same as the Ghidra one -- REVDECK_API_BASE (empty by
# default) is what actually gates whether a request submitted here can
# succeed, not whether this directory exists.
install -d -m 0700 -o root -g root \
  /var/lib/honeypot-revdeck/requests/pending /var/lib/honeypot-revdeck/results
# Same grant as the Ghidra results spool above (see the comment there).
setfacl -m u:65534:rx,mask::rx,d:u:65534:rx,d:mask::rx /var/lib/honeypot-revdeck/results

# #3334: injection-suite reports. Owner-only directory with owner-only files
# inside, same posture as the qualification reports the governance README asks
# operators to keep outside the repository. A report holds model verdicts and
# digests rather than captured data, but it is written by a unit that can reach
# the model, so it does not get looser than the spools beside it.
install -d -m 0700 -o root -g root /var/lib/honeypot-ghidra/injection-suite

for unit in honeypot-ghidra-worker.service honeypot-ghidra-worker.path \
  honeypot-statictools-worker.service honeypot-statictools-worker.path \
  honeypot-gpu-queue-drain.service honeypot-gpu-queue-drain.timer; do
  install -m 0644 -o root -g root "$here/worker/$unit" "/etc/systemd/system/$unit"
done
for unit in honeypot-model-drift.service honeypot-model-drift.timer honeypot-model-status-adapter.service; do
  install -m 0644 -o root -g root "$here/models/$unit" "/etc/systemd/system/$unit"
done
# #3334: the template unit plus its two triggers. Installed unconditionally,
# like the units above -- the runner fails on a missing APIARY_REPO_DIR rather
# than reporting a pass it never measured, so an operator who has not pointed
# it at a checkout finds out from the journal instead of a silent no-op.
install -m 0644 -o root -g root \
  "$here/models/honeypot-llm-injection-suite.service" \
  "/etc/systemd/system/honeypot-llm-injection-suite@.service"
for unit in honeypot-llm-injection-suite.timer honeypot-llm-injection-suite.path; do
  install -m 0644 -o root -g root "$here/models/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl reset-failed honeypot-ghidra-worker.service honeypot-gpu-queue-drain.service 2>/dev/null || true
systemctl enable --now honeypot-ghidra-worker.path
# #4459: a running path unit keeps its old watch after daemon-reload; restart it so a
# changed trigger (PathExistsGlob on the request spools) takes effect.
systemctl restart honeypot-ghidra-worker.path
# #4225: statictools-only requests have their own path unit.
systemctl enable --now honeypot-statictools-worker.path
systemctl enable --now honeypot-gpu-queue-drain.timer
systemctl enable --now honeypot-model-drift.timer
systemctl enable --now honeypot-llm-injection-suite.timer
systemctl enable --now honeypot-llm-injection-suite.path
systemctl enable --now honeypot-model-status-adapter.service
# The only long-running (Type=simple) unit installed here -- every other is a
# path/timer-triggered oneshot that naturally picks up a re-installed .py or
# .sh on its next invocation, with no running process to go stale.
# enable --now is a no-op on a re-run against an already-active unit, so a
# re-sync (#1406) that only overwrote the .py file would otherwise leave
# this one serving the old code from memory indefinitely.
systemctl restart honeypot-model-status-adapter.service

# ── Verify ───────────────────────────────────────────────────────────────────
# Against the running services, with the worker's own environment file, rather
# than trusting that the steps above added up. --selftest runs a real binary
# through /analyze and reports whether the model endpoint is reachable, local,
# and serving the configured model.
say "verifying"
set -a
# A host file, written above if it was absent, so there is nothing to follow.
# shellcheck source=/dev/null
. "$env_file"
set +a
python3 "$target/worker/ghidra-worker.py" --selftest || die "selftest failed - see above"
# Advisory by design: model unavailability or drift warns but must not stop
# deterministic Ghidra output, the session worker, or event ingestion.
python3 "$target/models/model-governance.py" check-runtime \
  --manifest "$target/models/approved-models.json" \
  --status-file /var/lib/honeypot-ghidra/model-status.json \
  --warn-only || true

say "done"
echo "The dashboard needs these in its .env to show the queue:"
echo "  GHIDRA_REQUEST_DIR=/ghidra-requests"
echo "  GHIDRA_RESULTS_DIR=/ghidra-results"
echo "Then bring up the mounted API in arcane/home/honeypot-dashboard/compose.yml,"
echo "which serves the queue to the dashboard (apiary-dashboard):"
echo "  docker compose up -d backend-service-mounted"
echo "(backend-service-mounted reuses apiary-backend:latest, which is built by"
echo "the sibling honeypot-dashboard-backend stack and never pushed to any registry.)"
systemctl --no-pager --plain is-active honeypot-ghidra-worker.path
