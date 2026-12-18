#!/usr/bin/env bash
# test_run_pending_egress_wait.sh (#4641) -- proves run_pending.sh leaves a
# real-network request unclaimed while the Linux route holds the egress
# gateway, detonates the other requests meanwhile, and claims the waiting one
# once the gateway is free. No hypervisor, no network: the orchestrator and
# netgw.py are stubbed.
set -euo pipefail

fail() {
  echo "FAIL: $*" >&2
  exit 1
}
pass() { echo "pass: $*"; }

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

export WINDOWS_SANDBOX_REQUEST_DIR="$work/requests"
export WINDOWS_SANDBOX_RESULTS_DIR="$work/results"
export WINDOWS_SANDBOX_SAMPLES_DIR="$work/samples"
export WINDOWS_SANDBOX_LOCK="$work/worker.lock"
export WINDOWS_SANDBOX_KVM_SHARED_LOCK=""
export WINDOWS_SANDBOX_EGRESS_POLL_SECS=0
export WINDOWS_SANDBOX_NETGW_PY="$work/netgw.py"
export WINDOWS_SANDBOX_ORCHESTRATOR="$work/fake-orchestrator.py"
export RUN_LOG="$work/runs.log"

install -d -m 0700 "$WINDOWS_SANDBOX_REQUEST_DIR" "$WINDOWS_SANDBOX_RESULTS_DIR" "$WINDOWS_SANDBOX_SAMPLES_DIR"

# netgw.py egress-holder windows: "linux" for the first three asks, then free.
cat >"$WINDOWS_SANDBOX_NETGW_PY" <<PY
import os, sys
counter = "$work/holder-calls"
n = int(open(counter).read()) if os.path.exists(counter) else 0
open(counter, "w").write(str(n + 1))
if sys.argv[1:] == ["egress-holder", "windows"] and n < 3:
    print("linux")
PY
cat >"$WINDOWS_SANDBOX_ORCHESTRATOR" <<'PY'
import json, os, sys
options = sys.argv[sys.argv.index("--run-options") + 1]
mode = json.load(open(options))["options"]["network_mode"]
open(os.environ["RUN_LOG"], "a").write(mode + "\n")
PY

sha_guarded=$(printf 'guarded-fixture' | sha256sum | cut -d' ' -f1)
sha_isolated=$(printf 'isolated-fixture' | sha256sum | cut -d' ' -f1)
for pair in "$sha_guarded guarded" "$sha_isolated isolated"; do
  read -r sha mode <<<"$pair"
  printf 'benign fixture' >"$WINDOWS_SANDBOX_SAMPLES_DIR/$sha"
  printf '{"version":1,"route":"windows-sandbox","options":{"network_mode":"%s"}}' "$mode" \
    >"$WINDOWS_SANDBOX_REQUEST_DIR/$sha.request"
done

out=$("$script_dir/run_pending.sh" 2>&1)

[[ $(paste -sd, "$RUN_LOG") == isolated,guarded ]] ||
  fail "expected the isolated request first, then the guarded one; ran: $(paste -sd, "$RUN_LOG")"
pass "the isolated request does not wait; the guarded one runs once the gateway is free"

[[ $(grep -c "leaving $sha_guarded unclaimed" <<<"$out") == 1 ]] ||
  fail "the wait is not announced exactly once: $out"
pass "the wait is announced once"

compgen -G "$WINDOWS_SANDBOX_REQUEST_DIR/*.request.failed" >/dev/null && fail "a request failed"
pass "no request failed"

echo "OK: a real-network request waits for the egress gateway instead of failing"
