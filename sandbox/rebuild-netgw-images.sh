#!/usr/bin/env bash
# rebuild-netgw-images.sh: rebuild honeypot-sandbox-inetsim and honeypot-sandbox-netgw on the
# host WITHOUT silently breaking the network modes (#4363).
#
# Why it exists. The gateway images are built on the host and tagged :local. Every per-mode
# proof binds the image IDs, so a plain `docker build -t ...:local` stales all of them at once
# and the run dialog offers no mode until the gates pass again; and when the rebuilt image
# misbehaves the first anyone hears of it is a gate that fails days later. On 2026-12-04 the
# base-image deploy rebuilt both images that way; the Windows fakenet gate then failed (the
# INetSim DNS patch left a zombie per query, the container's pids limit stopped the resolver
# after ~220 queries) and nothing had checked the image before it took the tag.
#
# What it does, in order, stopping at the first failure with :local untouched:
#   1. builds both images under candidate tags (nothing running uses them);
#   2. image-smoke.sh on the candidates (DNS burst beyond the pids limit, no zombies, Tor,
#      dnsmasq and mitmproxy start);
#   3. verify-netgw.py for every route and mode on the candidates, with the guest probe
#      (SBX_NETGW_IMAGE / SBX_INETSIM_IMAGE point netgw.py at them): windows fakenet, mitm, tor,
#      guarded in win11 and win10, linux and cape the same, ghosts guarded (bridge only, no guest
#      image exists); the proofs are written for the candidate image IDs;
#   4. only then tags the candidates :local (the old ones become :pre-<stamp>), restarts the
#      long-running INetSim gateways so the isolated modes run the new image, and runs the
#      isolated gates (verify-linux-isolation.sh --guest, verify-cape-isolation.py --guest,
#      verify-netgw.py windows isolated --guest);
#   5. checks the readiness report offers every mode that was ready before.
# Any failure after step 3 puts the old tags and proofs back.
#
# Holds the KVM detonation lock and the Linux worker lock for the whole run (guests are started and
# the egress bridge is shared), so run it when no detonation is queued, from a root shell. Evidence: <dir>/<route>-<guest>-<mode>/isolation-probe.txt
# and <dir>/matrix.tsv.
#
#   sudo sandbox/install-netgw.sh --files-only     # the gate and the tool it drives, first
#   sudo sandbox/rebuild-netgw-images.sh [--evidence DIR] [--windows-guests "win11 win10"] [--linux-guests "default debian-arm64"]
#                                        [--routes "windows linux cape ghosts"] [--no-promote | --no-build]
#
# --no-promote runs steps 1-3, then restores the proofs and drops the candidates (a dry run
# of the whole gate that changes nothing durable).
# --no-build proves the images that are :local now (no candidate, no retag): steps 2, 3 and the
# isolated gates for the routes given, writing their proofs. Use it to re-prove routes in
# stages after a rebuild, or after any host change (the docs' "re-verify" list); a failure
# leaves the images as they are and restores the proofs.
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root (a root login shell: sudo -i)" >&2; exit 1
}
# #4597: from a confined context (a systemd-run transient unit, a service) SELinux denies
# docker's nnp_transition and bash's sys_admin, and every gateway probe reads "blocked": the
# verdicts would be the policy's, not the ruleset's. Refuse instead of producing them.
if [[ -r /sys/fs/selinux/enforce && $(cat /sys/fs/selinux/enforce) == 1 ]]; then
  context=$(tr -d '\0' </proc/self/attr/current)
  [[ $context == *:unconfined_t:* ]] || {
    echo "SELinux is enforcing and this runs as $context, not unconfined_t; the probes would be denied by policy and read as blocked. Run it from a root login shell (sudo -i), not systemd-run or a service." >&2
    exit 1
  }
fi
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
libexec=/usr/local/libexec/honeypot-sandbox
lock=${KVM_DETONATION_LOCK:-/run/lock/honeypot-kvm-detonation.lock}
# The Linux sandbox worker does not take the KVM lock (worker.sh only its own); a Linux run during a
# gate puts its traffic on the shared egress bridge and fails the gate. Holding the worker lock makes
# the Linux worker stand down (flock -n) for the duration.
worker_lock=${LINUX_WORKER_LOCK:-/run/lock/honeypot-sandbox-worker.lock}
stamp=$(date -u +%Y%m%dT%H%M%SZ)
evidence=/var/lib/apiary-winsbx-build/netgw-rebuild-$stamp
windows_guests="win11 win10"
# #4182: the Linux route's guests that are proven per mode (the Android guest is added below
# when its AVD and probe APK exist; its isolated mode is proven by verify-linux-isolation.sh).
linux_guests="default"
[[ -r /var/lib/honeypot-sandbox/base/debian-arm64.qcow2 ]] && linux_guests+=" debian-arm64"
# The Android guest: proven per mode with the benign proof APK as its probe (verify-netgw.py), once the
# AVD is built and the APK is installed. (Its isolated gate below always runs when the AVD exists.)
[[ -e /var/lib/honeypot-sandbox/android/golden/android14.avd/SHA256SUMS && ! -e /var/lib/honeypot-sandbox/android/UNAVAILABLE &&
  -r ${NETGW_ANDROID_PROBE_APK:-/var/lib/honeypot-sandbox/proof/apiary-test.apk} ]] && linux_guests+=" android14"
routes="windows linux cape ghosts"
promote=1
build=1
locked=0
while (($#)); do
  case $1 in
    --evidence)
      evidence=${2:?}; shift
      ;;
    --windows-guests)
      windows_guests=${2:?}; shift
      ;;
    --linux-guests)
      linux_guests=${2:?}; shift
      ;;
    --routes)
      routes=${2:?}; shift
      ;;
    --no-promote) promote=0 ;;
    --no-build)
      build=0
      promote=0
      ;;
    --locked) locked=1 ;;
    -h | --help)
      sed -n '2,41p' "$0"; exit 0
      ;;
    *)
      echo "rebuild-netgw-images: unknown argument $1" >&2; exit 2
      ;;
  esac
  shift
done

if [[ $locked = 0 ]]; then
  args=(--locked --evidence "$evidence" --windows-guests "$windows_guests" --linux-guests "$linux_guests" --routes "$routes")
  [[ $build = 0 ]] && args+=(--no-build)
  [[ $promote = 1 || $build = 0 ]] || args+=(--no-promote)
  exec flock "$lock" flock "$worker_lock" "$0" "${args[@]}"
fi

grep -q SBX_NETGW_IMAGE "$libexec/netgw.py" || {
  echo "the installed netgw.py predates the image override: run sandbox/install-netgw.sh --files-only first" >&2; exit 1
}
mkdir -p "$evidence"
chmod 0700 "$evidence"
proofs=/var/lib/honeypot-sandbox/netgw/proofs
log() { echo "$(date -u +%H:%M:%SZ) $*" | tee -a "$evidence/rebuild.log"; }

if [[ $build = 1 ]]; then
  inetsim_cand=honeypot-sandbox-inetsim:cand-$stamp
  netgw_cand=honeypot-sandbox-netgw:cand-$stamp
else
  inetsim_cand=honeypot-sandbox-inetsim:local
  netgw_cand=honeypot-sandbox-netgw:local
fi
declare -a failed=()
promoted=0

restore_proofs() {
  rm -rf "$proofs"
  cp -a "$evidence/proofs-before" "$proofs"
}
drop_candidates() {
  [[ $build = 1 ]] || return 0 # --no-build: the candidates ARE :local
  docker rmi "$inetsim_cand" "$netgw_cand" >/dev/null 2>&1 || true
}
rollback() {
  log "ROLLBACK: $*"
  if [[ $promoted = 1 ]]; then
    for img in inetsim netgw; do
      docker image inspect "honeypot-sandbox-$img:pre-$stamp" >/dev/null 2>&1 && docker tag "honeypot-sandbox-$img:pre-$stamp" "honeypot-sandbox-$img:local"
    done
    for unit in honeypot-windows-gateway.service honeypot-cape-inetsim.service; do
      if systemctl is-active --quiet "$unit"; then systemctl restart "$unit" || true; fi
    done
  fi
  restore_proofs
  drop_candidates
  log "old tags and proofs restored; :local unchanged"
  exit 1
}

cp -a "$proofs" "$evidence/proofs-before"
# #4394: the own-address deny set may predate the WireGuard tunnels (the guard loads at boot);
# reload it before anything is checked. A reload that fails stops the gate, nothing changed.
python3 -I "$libexec/netgw.py" guard refresh >"$evidence/guard-refresh.txt" 2>&1 || {
  cat "$evidence/guard-refresh.txt"
  echo "the own-address deny set could not be reloaded; gate not started" >&2; exit 1
}
python3 -I "$libexec/netgw.py" readiness >"$evidence/readiness-before.json" 2>&1 || true
log "starting: candidates $inetsim_cand $netgw_cand, evidence $evidence"

if [[ $build = 1 ]]; then
  docker build -q -t "$inetsim_cand" "$here/windows/gateway/inetsim" >"$evidence/build-inetsim.txt" 2>&1 || {
    cat "$evidence/build-inetsim.txt"
    drop_candidates; exit 1
  }
  docker build -q -t "$netgw_cand" "$here/netgw" >"$evidence/build-netgw.txt" 2>&1 || {
    cat "$evidence/build-netgw.txt"
    drop_candidates; exit 1
  }
fi
log "images under test: $(docker image inspect -f '{{.Id}}' "$inetsim_cand") and $(docker image inspect -f '{{.Id}}' "$netgw_cand")"

if ! "$here/netgw/image-smoke.sh" --inetsim "$inetsim_cand" --netgw "$netgw_cand" >"$evidence/image-smoke.txt" 2>&1; then
  cat "$evidence/image-smoke.txt"
  drop_candidates
  log "image-smoke FAILED; :local untouched"
  exit 1
fi
log "image-smoke passed"

export SBX_INETSIM_IMAGE=$inetsim_cand SBX_NETGW_IMAGE=$netgw_cand
: >"$evidence/matrix.tsv"
printf 'route\tguest\tmode\tresult\n' >>"$evidence/matrix.tsv"

gate() { # route guest mode [verify-netgw args...]
  local route=$1 guest=$2 mode=$3
  shift 3
  local dir="$evidence/$route-$guest-$mode" result
  mkdir -p "$dir"
  log "gate $route/$guest/$mode"
  python3 "$here/netgw/verify-netgw.py" "$route" "$mode" --guest --evidence "$dir" "$@" >"$dir/stdout.txt" 2>&1 || true
  result=$(grep -E '^RESULT: ' "$dir/isolation-probe.txt" 2>/dev/null | tail -1 || true)
  [[ -n $result ]] || result="RESULT: FAIL (no report)"
  printf '%s\t%s\t%s\t%s\n' "$route" "$guest" "$mode" "$result" >>"$evidence/matrix.tsv"
  if [[ $result != "RESULT: PASS"* ]]; then
    failed+=("$route/$guest/$mode")
    return 1
  fi
}

for route in $routes; do
  case $route in
    windows)
      for mode in fakenet mitm tor guarded; do
        first=1
        for guest in $windows_guests; do
          # The proof is per route and mode; the first guest writes it, the others only prove the guest.
          if [[ $first = 1 ]]; then gate windows "$guest" "$mode" --guest-image "$guest" || break 2; else gate windows "$guest" "$mode" --guest-image "$guest" --no-proof || break 2; fi
          first=0
        done
      done
      ;;
    linux)
      for mode in fakenet mitm tor guarded; do
        first=1
        for guest in $linux_guests; do
          # #4182: as on windows, the first guest writes the proof, the others prove themselves.
          extra=(--guest-image "$guest")
          [[ $first = 1 ]] || extra+=(--no-proof)
          [[ $mode = guarded && $first = 1 ]] && extra+=(--kill-test --cap-test)
          gate linux "$guest" "$mode" "${extra[@]}" || break 2
          first=0
        done
      done
      ;;
    cape)
      for mode in fakenet mitm tor guarded; do gate cape - "$mode" || break; done
      ;;
    ghosts)
      # No GHOSTS guest image exists (no consumer yet): the bridge, the gateway and the host guard are proven (Part A).
      mkdir -p "$evidence/ghosts--guarded"
      python3 "$here/netgw/verify-netgw.py" ghosts guarded --evidence "$evidence/ghosts--guarded" >"$evidence/ghosts--guarded/stdout.txt" 2>&1 || true
      result=$(grep -E '^RESULT: ' "$evidence/ghosts--guarded/isolation-probe.txt" 2>/dev/null | tail -1 || true)
      printf 'ghosts\t-\tguarded (bridge only)\t%s\n' "${result:-RESULT: FAIL (no report)}" >>"$evidence/matrix.tsv"
      [[ $result == "RESULT: PASS"* ]] || failed+=("ghosts/-/guarded")
      ;;
    *)
      echo "unknown route $route" >&2; exit 2
      ;;
  esac
done
unset SBX_INETSIM_IMAGE SBX_NETGW_IMAGE

if ((${#failed[@]})); then
  cat "$evidence/matrix.tsv"
  rollback "mode gates failed on the candidates: ${failed[*]}"
fi
log "every mode gate passed on the candidates"

if [[ $build = 0 ]]; then
  log "--no-build: the proofs of the routes above stay (they bind the :local image IDs)"
elif [[ $promote = 0 ]]; then
  cat "$evidence/matrix.tsv"
  restore_proofs
  drop_candidates
  log "done (--no-promote): proofs restored, candidates removed, :local unchanged"
  exit 0
fi

if [[ $build = 1 ]]; then
  for img in inetsim netgw; do
    docker image inspect "honeypot-sandbox-$img:local" >/dev/null 2>&1 && docker tag "honeypot-sandbox-$img:local" "honeypot-sandbox-$img:pre-$stamp"
  done
  docker tag "$inetsim_cand" honeypot-sandbox-inetsim:local
  docker tag "$netgw_cand" honeypot-sandbox-netgw:local
  promoted=1
  drop_candidates
  log "promoted: candidates are :local now (previous images tagged :pre-$stamp)"
fi

# The long-running INetSim of the isolated modes is created from :local; recreate it.
for unit in honeypot-windows-gateway.service honeypot-cape-inetsim.service; do
  if systemctl is-active --quiet "$unit"; then systemctl restart "$unit" || rollback "$unit did not restart"; fi
done

iso_fail=()
for route in $routes; do
  case $route in
    windows)
      first=1
      for guest in $windows_guests; do
        dir="$evidence/windows-$guest-isolated"
        mkdir -p "$dir"
        log "gate windows/$guest/isolated"
        python3 "$here/netgw/verify-netgw.py" windows isolated --guest --guest-image "$guest" --evidence "$dir" >"$dir/stdout.txt" 2>&1 || true
        result=$(grep -E '^RESULT: ' "$dir/isolation-probe.txt" 2>/dev/null | tail -1 || true)
        printf 'windows\t%s\tisolated\t%s\n' "$guest" "${result:-RESULT: FAIL (no report)}" >>"$evidence/matrix.tsv"
        [[ $result == "RESULT: PASS"* ]] || iso_fail+=("windows/$guest/isolated")
      done
      ;;
    linux)
      # #4182: every Linux guest image, the Android guest included (isolated is its only mode).
      iso_guests=$linux_guests
      [[ $iso_guests == *android14* || ! -e /var/lib/honeypot-sandbox/android/golden/android14.avd/SHA256SUMS || -e /var/lib/honeypot-sandbox/android/UNAVAILABLE ]] || iso_guests+=" android14"
      for guest in $iso_guests; do
        dir="$evidence/linux-$guest-isolated"
        mkdir -p "$dir"
        log "gate linux/$guest/isolated"
        gi=()
        [[ $guest = default ]] || gi=(--guest-image "$guest")
        if bash "$here/verify-linux-isolation.sh" --guest "${gi[@]}" --evidence "$dir" >"$dir/stdout.txt" 2>&1; then r="RESULT: PASS (verify-linux-isolation.sh --guest ${gi[*]})"; else
          r="RESULT: FAIL (verify-linux-isolation.sh --guest ${gi[*]})"
          iso_fail+=("linux/$guest/isolated")
        fi
        printf 'linux\t%s\tisolated\t%s\n' "$guest" "$r" >>"$evidence/matrix.tsv"
      done
      ;;
    cape)
      dir="$evidence/cape--isolated"
      mkdir -p "$dir"
      log "gate cape/isolated"
      if python3 "$here/cape/verify-cape-isolation.py" --guest --evidence "$dir" >"$dir/stdout.txt" 2>&1; then r="RESULT: PASS (verify-cape-isolation.py --guest)"; else
        r="RESULT: FAIL (verify-cape-isolation.py --guest)"
        iso_fail+=("cape/-/isolated")
      fi
      printf 'cape\t-\tisolated\t%s\n' "$r" >>"$evidence/matrix.tsv"
      ;;
  esac
done
cat "$evidence/matrix.tsv"
((${#iso_fail[@]} == 0)) || rollback "isolated gates failed on the promoted images: ${iso_fail[*]}"

python3 -I "$libexec/netgw.py" readiness >"$evidence/readiness-after.json" 2>&1 || true
# What the dashboard would offer now: every proven mode of every proven route must be ready.
if ! python3 - "$evidence/readiness-after.json" "$routes" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
want = {"windows": "windows-sandbox", "linux": "linux-sandbox", "cape": "cape"}
bad = []
for route in sys.argv[2].split():
    name = want.get(route)
    if not name:
        continue
    for mode in ("isolated", "fakenet", "mitm", "tor", "guarded"):
        state = data.get("routes", {}).get(name, {}).get(mode, {})
        if not state.get("ready"):
            bad.append(f"{name}/{mode}: {state.get('reason') or 'no report'}")
print("\n".join(bad))
sys.exit(1 if bad else 0)
PY
then
  rollback "the readiness report does not offer every proven mode (see $evidence/readiness-after.json)"
fi
log "done: promoted, every route and mode proven and offered; readiness in $evidence/readiness-after.json"
