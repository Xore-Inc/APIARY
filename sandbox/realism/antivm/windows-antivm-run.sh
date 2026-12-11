#!/usr/bin/env bash
# windows-antivm-run.sh: one anti-VM measurement of a Windows sandbox image (#4182).
#
# Runs windows-antivm-check.ps1 as an ordinary sample through the Windows route
# (run_sample.py, the same runner the queue uses: fresh CoW overlay, isolated
# network, the interaction module on), with pafish64.exe (build-pafish.sh) in
# the run's tools collection. Nothing here executes on the host; the tools run
# only inside the guest. The run's results go to OUT_DIR/results (not the
# export spool the dashboard imports), the guest's reports to OUT_DIR.
#
#   sudo windows-antivm-run.sh --image win11|win10|server2025 --pafish PATH --out OUT_DIR
#
# Output: OUT_DIR/{antivm-win.txt,pafish-stdout.txt,pafish-log.txt,pafish.json,
# interaction.log,run-dir.txt}. Holds the KVM detonation lock like the worker.
set -euo pipefail
[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
image='' pafish='' out='' duration=150
while (($#)); do
  case $1 in
    --image)
      image=${2:?}; shift
      ;;
    --pafish)
      pafish=${2:?}; shift
      ;;
    --out)
      out=${2:?}; shift
      ;;
    --duration)
      duration=${2:?}; shift
      ;;
    -h | --help)
      sed -n '2,16p' "$0"; exit 0
      ;;
    *)
      echo "unknown argument $1" >&2; exit 2
      ;;
  esac
  shift
done
[[ $image =~ ^(win11|win10|server2025)$ ]] || {
  echo "--image must be win11, win10 or server2025" >&2; exit 2
}
[[ -f $pafish && -n $out ]] || {
  echo "--pafish FILE and --out DIR are required" >&2; exit 2
}
runner=/usr/local/libexec/honeypot-sandbox/windows/orchestrate/run_sample.py
env_file=/etc/default/honeypot-windows-sandbox
tools_dir=${RUN_TOOLS_DIR:-/var/lib/apiary-uploads/tools}
work_root=$(sed -n 's/^WINDOWS_SANDBOX_WORK_DIR=//p' "$env_file" | tail -1)
work_root=${work_root:-/var/lib/honeypot-windows-sandbox/runs}

install -d -m 0700 "$out" "$out/results"
sha=$(sha256sum "$pafish" | cut -d' ' -f1)
if [[ ! -f $tools_dir/$sha ]]; then
  install -m 0444 -o root -g root "$pafish" "$tools_dir/$sha"
fi
stage=$(mktemp -d /var/tmp/antivm-stage.XXXXXX)
trap 'rm -rf -- "$stage"' EXIT
sample="$stage/Check-Workstation.ps1"
install -m 0444 "$here/windows-antivm-check.ps1" "$sample"
jq -n --arg image "$image" --argjson duration "$duration" --arg sha "$sha" \
  '{version: 1, route: "windows-sandbox",
    options: {guest_image: $image, duration_seconds: $duration, network_mode: "isolated", interactivity: "automated"},
    tools: [{sha256: $sha, name: "pafish64.exe"}]}' >"$stage/marker.json"
cp "$stage/marker.json" "$out/marker.json"
started=$(date +%s)
systemd-run --quiet --wait --pipe --collect -p EnvironmentFile=-"$env_file" -p UMask=0077 \
  flock /run/lock/honeypot-kvm-detonation.lock \
  python3 "$runner" --sample "$sample" --run-options "$stage/marker.json" --results-dir "$out/results" \
  >"$out/runner.log" 2>&1 || echo "runner exited non-zero (see runner.log)" >&2
run_dir=
for d in $(ls -1dt "$work_root"/windows-* 2>/dev/null | head -5); do
  [[ $(stat -c %Y "$d") -ge $started ]] || continue
  run_dir=$d; break
done
[[ -n $run_dir ]] || {
  echo "no run directory newer than the start" >&2; exit 1
}
echo "$run_dir" >"$out/run-dir.txt"
for f in antivm-win.txt pafish-stdout.txt pafish-log.txt; do
  src=$(find "$run_dir" -name "$f" -type f 2>/dev/null | head -1)
  [[ -n $src ]] && cp -- "$src" "$out/$f"
done
cp -- "$run_dir/interaction.log" "$out/" 2>/dev/null || true
args=()
[[ -f $out/pafish-stdout.txt ]] && args+=(--stdout "$out/pafish-stdout.txt")
[[ -f $out/pafish-log.txt ]] && args+=(--log "$out/pafish-log.txt")
((${#args[@]})) && python3 -I "$here/parse_pafish.py" parse "${args[@]}" --out "$out/pafish.json" || true
echo "== $image: pafish $(jq -r '"\(.traced_count)/\(.total)"' "$out/pafish.json" 2>/dev/null || echo n/a) traced," \
  "checks $(grep -m1 SUMMARY "$out/antivm-win.txt" 2>/dev/null || echo 'no antivm-win.txt')"
