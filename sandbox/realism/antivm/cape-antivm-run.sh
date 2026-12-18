#!/usr/bin/env bash
# cape-antivm-run.sh: the anti-VM measurement of the CAPE guest (#4182).
#
# Submits pafish64.exe (build-pafish.sh) as an ordinary CAPE task (package exe),
# holding the host-wide KVM detonation lock like the CAPE worker does, waits for
# CAPE's report and takes pafish's traced checks from it: pafish.log never leaves
# the guest as a file, but CAPE's behaviour log keeps the buffers of the NtWriteFile
# calls that wrote it. pafish runs only inside the CAPE guest. The API token is
# read from the CAPE worker's root-only defaults file into a 0600 header file and
# never printed.
#
#   sudo cape-antivm-run.sh --pafish PATH --out OUT_DIR
set -euo pipefail
[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
pafish='' out=''
while (($#)); do
  case $1 in
    --pafish)
      pafish=${2:?}; shift
      ;;
    --out)
      out=${2:?}; shift
      ;;
    *)
      echo "unknown argument $1" >&2; exit 2
      ;;
  esac
  shift
done
[[ -f $pafish && -n $out ]] || {
  echo "--pafish FILE and --out DIR are required" >&2; exit 2
}
defaults=/etc/default/honeypot-cape
api=$(sed -n 's/^CAPE_API_BASE=//p' "$defaults" | tail -1 | tr -d '"')
api=${api:-http://127.0.0.1:8000}
storage=${CAPE_STORAGE:-/opt/CAPEv2/storage/analyses}
lock=$(sed -n 's/^CAPE_KVM_SHARED_LOCK=//p' "$defaults" | tail -1 | tr -d '"')
lock=${lock:-/run/lock/honeypot-kvm-detonation.lock}
install -d -m 0700 "$out"
auth=()
if grep -q '^CAPE_API_TOKEN=.' "$defaults"; then
  # header from a 0600 file, never on the command line
  hdr=$(mktemp)
  chmod 0600 "$hdr"
  trap 'rm -f -- "$hdr"' EXIT
  printf 'Authorization: Token %s\n' "$(sed -n 's/^CAPE_API_TOKEN=//p' "$defaults" | tail -1 | tr -d '"')" >"$hdr"
  auth=(-H "@$hdr")
fi

submit() { # file package -> prints task id
  curl -fsS "${auth[@]}" -F "file=@$1" -F "package=$2" -F "timeout=150" -F "options=" "$api/apiv2/tasks/create/file/" |
    jq -r '.data.task_ids[0] // .task_id // empty'
}

one() { # file package label
  local file=$1 package=$2 label=$3 id status=unknown deadline
  exec 9>"$lock"
  flock 9
  id=$(submit "$file" "$package")
  [[ $id =~ ^[0-9]+$ ]] || {
    echo "CAPE did not accept the $label task" >&2
    flock -u 9; return 1
  }
  echo "$id" >"$out/$label-task.txt"
  deadline=$((SECONDS + 1200))
  while ((SECONDS < deadline)); do
    status=$(curl -fsS "${auth[@]}" "$api/apiv2/tasks/status/$id/" | jq -r '.data // empty' || true)
    [[ $status == reported || $status == failed_analysis || $status == failed_processing ]] && break
    sleep 10
  done
  flock -u 9
  echo "$label task $id: $status"
  local report=$storage/$id/reports/report.json
  [[ -f $report ]] && cp -- "$report" "$out/$label-report.json"
}

# pafish as an ordinary task (package exe).
pstage=$(mktemp -d)
cp "$pafish" "$pstage/pafish64.exe"
one "$pstage/pafish64.exe" exe pafish
rm -rf -- "$pstage"
pid=$(cat "$out/pafish-task.txt" 2>/dev/null || true)
# pafish.log never leaves the guest as a file, but CAPE logs the buffers of its
# NtWriteFile calls: the traced lines it wrote are in the behaviour report.
if [[ -n $pid && -f $storage/$pid/reports/report.json ]]; then
  grep -a -o '\\r\\n\[pafish\] [^"\\]*' "$storage/$pid/reports/report.json" | sed 's/^\\r\\n//' | sort -u >"$out/pafish-log.txt" || true
  install -d -m 0700 "$out/pafish-shots"
  ls -1 "$storage/$pid/shots" 2>/dev/null | sort | tail -3 | while read -r f; do cp -- "$storage/$pid/shots/$f" "$out/pafish-shots/"; done
fi
echo "pafish traced: $(grep -c traced "$out/pafish-log.txt" 2>/dev/null || echo 0)"
grep traced "$out/pafish-log.txt" 2>/dev/null || true
