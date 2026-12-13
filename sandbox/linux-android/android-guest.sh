#!/usr/bin/env bash
# android-guest.sh: the Android 14 guest of the Linux sandbox route (#4182).
#
# The guest is Google's AOSP Android 14 emulator image (system-images;android-34;
# default;x86_64, userdebug) run by the official Android emulator with KVM,
# headless (-no-window, software rendering in the guest). Both come from
# fetch-android-sdk.py, checked against Google's SDK repository manifest.
#
#   android-guest.sh build [--seed 4194]
#       First boot of a fresh AVD with no network at all (a network namespace
#       holding only loopback and a dummy interface), the persona applied over
#       adb (owner and device name, contacts, SMS, call log, calendar, Wi-Fi
#       networks, screenshots and downloads with their dates), clean shutdown,
#       then the AVD's disks sealed as the golden image: golden/android14.avd,
#       root-owned 0444 with SHA256SUMS, android14.persona.json, provenance.
#
#   android-guest.sh run --job JOB --mac MAC --sample APK --result DIR
#                        [--duration S] [--interactivity default|automated|off]
#                        [--run-id RUN] [--expires-at RFC3339]
#       One detonation (run-linux-sample.sh calls it): a reflink copy of the
#       golden AVD, the emulator inside a network namespace whose only way out is
#       a veth port on virbr-hpsbx with the guest's address (198.18.0.2, gateway
#       and DNS 198.18.0.1: the route's INetSim or netgw gateway, the same
#       isolation tables, capture and IDS as the other Linux guests). The
#       emulator runs as the unprivileged apiary-android user with
#       no_new_privs, so nothing in the namespace can put a frame on the bridge
#       other than the emulator's own user-mode network stack. The APK is
#       installed (runtime permissions granted, like a user tapping Allow),
#       launched, driven by monkey unless interactivity is off, watched (process
#       lists, logcat, screenshots, the app's files), and the copy is deleted.
#       #4568: the run is recorded for its replay like the other guests: the
#       screen (adb screencap, one frame a second, live/recorder.py) into
#       screen.webm, the emulator's CPU and memory into stats.jsonl, the
#       install, launch and monkey steps into actions.jsonl, the process lists
#       with their times (android/ps-times.tsv) and logcat in UTC with the year.
#
# Prints RESULT lines; writes the Linux runner's result files (stdout.txt,
# processes-*.txt, sockets-*.txt, exit-status.txt, ...) plus android/.
set -euo pipefail
[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
sandbox_dir=${SANDBOX_DIR:-$(cd -- "$here/.." && pwd)}
A=${SANDBOX_ANDROID_DIR:-/var/lib/honeypot-sandbox/android}
sdk=$A/sdk
golden=$A/golden/android14.avd
user=apiary-android
bridge=virbr-hpsbx
cmd=${1:-}
shift || true

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

ns_up() { # ns [mac]: a namespace with loopback, a dummy IPv6 address and, with a MAC, the bridge port
  local ns=$1 mac=${2:-} short=${1#hpand-}
  ip netns del "$ns" 2>/dev/null || true
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  # The emulator resolves "::1" with AI_ADDRCONFIG, which needs a non-loopback IPv6 address.
  ip -n "$ns" link add dummy0 type dummy
  ip -n "$ns" addr add fd00:a:b::1/64 dev dummy0 nodad
  ip -n "$ns" link set dummy0 up
  install -d -m 0755 "/etc/netns/$ns"
  if [[ -n $mac ]]; then
    ip link add "hpv$short" type veth peer name eth0 netns "$ns"
    ip -n "$ns" link set eth0 address "$mac"
    ip netns exec "$ns" sysctl -q -w net.ipv6.conf.eth0.disable_ipv6=1
    sysctl -q -w "net.ipv6.conf.hpv$short.disable_ipv6=1"
    ip link set "hpv$short" master "$bridge"
    ip link set "hpv$short" up
    ip -n "$ns" addr add 198.18.0.2/24 dev eth0
    ip -n "$ns" link set eth0 up
    ip -n "$ns" route add default via 198.18.0.1 dev eth0
    printf 'nameserver 198.18.0.1\noptions attempts:1 timeout:2\n' >"/etc/netns/$ns/resolv.conf"
  else
    printf 'nameserver 127.0.0.1\n' >"/etc/netns/$ns/resolv.conf"
  fi
  # #4588: the emulator runs as its own user and reads this file for its DNS
  # forwarder. Under the worker unit's UMask=0077 it was root-only: the emulator
  # logged "Failed to retrieve DNS servers list" and every lookup in the guest
  # timed out (the gate, with umask 022, never saw it).
  chmod 0644 "/etc/netns/$ns/resolv.conf"
}

ns_down() {
  local ns=$1 short=${1#hpand-}
  ip link del "hpv$short" 2>/dev/null || true
  ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
  ip netns del "$ns" 2>/dev/null || true
  rm -rf -- "/etc/netns/$ns"
}

as_user() { # ns home avd-home cmd...
  local ns=$1 home=$2 avdhome=$3; shift 3
  ip netns exec "$ns" setpriv --reuid="$user" --regid="$user" --init-groups --no-new-privs \
    env -i PATH=/usr/bin:/bin HOME="$home" ANDROID_SDK_ROOT="$sdk" ANDROID_AVD_HOME="$avdhome" \
    ANDROID_EMULATOR_HOME="$home/.android" "$@" </dev/null
}

emu_start() { # ns home avdhome logfile -> sets emu_pid
  local ns=$1 home=$2 avdhome=$3 logf=$4
  as_user "$ns" "$home" "$avdhome" "$sdk/emulator/emulator" -avd android14 -no-window -no-audio -no-boot-anim \
    -gpu guest -no-snapshot -no-metrics -accel on >"$logf" 2>&1 &
  emu_pid=$!
}

adb_() { as_user "$ns" "$home" "$avdhome" "$sdk/platform-tools/adb" "$@"; }

wait_boot() { # seconds
  local deadline=$((SECONDS + $1)) s
  while ((SECONDS < deadline)); do
    s=$(as_user "$ns" "$home" "$avdhome" timeout 15 "$sdk/platform-tools/adb" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)
    [[ $s == 1 ]] && return 0
    kill -0 "$emu_pid" 2>/dev/null || return 1
    sleep 3
  done
  return 1
}

# #4568: the run's screen recording and CPU/RAM samples, stopped before the emulator.
rec_pid='' stats_pid=''
bg_stop() {
  local pid
  for pid in "$rec_pid" "$stats_pid"; do
    [[ -n $pid ]] || continue
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  rec_pid='' stats_pid=''
}

action_seq=0
act() { # by action detail-json: one line of the run's action log (live_control.py's shape)
  action_seq=$((action_seq + 1))
  jq -cn --argjson seq "$action_seq" --argjson t "$(date +%s.%3N)" --arg by "$1" --arg action "$2" --argjson detail "${3:-"{}"}" \
    '{seq: $seq, t: $t, actor: "android-guest", by: $by, action: $action, detail: $detail}' >>"$result/actions.jsonl" 2>/dev/null || true
}

emu_stop() {
  adb_ emu kill >/dev/null 2>&1 || true
  for _ in $(seq 1 15); do
    kill -0 "$emu_pid" 2>/dev/null || break
    sleep 1
  done
  kill -9 "$emu_pid" 2>/dev/null || true
  adb_ kill-server >/dev/null 2>&1 || true
}

avd_ini() { # avdhome avddir
  cat >"$1/android14.ini" <<EOF
avd.ini.encoding=UTF-8
path=$2
target=android-34
EOF
}

# ---- build -------------------------------------------------------------------------------
build() {
  local seed=4194
  while (($#)); do
    case $1 in --seed)
      seed=${2:?}; shift
      ;;
    *)
      echo "unknown argument $1" >&2; exit 2
      ;;
    esac; shift
  done
  [[ $seed =~ ^[0-9]+$ ]] || exit 2
  id "$user" >/dev/null 2>&1 || useradd -r -M -d "$A/home" -s /sbin/nologin -G kvm "$user"
  setfacl -m "u:$user:x" /var/lib/honeypot-sandbox
  install -d -m 0755 "$A"
  python3 -I "$here/fetch-android-sdk.py" --out "$sdk" --provenance "$A/sdk-provenance.json"
  chmod -R a+rX "$sdk"
  local b=$A/build
  rm -rf -- "$b"
  install -d -m 0755 "$b"
  python3 -I "$sandbox_dir/realism/generate_persona.py" --seed "$seed" --os android14 --out "$b/persona" \
    --reference "$(date -u -d 'yesterday 17:00' +%FT%H:00:00Z)" >/dev/null
  home=$b/home avdhome=$b/avd ns=hpand-build
  install -d -o "$user" -g "$user" -m 0700 "$home" "$avdhome" "$avdhome/android14.avd"
  avd_ini "$avdhome" "$avdhome/android14.avd"
  install -o "$user" -g "$user" -m 0600 "$here/config.ini" "$avdhome/android14.avd/config.ini"
  ns_up "$ns"
  trap 'emu_stop; ns_down hpand-build' EXIT
  log "build: first boot (no network)"
  # -wipe-data only here: the AVD's userdata starts from the system image's.
  as_user "$ns" "$home" "$avdhome" "$sdk/emulator/emulator" -avd android14 -no-window -no-audio -no-boot-anim \
    -gpu guest -no-snapshot -no-metrics -accel on -wipe-data >"$b/emulator.log" 2>&1 &
  emu_pid=$!
  wait_boot 600 || {
    echo "the emulator did not boot (see $b/emulator.log)" >&2; exit 1
  }
  adb_ root >/dev/null
  sleep 3
  adb_ wait-for-device
  log "build: persona"
  python3 -I "$here/apply-persona.py" --persona "$b/persona/persona.json" --media "$b/persona/media" \
    --adb "$sdk/platform-tools/adb" --runner "ip netns exec $ns setpriv --reuid=$user --regid=$user --init-groups --no-new-privs env -i PATH=/usr/bin:/bin HOME=$home ANDROID_SDK_ROOT=$sdk" \
    >"$b/persona-apply.log" 2>&1 || {
      tail -20 "$b/persona-apply.log" >&2; exit 1
    }
  adb_ shell 'sync; getprop sys.boot_completed' >/dev/null
  adb_ shell 'reboot -p' >/dev/null 2>&1 || true
  for _ in $(seq 1 60); do
    kill -0 "$emu_pid" 2>/dev/null || break
    sleep 2
  done
  emu_stop
  trap - EXIT
  ns_down "$ns"
  log "build: seal golden image"
  # The emulator writes into qcow2 overlays beside each raw image (the persona is
  # in userdata-qemu.img.qcow2); each pair is flattened into one sparse raw image,
  # so a run's copy needs no backing file and starts its own overlays.
  local img
  for img in userdata-qemu.img encryptionkey.img cache.img; do
    if [[ -f $avdhome/android14.avd/$img.qcow2 ]]; then
      qemu-img convert -O raw -S 4k "$avdhome/android14.avd/$img.qcow2" "$avdhome/android14.avd/$img.flat"
      mv -f "$avdhome/android14.avd/$img.flat" "$avdhome/android14.avd/$img"
      rm -f "$avdhome/android14.avd/$img.qcow2"
    fi
  done
  local new=$A/golden/android14.avd.new
  rm -rf -- "$new"
  install -d -m 0755 "$new"
  local f
  for f in config.ini userdata-qemu.img encryptionkey.img cache.img sdcard.img; do
    if [[ -f $avdhome/android14.avd/$f ]]; then cp --sparse=always "$avdhome/android14.avd/$f" "$new/$f"; fi
  done
  (cd "$new" && sha256sum -- * >SHA256SUMS)
  chown -R root:root "$new"
  chmod 0444 "$new"/*
  chmod 0555 "$new"
  rm -rf -- "$A/golden/android14.avd.old"
  [[ -d $golden ]] && {
    chmod u+w "$golden"
    mv "$golden" "$A/golden/android14.avd.old"
  }
  mv "$new" "$golden"
  install -m 0444 -o root -g root "$b/persona/persona.json" "$A/android14.persona.json"
  install -m 0444 -o root -g root "$A/sdk-provenance.json" "$A/android14.provenance.json"
  rm -rf -- "$A/golden/android14.avd.old" "${b:?}/home" "${b:?}/avd"
  rm -f -- "$A/UNAVAILABLE"
  log "done: $golden ($(du -sh --apparent-size "$golden" | cut -f1) apparent)"
}

# ---- run ---------------------------------------------------------------------------------
run() {
  local job='' mac='' sample='' result='' duration=120 interactivity=default probe=false run_id='' expires_at=''

  while (($#)); do
    case $1 in
      --job)
        job=${2:?}; shift
        ;;
      --mac)
        mac=${2:?}; shift
        ;;
      --sample)
        sample=${2:?}; shift
        ;;
      --result)
        result=${2:?}; shift
        ;;
      --duration)
        duration=${2:?}; shift
        ;;
      --interactivity)
        interactivity=${2:?}; shift
        ;;
      --run-id)
        run_id=${2:?}; shift
        ;;
      --expires-at)
        expires_at=${2:?}; shift
        ;;
      --probe) probe=true ;;
      *)
        echo "unknown argument $1" >&2; exit 2
        ;;
    esac
    shift
  done
  [[ $job =~ ^[A-Za-z0-9-]{8,80}$ && $mac =~ ^[0-9a-f]{2}(:[0-9a-f]{2}){5}$ && -f $sample && -d $result ]] || {
    echo "bad run arguments" >&2; exit 2
  }
  [[ -z $run_id || $run_id =~ ^run_[0-9a-f]{8,64}$ ]] && [[ -z $expires_at || $expires_at =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+(Z|[+-][0-9]{2}:[0-9]{2})$ ]] || {
    echo "bad run id or recording expiry" >&2; exit 2
  }
  [[ $duration =~ ^[0-9]+$ ]] && ((duration >= 30 && duration <= 300)) || {
    echo "bad duration" >&2; exit 2
  }
  [[ -f $golden/SHA256SUMS && -f $golden/userdata-qemu.img ]] || {
    echo "the Android golden image is not built (android-guest.sh build)" >&2; exit 1
  }
  # global, not local: the EXIT trap uses them after run() returns
  out=$result/android work=$A/runs/$job
  local short
  short=$(printf '%s' "$job" | sha256sum | cut -c1-8)
  ns=hpand-$short home=$work/home avdhome=$work/avd
  install -d -m 0700 "$out"
  date -u +%FT%TZ >"$result/started-at.txt"
  printf 'android\n' >"$result/platform.txt"
  printf 'android-apk\n' >"$result/execution-mode.txt"
  file -b "$sample" >"$result/file-type.txt" 2>/dev/null || true
  rm -rf -- "$work"
  install -d -m 0711 "$A/runs"
  chmod 0711 "$A/runs"
  install -d -o "$user" -g "$user" -m 0700 "$work" "$home" "$avdhome" "$avdhome/android14.avd"
  for f in "$golden"/*; do
    [[ $(basename "$f") == SHA256SUMS ]] && continue
    cp --reflink=auto --sparse=always "$f" "$avdhome/android14.avd/"
  done
  chown -R "$user:$user" "$avdhome"
  chmod -R u+w "$avdhome"
  avd_ini "$avdhome" "$avdhome/android14.avd"
  # The worker runs with UMask=0077: everything the emulator reads goes to its user.
  chown "$user:$user" "$avdhome/android14.ini"
  install -m 0644 -o "$user" -g "$user" "$sample" "$work/sample.apk"
  ns_up "$ns" "$mac"
  ip -o link show "hpv$short" >"$result/android-port.txt"
  trap 'bg_stop; emu_stop; ns_down "$ns"; rm -rf -- "$work"' EXIT
  emu_start "$ns" "$home" "$avdhome" "$out/emulator.log"
  printf 'RESULT_PORT=hpv%s\n' "$short"
  # #4568: the emulator's processes' CPU and memory every 2 s (4 vCPUs, config.ini).
  if [[ -f $sandbox_dir/live/live_feed.py ]] && ! $probe; then
    python3 -I "$sandbox_dir/live/live_feed.py" stats --pid "$emu_pid:4" --out "$result/stats.jsonl" \
      >/dev/null 2>"$out/stats.log" &
    stats_pid=$!
  fi
  if ! wait_boot 240; then
    echo "the Android guest did not boot" >"$result/stderr.txt"
    printf 'guest-boot-failed\n' >"$result/exit-status.txt"
    return 0
  fi
  # boot_completed comes before Android's network: wait (up to 90 s) for its
  # default route, so a sample or probe does not start on a guest that is offline.
  local net_deadline=$((SECONDS + 90))
  while ((SECONDS < net_deadline)); do
    adb_ shell 'ip route show table all 2>/dev/null | grep "^default" | grep -v -q "dev dummy"' && break
    sleep 3
  done
  adb_ shell 'ip route show table all 2>/dev/null | grep "^default"' >"$result/android-route.txt" 2>&1 || true
  # Android's opportunistic Private DNS tries DNS-over-TLS on port 853 of the
  # emulator's resolver first; on the fake internet that only delays or loses
  # the sample's lookups (seen: UnknownHostException after 10 s). Plain DNS to
  # the route's gateway, like the other guests.
  adb_ shell 'settings put global private_dns_mode off' >/dev/null 2>&1 || true
  date -u +%FT%TZ >"$result/session-ready.txt"
  if $probe; then
    # A verifier's benign shell probe (verify-linux-isolation.sh --guest-image android14):
    # it runs as Android's shell user, without root, through the guest's own network path.
    printf 'android-probe\n' >"$result/execution-mode.txt"
    adb_ push "$work/sample.apk" /data/local/tmp/probe.sh >/dev/null 2>&1
    adb_ shell 'sh /data/local/tmp/probe.sh' 2>&1 | tr -d '\r' >"$result/stdout.txt" || true
    printf 'completed\n' >"$result/exit-status.txt"
    date -u +%FT%TZ >"$result/finished-at.txt"
    return 0
  fi
  adb_ root >/dev/null 2>&1 || true
  sleep 2
  adb_ wait-for-device
  # #4568: the screen, one frame a second, from here to the end of the run.
  if [[ -f $sandbox_dir/live/recorder.py ]]; then
    local frame_cmd
    frame_cmd=$(jq -cn --arg ip "$(command -v ip)" --arg ns "$ns" --arg user "$user" --arg home "$home" --arg sdk "$sdk" \
      --arg avdhome "$avdhome" '[$ip, "netns", "exec", $ns, "setpriv", "--reuid=\($user)", "--regid=\($user)", "--init-groups",
        "--no-new-privs", "env", "-i", "PATH=/usr/bin:/bin", "HOME=\($home)", "ANDROID_SDK_ROOT=\($sdk)",
        "ANDROID_AVD_HOME=\($avdhome)", "ANDROID_EMULATOR_HOME=\($home)/.android", "\($sdk)/platform-tools/adb",
        "exec-out", "screencap", "-p"]')
    python3 -I "$sandbox_dir/live/recorder.py" run --domain android14 --out "$result/screen.webm" \
      --max-seconds $((duration + 240)) --job "$job" ${run_id:+--run-id "$run_id"} ${expires_at:+--expires-at "$expires_at"} \
      --frame-cmd-json "$frame_cmd" >"$result/recording-run.json" 2>"$result/recording.log" &
    rec_pid=$!
  fi
  adb_ shell 'ps -A -o PID,PPID,USER,NAME' >"$result/processes-before.txt" 2>&1 || true
  adb_ shell 'cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp 2>/dev/null' >"$result/sockets-before.txt" 2>&1 || true
  adb_ shell 'pm list packages' | tr -d '\r' | sort >"$out/packages-before.txt"
  adb_ logcat -c >/dev/null 2>&1 || true
  as_user "$ns" "$home" "$avdhome" timeout $((duration + 90)) "$sdk/platform-tools/adb" logcat -v threadtime -v year -v UTC >"$out/logcat.txt" 2>&1 &
  local logcat_pid=$!
  act system install "$(jq -cn --arg sha "$(sha256sum "$work/sample.apk" | cut -c1-64)" '{sha256: $sha}')"
  {
    echo "## install"
    adb_ install -r -g "$work/sample.apk" 2>&1 | tr -d '\r'
  } >"$result/stdout.txt"
  adb_ shell 'pm list packages' | tr -d '\r' | sort >"$out/packages-after-install.txt"
  local pkg
  pkg=$(comm -13 "$out/packages-before.txt" "$out/packages-after-install.txt" | sed -n 's/^package://p' | head -1)
  if [[ -z $pkg ]]; then
    echo "## the APK did not install; no new package" >>"$result/stdout.txt"
    printf 'install-failed\n' >"$result/exit-status.txt"
  else
    printf '%s\n' "$pkg" >"$out/package.txt"
    adb_ shell "dumpsys package $pkg" >"$out/dumpsys-package.txt" 2>&1 || true
    act system "package installed" "$(jq -cn --arg pkg "$pkg" '{package: $pkg}')"
    echo "## launch $pkg" >>"$result/stdout.txt"
    date -u +%FT%T.%3NZ >"$result/payload-started-at.txt"
    act system launch "$(jq -cn --arg pkg "$pkg" '{package: $pkg}')"
    adb_ shell "monkey -p $pkg -c android.intent.category.LAUNCHER 1" 2>&1 | tr -d '\r' >>"$result/stdout.txt" || true
    local end=$((SECONDS + duration)) shot=0 events=0
    while ((SECONDS < end)); do
      # #4568: each process list with its time, so the replay places each process.
      printf '%03d\t%s\n' "$shot" "$(date +%s.%N)" >>"$out/ps-times.tsv"
      adb_ shell 'ps -A -o PID,PPID,USER,NAME,ARGS' >"$out/ps-$(printf '%03d' $shot).txt" 2>&1 || true
      if ((shot % 3 == 0)); then
        adb_ exec-out screencap -p >"$out/screen-$(printf '%03d' $shot).png" 2>/dev/null || true
      fi
      if [[ $interactivity != off ]]; then
        act automation monkey '{"events": 15, "throttle_ms": 600}'
        adb_ shell "monkey -p $pkg --throttle 600 --pct-syskeys 0 --pct-appswitch 5 --ignore-crashes --ignore-timeouts 15" >>"$out/monkey.txt" 2>&1 || true
        events=$((events + 15))
      fi
      shot=$((shot + 1))
      sleep 5
    done
    printf '%03d\t%s\n' "$shot" "$(date +%s.%N)" >>"$out/ps-times.tsv"
    adb_ shell 'ps -A -o PID,PPID,USER,NAME,ARGS' >"$out/ps-$(printf '%03d' $shot).txt" 2>&1 || true
    jq -n --arg mode "$interactivity" --argjson events "$events" --arg pkg "$pkg" \
      '{tool: "monkey", mode: $mode, events: $events, package: $pkg}' >"$result/interaction-summary.json"
    adb_ shell 'ps -A -o PID,PPID,USER,NAME,ARGS' >"$result/processes-after.txt" 2>&1 || true
    adb_ shell 'cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp 2>/dev/null' >"$result/sockets-after.txt" 2>&1 || true
    adb_ shell "find /data/data/$pkg /data/user_de/0/$pkg /sdcard/Android/data/$pkg -type f -exec ls -la {} + 2>/dev/null" >"$out/app-files.txt" 2>&1 || true
    adb_ shell "find /data/data/$pkg -type f -size -1024k -exec sha256sum {} + 2>/dev/null" >"$out/app-files.sha256" 2>&1 || true
    adb_ shell 'find /sdcard -newer /data/system/packages.xml -type f 2>/dev/null | head -200' >"$out/sdcard-new.txt" 2>&1 || true
    # #4182: the files the app wrote, in the Linux runner's files-created-or-changed.tsv shape
    # (path, size, mtime), and the first bytes of each small text one into stdout, so the run's
    # report shows the marker file's path and content, not only logcat.
    adb_ shell "find /data/data/$pkg /data/user_de/0/$pkg /sdcard/Android/data/$pkg -type f -exec stat -c '%n|%s|%Y' {} + 2>/dev/null" |
      tr -d '\r' | awk -F'|' 'NF==3 {printf "%s\t%s\t%s\n", $1, $2, $3}' >"$result/files-created-or-changed.tsv" || true
    {
      echo
      echo "## files written by the app (small text files, first 256 bytes)"
      local fpath fsize fmt shown=0
      while IFS=$'\t' read -r fpath fsize _; do
        [[ $fsize =~ ^[0-9]+$ ]] && ((fsize > 0 && fsize <= 4096)) || continue
        case $fpath in */cache/* | */code_cache/* | */lib/*) continue ;; esac
        fmt=$(adb_ shell "head -c 256 '$fpath' 2>/dev/null" </dev/null | tr -d '\r' | tr '\n' ' ')
        [[ -n $fmt ]] || continue
        printf '%s (%s bytes): %s\n' "$fpath" "$fsize" "$fmt"
        shown=$((shown + 1))
        ((shown >= 40)) && break
      done <"$result/files-created-or-changed.tsv"
      ((shown > 0)) || echo "(none)"
    } >>"$result/stdout.txt" 2>/dev/null || true
    adb_ shell "dumpsys activity processes $pkg; dumpsys jobscheduler $pkg; dumpsys alarm | grep -A3 $pkg" >"$out/dumpsys-runtime.txt" 2>&1 || true
    printf 'completed\n' >"$result/exit-status.txt"
  fi
  kill "$logcat_pid" 2>/dev/null || true
  wait "$logcat_pid" 2>/dev/null || true
  bg_stop
  {
    echo "## logcat lines of the app (pid-tagged), first 200"
    [[ -n $pkg ]] && grep -E "($pkg|APIARY-TEST|ActivityManager: Start proc)" "$out/logcat.txt" | head -200
    echo "## new processes"
    diff <(awk '{print $4}' "$result/processes-before.txt" | sort -u) <(awk '{print $4}' "$result/processes-after.txt" 2>/dev/null | sort -u) | grep '^>' | head -50
  } >>"$result/stdout.txt" 2>/dev/null || true
  date -u +%FT%TZ >"$result/finished-at.txt"
}

case $cmd in
  build) build "$@" ;;
  run) run "$@" ;;
  *)
    sed -n '2,40p' "$0"; exit 2
    ;;
esac
