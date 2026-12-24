#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: sudo $0 --i-understand-this-executes-untrusted-code /absolute/path/to/sample" >&2
  exit 2
}

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
[[ ${1:-} == --i-understand-this-executes-untrusted-code ]] || usage
sample=${2:-}
[[ $sample == /* && -f $sample && ! -L $sample ]] || usage
# #4102: optional run options, {options, capture_name, source}, from worker.sh.
# The host reads them only through jq; nothing in them is evaluated.
run_options_file=
if [[ ${3:-} == --run-options ]]; then
  run_options_file=${4:-}
  [[ $run_options_file == /* && -f $run_options_file && ! -L $run_options_file ]] || usage
fi
# #4102 phase 3: only verify-netgw.py passes this, to run its benign probe
# before a mode has a proof. Nothing the queue handles ever does.
netgw_probe=false
[[ ${5:-} == --netgw-probe ]] && netgw_probe=true

root_dir=/var/lib/honeypot-sandbox
if [[ -r /etc/default/honeypot-sandbox ]]; then
  # Root-owned policy only; never source request or sample-controlled content.
  # shellcheck disable=SC1091
  source /etc/default/honeypot-sandbox
fi
# #4182: the guest is the desktop image (linux-desktop/build-desktop-image.sh)
# when it is installed: XFCE with the persona logged in, booted from its own
# disk by UEFI with the persona's hardware identity (render-linux-domain.py).
# SANDBOX_LINUX_GUEST=headless keeps the older console-only image with its
# direct-boot kernel.
desktop_base=${SANDBOX_LINUX_DESKTOP_BASE:-$root_dir/base/ubuntu-desktop.qcow2}
desktop_persona=${desktop_base%.qcow2}.persona.json
guest_kind=${SANDBOX_LINUX_GUEST:-auto}
if [[ $guest_kind == auto ]]; then
  guest_kind=headless
  [[ -r $desktop_base && -r $desktop_persona ]] && guest_kind=desktop
fi
[[ $guest_kind == desktop || $guest_kind == headless ]] || {
  echo "SANDBOX_LINUX_GUEST must be auto, desktop or headless" >&2; exit 1
}
# #4182: the run's guest_image picks another guest of this route: the Debian ARM
# server (linux-arm/build-debian-arm-image.sh), emulated by QEMU's aarch64 TCG.
arm_base=${SANDBOX_LINUX_ARM_BASE:-$root_dir/base/debian-arm64.qcow2}
arm_persona=${arm_base%.qcow2}.persona.json
android_dir=${SANDBOX_ANDROID_DIR:-$root_dir/android}
guest_image=
[[ -n $run_options_file ]] && guest_image=$(jq -r '.options.guest_image // ""' "$run_options_file")
case $guest_image in
  "" | default) guest_image=default ;;
  debian-arm64)
    [[ -r $arm_base && -r $arm_persona ]] || {
      echo "the Debian ARM image is not installed (linux-arm/build-debian-arm-image.sh)" >&2; exit 1
    }
    guest_kind=arm64
    ;;
  android14)
    # #4182: Google's AOSP Android 14 emulator image under the official emulator
    # (linux-android/android-guest.sh), its sealed AVD under $android_dir/golden.
    [[ ! -e $android_dir/UNAVAILABLE ]] || {
      echo "the Android guest is unavailable on this host: $(head -c 300 "$android_dir/UNAVAILABLE")" >&2; exit 1
    }
    [[ -r $android_dir/golden/android14.avd/SHA256SUMS && -r $android_dir/android14.persona.json ]] || {
      echo "the Android image is not built (linux-android/android-guest.sh build)" >&2; exit 1
    }
    guest_kind=android
    ;;
  *)
    echo "unknown Linux guest image $guest_image" >&2; exit 1
    ;;
esac
if [[ $guest_kind == desktop ]]; then
  base=$desktop_base
elif [[ $guest_kind == arm64 ]]; then
  base=$arm_base
elif [[ $guest_kind == android ]]; then
  base=$android_dir/golden/android14.avd/userdata-qemu.img
else
  base=${SANDBOX_LINUX_BASE:-$root_dir/base/ubuntu-noble.qcow2}
fi
kernel=${SANDBOX_LINUX_KERNEL:-$root_dir/base/boot/vmlinuz}
initrd=${SANDBOX_LINUX_INITRD:-$root_dir/base/boot/initrd.img}
windows_mode=${SANDBOX_WINDOWS_MODE:-wine}
network_mode=${SANDBOX_NETWORK_MODE:-isolated}
# #4182: the desktop has 8 GiB like the office PC it plays (a sandbox check
# looks for less); the console image keeps 3 GiB.
memory_mb=${SANDBOX_VM_MEMORY_MB:-$([[ $guest_kind == desktop || $guest_kind == arm64 ]] && echo 8192 || echo 3072)}
# #4182: no Wine for arm64; Windows files are classified statically there.
[[ $guest_kind == arm64 ]] && windows_mode=static
[[ $windows_mode == static || $windows_mode == wine ]] || {
  echo "SANDBOX_WINDOWS_MODE must be static or wine" >&2
  exit 1
}
[[ $network_mode == isolated || $network_mode == controlled ]] || {
  echo "SANDBOX_NETWORK_MODE must be isolated or controlled" >&2
  exit 1
}
[[ $memory_mb =~ ^[0-9]+$ ]] && ((memory_mb >= 2048 && memory_mb <= 8192)) || {
  echo "SANDBOX_VM_MEMORY_MB must be between 2048 and 8192" >&2
  exit 1
}
[[ -r $base ]] || {
  echo "Missing base image: run sandbox/prepare-linux-base.sh or linux-desktop/build-desktop-image.sh" >&2; exit 1
}
if [[ $guest_kind == headless ]]; then
  [[ -r $kernel && -r $initrd ]] || {
    echo "Missing direct-boot kernel: run sandbox/extract-linux-boot.sh" >&2
    exit 1
  }
fi
virsh net-info honeypot-sandbox >/dev/null

# #4102: the run options, bounded here as well as by the dashboard. The guest
# window must end before the 240 s host deadline below, so 200 s is the ceiling.
has_run_config=false
# #4220: live video (stream + recording) and analyst control through the live view.
live_video=false
live_interactive=0
run_id=
recording_expires_at=
run_net=isolated
run_tls=false
run_tor_country=any
guest_run_config=
# #4338: manual/hybrid control (live_control.py) and the session cap.
control_mode=automatic
extend_max=0
idle_fallback=120
boot_allowance=20
live_window=0
if [[ -n $run_options_file ]]; then
  jq -e '.options | type == "object"' "$run_options_file" >/dev/null || {
    echo "run options file has no options object" >&2
    exit 1
  }
  duration=$(jq -r '.options.duration_seconds // 120' "$run_options_file")
  # #4543: the netgw gate's probe on the emulated arm64 guest can need more than the 200 s
  # a detonation gets, so --netgw-probe runs may ask for up to 360 s. The host deadline
  # below follows the duration, and a guest that does not finish still fails the gate.
  max_duration=200
  $netgw_probe && max_duration=360
  [[ $duration =~ ^[0-9]+$ ]] && ((duration >= 30 && duration <= max_duration)) || {
    echo "duration_seconds must be between 30 and $max_duration on the Linux sandbox" >&2
    exit 1
  }
  start_location=$(jq -r '.options.start_location // "home"' "$run_options_file")
  case $start_location in
    home | desktop | downloads | appdata | temp | system | root) ;;
    *)
      echo "unknown Linux start location $start_location" >&2; exit 1
      ;;
  esac
  elevate=$(jq -r '.options.elevate // false' "$run_options_file")
  if [[ $start_location == system || $start_location == root ]] && [[ $elevate != true ]]; then
    echo "start location $start_location needs elevate" >&2
    exit 1
  fi
  hide_source=$(jq -r '.options.hide_source // false' "$run_options_file")
  # #4102 phase 3: the network mode. The host reads it through jq and validates
  # it against fixed lists here and again in netgw.py.
  run_net=$(jq -r '.options.network_mode // "isolated"' "$run_options_file")
  [[ -n $run_net ]] || run_net=isolated
  case $run_net in
    isolated | fakenet | mitm | tor | guarded | proxy) ;;
    *)
      echo "unknown network mode $run_net" >&2; exit 1
      ;;
  esac
  run_tls=$(jq -r '.options.tls_intercept // false' "$run_options_file")
  [[ $run_tls == true || $run_tls == false ]] || {
    echo "tls_intercept must be true or false" >&2; exit 1
  }
  run_tor_country=$(jq -r '.options.tor_exit_country // "any"' "$run_options_file")
  [[ $run_tor_country =~ ^(any|[a-z]{2})$ ]] || {
    echo "tor_exit_country must be any or a two-letter code" >&2; exit 1
  }
  live_video=$(jq -r '.options.live_video // false' "$run_options_file")
  [[ $live_video == true || $live_video == false ]] || {
    echo "live_video must be true or false" >&2; exit 1
  }
  interactivity=$(jq -r '.options.interactivity // "default"' "$run_options_file")
  case $interactivity in
    default | off | automated) ;;
    live)
      [[ $live_video == true ]] || {
        echo "interactivity live needs live_video" >&2; exit 1
      }
      live_interactive=1
      ;;
    *)
      echo "unknown interactivity $interactivity on the Linux sandbox" >&2; exit 1
      ;;
  esac
  control_mode=$(jq -r '.options.control_mode // ""' "$run_options_file")
  [[ -n $control_mode ]] || control_mode=automatic
  case $control_mode in
    automatic) ;;
    manual | hybrid) [[ $live_video == true && $interactivity == live ]] || {
      echo "control mode $control_mode needs live video with analyst control" >&2; exit 1
    } ;;
    *)
      echo "unknown control mode $control_mode" >&2; exit 1
      ;;
  esac
  extend_max=$(jq -r '.options.extend_max_seconds // 0' "$run_options_file")
  idle_fallback=$(jq -r '.options.idle_fallback_seconds // 0' "$run_options_file")
  [[ $extend_max =~ ^[0-9]+$ ]] && ((extend_max <= 300)) || {
    echo "extend_max_seconds must be 0..300 on the Linux sandbox" >&2; exit 1
  }
  [[ $idle_fallback =~ ^[0-9]+$ ]] && ((idle_fallback <= 900)) || {
    echo "idle_fallback_seconds must be 0..900" >&2; exit 1
  }
  ((idle_fallback >= 30)) || idle_fallback=120
  [[ $control_mode == automatic ]] && extend_max=0
  if [[ $control_mode != automatic ]]; then
    live_window=$((duration + extend_max + boot_allowance))
  fi
  # #4221/#4182: a URL run opens the URL in the desktop's browser; no sample runs.
  target_kind=$(jq -r '.options.target.kind // "file"' "$run_options_file")
  case $target_kind in
    file) ;;
    url)
      [[ $guest_kind == desktop ]] || {
        echo "URL runs need the desktop guest image (the $guest_image guest has no browser)" >&2; exit 1
      }
      target_url=$(jq -r '.options.target.url // ""' "$run_options_file")
      [[ $target_url =~ ^https?://[^[:space:][:cntrl:]]{1,2040}$ ]] || {
        echo "bad target URL" >&2; exit 1
      }
      browser=$(jq -r '.options.browser // "firefox"' "$run_options_file")
      case $browser in firefox | chrome) ;; default | none) browser=firefox ;; *)
        echo "browser $browser is not installed on the Linux desktop" >&2; exit 1
        ;;
      esac
      ;;
    *)
      echo "unknown target kind $target_kind" >&2; exit 1
      ;;
  esac
  # #4182: the Debian ARM guest is a headless server: no display for live video.
  if [[ $guest_kind == arm64 ]] && [[ $live_video == true ]]; then
    echo "live video needs a display; the Debian ARM guest is a headless server" >&2
    exit 1
  fi
  # #4182: the Android guest takes an APK and runs it as an app (same reasons as the backend).
  # Its network modes are the route's: the Linux-route gate proves them on this guest too.
  if [[ $guest_kind == android ]]; then
    [[ $live_video == false ]] || {
      echo "live video is not wired on the Android guest yet (the emulator runs headless)" >&2; exit 1
    }
    [[ $elevate != true ]] || {
      echo "the Android guest installs the APK as an ordinary app; elevate does not apply" >&2; exit 1
    }
  fi
  run_id=$(jq -r '.options.run_id // ""' "$run_options_file")
  [[ -z $run_id || $run_id =~ ^run_[0-9a-f]{8,64}$ ]] || {
    echo "bad run id" >&2; exit 1
  }
  recording_expires_at=$(jq -r '.options.recording_expires_at // ""' "$run_options_file")
  [[ -z $recording_expires_at || $recording_expires_at =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+(Z|[+-][0-9]{2}:[0-9]{2})$ ]] || {
    echo "bad recording expiry" >&2; exit 1
  }
  # The guest sees the capture name only when the source is not hidden.
  guest_run_config=$(jq -c --arg hide "$hide_source" --arg control_mode "$control_mode" --argjson live_window "$live_window" \
    --arg target_kind "${target_kind:-file}" --arg target_url "${target_url:-}" --arg browser "${browser:-}" '{
      version: 1,
      duration_seconds: (.options.duration_seconds // 120),
      start_location: (.options.start_location // "home"),
      change_extension: (.options.change_extension // false),
      hide_source: ($hide == "true"),
      elevate: (.options.elevate // false),
      command_line: (.options.command_line // ""),
      locale: (.options.locale // "default"),
      interactivity: (.options.interactivity // "default"),
      control_mode: $control_mode,
      live_window_seconds: $live_window,
      capture_name: (if $hide == "true" then "" else (.capture_name // "") end),
      target: {kind: $target_kind, url: $target_url, browser: $browser},
      automation: (.options.automation // null)
    }' "$run_options_file")
  has_run_config=true
fi

# #4223: the run's tools collection, checked again (name shape, stored file,
# SHA-256) and staged under /opt/honeypot/tools in the guest before it boots.
tools_dir=${RUN_TOOLS_DIR:-/var/lib/apiary-uploads/tools}
tools_args=()
tools_stage=
if [[ -n $run_options_file ]] && [[ $(jq -r '(.options.tools // []) | length' "$run_options_file") -gt 0 ]]; then
  tools_count=$(jq -r '.options.tools | length' "$run_options_file")
  ((tools_count <= 10)) || {
    echo "at most 10 tools" >&2; exit 1
  }
  tools_stage=$(mktemp -d /run/honeypot-sandbox-tools.XXXXXX)
  install -d -m 0755 "$tools_stage/tools"
  for ((i = 0; i < tools_count; i++)); do
    tool_sha=$(jq -r ".options.tools[$i].sha256" "$run_options_file")
    tool_name=$(jq -r ".options.tools[$i].name" "$run_options_file")
    [[ $tool_sha =~ ^[0-9a-f]{64}$ ]] || {
      echo "bad tool hash" >&2; exit 1
    }
    [[ $tool_name =~ ^[A-Za-z0-9][A-Za-z0-9._()+\ -]{0,119}$ && $tool_name != *. ]] || {
      echo "bad tool name" >&2; exit 1
    }
    [[ -f $tools_dir/$tool_sha && ! -L $tools_dir/$tool_sha ]] || {
      echo "tool $tool_name is not stored on this host" >&2; exit 1
    }
    [[ ! -e $tools_stage/tools/$tool_name ]] || {
      echo "two tools are named $tool_name" >&2; exit 1
    }
    install -m 0644 "$tools_dir/$tool_sha" "$tools_stage/tools/$tool_name"
    [[ $(sha256sum "$tools_stage/tools/$tool_name" | awk '{print $1}') == "$tool_sha" ]] || {
      echo "tool $tool_name does not match its hash" >&2; exit 1
    }
  done
  if [[ $guest_kind == arm64 ]]; then
    # #4182: nothing runs inside the arm64 image on the host; guestfs-native ops only.
    arm_uid=$(jq -r '.user.uid // 1000' "$arm_persona")
    [[ $arm_uid =~ ^[0-9]+$ ]] || arm_uid=1000
    tools_args=(--copy-in "$tools_stage/tools:/opt/honeypot" --chown "$arm_uid:$arm_uid:/opt/honeypot/tools")
    for ((i = 0; i < tools_count; i++)); do
      tools_args+=(--chown "$arm_uid:$arm_uid:/opt/honeypot/tools/$(jq -r ".options.tools[$i].name" "$run_options_file")")
    done
  else
    tools_args=(--copy-in "$tools_stage/tools:/opt/honeypot" --run-command 'chown -R sandbox:sandbox /opt/honeypot/tools')
  fi
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# #4041: fail closed. In isolated mode no guest boots unless the host
# egress-deny tables for virbr-hpsbx are loaded and the network still has no
# <forward> and no host address (linux-isolation.sh verify).
fake_internet=${SANDBOX_FAKE_INTERNET:-inetsim}
[[ $fake_internet == inetsim || $fake_internet == none ]] || {
  echo "SANDBOX_FAKE_INTERNET must be inetsim or none" >&2
  exit 1
}
# #4047: the bridge sysctls are re-pinned first (a NAT network or Docker
# setting ip_forward resets forwarding on every interface), then the mode's
# own gate runs. Controlled forensic egress no longer skips the gate: it has
# its own (verify-controlled), which checks every isolated-mode layer plus
# the egress table, the one host address and the two allowlisted listeners.
bash "$script_dir/linux-isolation.sh" pin-sysctl >/dev/null 2>&1 || true
# #4102 phase 3: a per-run network mode other than isolated runs behind the
# netgw gateway (INetSim, mitmproxy, Tor or the guarded egress), never together
# with the legacy controlled mode, which owns 198.18.0.1 on the host itself.
netgw_py="$script_dir/netgw.py"
[[ -f $netgw_py ]] || netgw_py="$script_dir/netgw/netgw.py"
egress_filter="net 198.18.0.0/24"
if [[ $run_net != isolated ]]; then
  [[ $network_mode == isolated ]] || {
    echo "network mode $run_net needs SANDBOX_NETWORK_MODE=isolated (host policy is $network_mode)" >&2
    exit 1
  }
  [[ -f $netgw_py ]] || {
    echo "netgw.py is not installed; refusing network mode $run_net" >&2; exit 1
  }
  fake_internet=none
  case $run_net in tor | guarded | proxy) egress_filter="net 198.18.0.0/24 or net 198.19.0.0/24" ;; esac
fi
if [[ $network_mode == isolated ]]; then
  gate=verify
else
  gate=verify-controlled
  # Controlled mode puts 198.18.0.1 on the host itself; INetSim would collide.
  fake_internet=none
fi
bash "$script_dir/linux-isolation.sh" "$gate" >/dev/null || {
  echo "virbr-hpsbx isolation is not in place for $network_mode mode (run: linux-isolation.sh $gate); refusing to boot a guest" >&2
  exit 1
}

# #4047: the base image is root-owned, 0444, on a read-only bind mount
# (honeypot-sandbox-base.mount). QEMU opens it read-only anyway; this makes
# the file itself unchangeable while a job runs, and the runner refuses a base
# that is not sealed so a rebuild cannot silently stay writable.
base_mount_opts=$(findmnt -n -o OPTIONS -T "$base" 2>/dev/null || true)
base_meta=$(stat -c '%u %a' -- "$base")
# #4182: the Android golden AVD is root 0444 in a root 0555 directory (each run
# works on a reflink copy); it has no read-only mount of its own.
[[ $guest_kind == android && $(stat -c '%u %a' -- "$(dirname -- "$base")") == "0 555" ]] && base_mount_opts=ro
if [[ ,$base_mount_opts, != *,ro,* || $base_meta != "0 444" ]]; then
  echo "base image $base is not sealed read-only (mount: ${base_mount_opts:-unknown}; uid/mode: $base_meta); run sandbox/seal-linux-base.sh seal" >&2
  exit 1
fi
inetsim_compose="$script_dir/linux-inetsim.compose.yml"
inetsim_up=false
# The account QEMU runs as is libvirt-qemu on Debian and qemu on EL (#3019,
# same class of fix as repair-permissions.sh in #3015/#3020). Resolved
# through the same helper the Windows sandbox uses.
# shellcheck source=windows/setup/host-paths.sh
. "$script_dir/windows/setup/host-paths.sh"
qemu_user="$(sandbox_qemu_user)" || exit 1
hash=$(sha256sum "$sample" | awk '{print $1}')
# Only used for job/overlay/result directory naming below -- the real,
# authoritative classification runs inside the guest (guest-runner.sh calls
# this same guest-payload-classifier.py once the sample is already isolated
# in the VM). Deliberately NOT calling that classifier here: it reads the
# entire file and does struct-level PE/ELF parsing, and running that on
# attacker-controlled bytes as root on the bare host -- before any
# sandboxing has happened -- is exactly the isolation boundary the rest of
# this pipeline exists to enforce. A bounded 2-byte magic check is all a
# naming prefix needs.
magic=$(head -c 2 -- "$sample" 2>/dev/null || true)
platform=linux
[[ $magic == MZ ]] && platform=windows
stamp=$(date -u +%Y%m%dT%H%M%SZ)
job="${platform}-${stamp}-${hash:0:12}"
overlay="$root_dir/overlays/$job.qcow2"
result="$root_dir/results/$job"
vm="hpsbx-${hash:0:12}-${stamp//[^0-9]/}"
mac="52:54:00:${hash:0:2}:${hash:2:2}:${hash:4:2}"
# #4182: the desktop guest's NIC carries the persona's vendor OUI (Dell).
android_probe_args=()
if [[ $guest_kind == android ]]; then
  # The verifiers' benign shell probe (--netgw-probe only) runs as the guest's shell user instead of an APK.
  if $netgw_probe && [[ $(head -c 16 -- "$sample") == '#!/system/bin/sh' ]]; then
    android_probe_args=(--probe)
  else
    [[ $(head -c 4 -- "$sample" | od -An -tx1 | tr -d ' ') == 504b0304 ]] || {
      echo "the Android guest takes APK files (a zip); this sample is not one" >&2; exit 1
    }
  fi
  mac="3c:28:6d:${hash:0:2}:${hash:2:2}:${hash:4:2}" # Google's OUI, on the namespace's bridge port only
  android_short=$(printf '%s' "$job" | sha256sum | cut -c1-8)
fi
if [[ $guest_kind == desktop || $guest_kind == arm64 ]]; then
  oui=$(jq -r '.hardware.nic_oui // "00:1a:a0"' "$([[ $guest_kind == arm64 ]] && echo "$arm_persona" || echo "$desktop_persona")")
  [[ $oui =~ ^[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$ ]] || oui=00:1a:a0
  mac="$oui:${hash:0:2}:${hash:2:2}:${hash:4:2}"
fi
pcap_pid=
egress_pid=
guest_tap=
egress_cap=200000
ids_pid=
ids_spawn_ms=
pcap_watch_pid=
# #5273: the packet limit alone does not bound the files (frames can be 64 KiB
# with segmentation offload). Generous on purpose: far above a real detonation.
# The screen recording is not touched by either limit.
pcap_max_packets=${SANDBOX_PCAP_MAX_PACKETS:-2000000}
pcap_max_bytes=${SANDBOX_PCAP_MAX_BYTES:-8589934592} # 8 GiB
zeek_max_bytes=${SANDBOX_ZEEK_MAX_BYTES:-2147483648} # 2 GiB per log

# Stops tcpdump ($1) once the capture ($2) has reached the byte limit ($3) and
# leaves the mark $2.cut.
watch_capture_size() {
  local pid=$1 file=$2 max=$3
  while kill -0 "$pid" 2>/dev/null; do
    if (($(stat -c %s "$file" 2>/dev/null || echo 0) >= max)); then
      : >"$file.cut"
      kill -INT "$pid" 2>/dev/null || true
      return 0
    fi
    sleep 1
  done
}

# The run's evidence that a limit cut, as a JSON list for report.json.
evidence_cut() {
  local cut=() f
  if [[ -f $result/network.pcap.cut ]]; then
    cut+=("network.pcap: byte limit")
  elif grep -qx "$pcap_max_packets packets captured" "$result/tcpdump.log" 2>/dev/null; then
    cut+=("network.pcap: packet limit")
  fi
  for f in "$result"/zeek_logs/*; do
    [[ -f $f && ! -L $f ]] || continue
    (($(stat -c %s "$f") >= zeek_max_bytes)) && cut+=("zeek_logs/${f##*/}: byte limit")
  done
  if [[ -f $result/ids/summary.json ]]; then
    while IFS= read -r f; do cut+=("ids/$f: byte limit"); done < <(jq -r '.output_cut[]?' "$result/ids/summary.json" 2>/dev/null)
  fi
  ((${#cut[@]})) || {
    echo '[]'; return 0
  }
  printf '%s\n' "${cut[@]}" | jq -Rnc '[inputs]'
}

stop_capture() {
  local pid
  for pid in "${pcap_pid:-}" "${egress_pid:-}"; do
    [[ -n $pid ]] || continue
    kill -INT "$pid" >/dev/null 2>&1 || true
    wait "$pid" 2>/dev/null || true
  done
  pcap_pid=
  egress_pid=
  if [[ -n ${pcap_watch_pid:-} ]]; then
    kill "$pcap_watch_pid" 2>/dev/null || true
    wait "$pcap_watch_pid" 2>/dev/null || true
    pcap_watch_pid=
  fi
}

# #4369: Suricata over network.pcap (sandbox/ids/sbx_ids.py follow). Stopped
# after the capture: the rest of the file goes in, Suricata finishes, and
# ids/summary.json is the run's complete alert record for export-result.py.
stop_ids() {
  [[ -n ${ids_pid:-} ]] || return 0
  kill -TERM "$ids_pid" >/dev/null 2>&1 || true
  wait "$ids_pid" 2>/dev/null || true
  ids_pid=
  [[ -n $ids_spawn_ms ]] && printf '%s\n' "$ids_spawn_ms" >"$result/ids-start-overhead-ms.txt"
}

# Packets per interface in the -i any capture. The guest's own tap and the
# bridge are where sandbox traffic is supposed to be; anything on another
# interface (an uplink, WireGuard, a Docker bridge) is egress. The interface
# is read from each packet's SLL2 header and named from the snapshots taken
# while the guest ran (egress-summary.py says why tcpdump -r cannot).
summarize_egress() {
  ip -o link show >"$result/interfaces-at-end.txt" 2>/dev/null || true
  # #4182: the Android guest's bridge port can come and go between the two
  # snapshots; android-guest.sh records its link line when it creates it.
  android_port_links=()
  [[ -s $result/android-port.txt ]] && android_port_links=(--links "$result/android-port.txt")
  # The real-network modes' own egress path (the egress bridge and the
  # gateway's veth) is the one place besides the sandbox bridge the sandbox
  # subnets may appear; everything else is still egress.
  local allowed="virbr-hpsbx${guest_tap:+,$guest_tap}"
  if [[ $run_net == tor || $run_net == guarded || $run_net == proxy ]]; then
    allowed+=",br-sbxegr"
    local veth
    for veth in $(awk '/master br-sbxegr/ {sub(/@.*/, "", $2); print $2}' "$result/interfaces-at-boot.txt" 2>/dev/null); do
      allowed+=",$veth"
    done
  fi
  python3 -I "$script_dir/egress-summary.py" "$result/egress-any.pcap" \
    --allowed "$allowed" \
    --links "$result/interfaces-at-boot.txt" --links "$result/interfaces-at-end.txt" \
    ${android_port_links[@]+"${android_port_links[@]}"} \
    --cap "$egress_cap" --filter "$egress_filter" >"$result/egress-summary.json" ||
    printf '{"packets":0,"off_bridge_packets":-1,"error":"egress-summary.py failed"}\n' >"$result/egress-summary.json"
}

stop_inetsim() {
  if $inetsim_up; then
    # The compose file requires INETSIM_LOG_DIR, so `down` needs a value too;
    # without one compose refused and the container outlived the job.
    INETSIM_LOG_DIR=/nonexistent docker compose -p honeypot-linux-inetsim -f "$inetsim_compose" down --timeout 5 >/dev/null 2>&1 || true
    if [[ -n $(docker ps -aq --filter name='^sbx-linux-inetsim$' 2>/dev/null) ]]; then
      docker rm -f sbx-linux-inetsim >/dev/null 2>&1 || true
    fi
    inetsim_up=false
  fi
}

# #4220: the live view's state for this run and its screen recording.
live_dir="$script_dir/live"
recorder_pid=
live_published=false
control_pid=
stats_pid=
stop_live() {
  if [[ -n $control_pid ]]; then
    kill -TERM "$control_pid" >/dev/null 2>&1 || true
    wait "$control_pid" 2>/dev/null || true
    control_pid=
  fi
  if $live_published; then
    # #4568: the analyst's forwarded input (live_bridge) moves into the result.
    python3 -I "$live_dir/live_common.py" clear --route linux-sandbox --run-id "$run_id" \
      --inputs-to "$result/input.jsonl" >/dev/null 2>&1 || true
    live_published=false
  fi
  if [[ -n $stats_pid ]]; then
    kill -TERM "$stats_pid" >/dev/null 2>&1 || true
    wait "$stats_pid" 2>/dev/null || true
    stats_pid=
  fi
  if [[ -n $recorder_pid ]]; then
    kill -TERM "$recorder_pid" >/dev/null 2>&1 || true
    wait "$recorder_pid" 2>/dev/null || true
    recorder_pid=
  fi
}

gateway_up=false
stop_gateway() {
  if $gateway_up; then
    python3 -I "$netgw_py" down linux --result-dir "$result" >>"$result/netgw-down.log" 2>&1 || true
    gateway_up=false
  fi
}

cleanup() {
  [[ -z $tools_stage ]] || rm -rf -- "$tools_stage"
  stop_live
  stop_capture
  stop_gateway
  stop_inetsim
  stop_ids
  if [[ -n ${android_pid:-} ]]; then
    kill -TERM "$android_pid" >/dev/null 2>&1 || true
    wait "$android_pid" 2>/dev/null || true
    ip link del "hpv$android_short" 2>/dev/null || true
    ip netns del "hpand-$android_short" 2>/dev/null || true
  fi
  virsh destroy "$vm" >/dev/null 2>&1 || true
  virsh undefine "$vm" --nvram >/dev/null 2>&1 || virsh undefine "$vm" >/dev/null 2>&1 || true
  rm -f -- "$overlay" "/var/lib/libvirt/qemu/nvram/${vm}_VARS.fd" "${domain_xml:-/nonexistent}"
}
trap cleanup EXIT INT TERM

mkdir -p "$result"
chmod 0700 "$result"
date -u +%FT%TZ >"$result/host-started-at.txt"
printf 'preparing-overlay\n' >"$result/host-phase.txt"
run_config_args=()
if $has_run_config; then
  run_config_args=(--write "/etc/honeypot-sandbox-run.json:$guest_run_config")
  printf '%s\n' "$guest_run_config" >"$result/run-options.json"
fi
# #4338: runs with live video get the guest monitor (processes, files, the
# host's control keys) and, when the session cap exceeds the guest unit's
# start timeout, a longer one.
live_args=()
if $live_video; then
  live_args+=(--copy-in "$script_dir/guest-monitor.py:/usr/local/sbin"
    --run-command 'chmod 0500 /usr/local/sbin/guest-monitor.py && mv /usr/local/sbin/guest-monitor.py /usr/local/sbin/honeypot-monitor'
    --write "/etc/honeypot-sandbox-live-monitor:1")
fi
if ((live_window > 150)); then
  live_args+=(--mkdir /etc/systemd/system/linux-runner.service.d
    --write "/etc/systemd/system/linux-runner.service.d/session.conf:[Service]
TimeoutStartSec=$((live_window + 60))")
fi
# #4182: on the desktop the runner starts once the persona's session is up
# (graphical.target), not before multi-user.target as on the console image.
runner_unit="$script_dir/linux-runner.service"
runner_target=multi-user.target
if [[ $guest_kind == desktop ]]; then
  runner_unit="$script_dir/linux-desktop/linux-runner.service"
  [[ -f $runner_unit ]] || runner_unit="$script_dir/linux-runner-desktop.service"
  runner_target=graphical.target
  [[ -f $runner_unit ]] || {
    echo "desktop runner unit is not installed" >&2; exit 1
  }
  # #4182: no VMware VMCI/vsock modules in lsmod (blacklist-hypervisor.conf).
  blacklist="$script_dir/linux-desktop/blacklist-hypervisor.conf"
  [[ -f $blacklist ]] && live_args+=(--copy-in "$blacklist:/etc/modprobe.d")
fi
if [[ $guest_kind == android ]]; then
  : # #4182: no overlay; android-guest.sh copies the golden AVD itself (below).
else
  qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$overlay"
  # libguestfs' libvirt backend runs the appliance as the qemu account, which
  # needs the same narrow grant on the fresh overlay before customization
  # (#4041); without it virt-customize cannot open the overlay at all.
  setfacl -m "u:${qemu_user}:rw" "$overlay"
  if [[ $guest_kind == arm64 ]]; then
    # #4182: the arm64 guest's own binaries cannot run in libguestfs' x86_64
    # appliance, so the same files go in with guestfs-native operations only
    # (move, chmod, link, write, truncate); the runner's user is the persona's.
    arm_user=$(jq -r '.user.username' "$arm_persona")
    [[ $arm_user =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || {
      echo "bad persona user" >&2; exit 1
    }
    arm_window=$(((${duration:-120} > live_window ? ${duration:-120} : live_window) + 120))
    virt-customize -a "$overlay" --no-network \
      --mkdir /opt/honeypot/input \
      --copy-in "$sample:/opt/honeypot/input" \
      --move "/opt/honeypot/input/$(basename "$sample"):/opt/honeypot/input/sample" \
      --copy-in "$script_dir/guest-runner.sh:/usr/local/sbin" \
      --move /usr/local/sbin/guest-runner.sh:/usr/local/sbin/honeypot-guest-runner \
      --chmod 0700:/usr/local/sbin/honeypot-guest-runner \
      --copy-in "$script_dir/guest-pe-forensics.py:/usr/local/sbin" \
      --move /usr/local/sbin/guest-pe-forensics.py:/usr/local/sbin/honeypot-pe-forensics \
      --chmod 0500:/usr/local/sbin/honeypot-pe-forensics \
      --copy-in "$script_dir/guest-payload-classifier.py:/usr/local/sbin" \
      --move /usr/local/sbin/guest-payload-classifier.py:/usr/local/sbin/honeypot-payload-classifier \
      --chmod 0500:/usr/local/sbin/honeypot-payload-classifier \
      --copy-in "$script_dir/guest-clean-strings.py:/usr/local/sbin" \
      --move /usr/local/sbin/guest-clean-strings.py:/usr/local/sbin/honeypot-clean-strings \
      --chmod 0500:/usr/local/sbin/honeypot-clean-strings \
      --copy-in "$script_dir/guest-interact.py:/usr/local/sbin" \
      --move /usr/local/sbin/guest-interact.py:/usr/local/sbin/honeypot-interact \
      --chmod 0500:/usr/local/sbin/honeypot-interact \
      --copy-in "$runner_unit:/etc/systemd/system" \
      --link /etc/systemd/system/linux-runner.service:/etc/systemd/system/multi-user.target.wants/linux-runner.service \
      --mkdir /etc/systemd/system/linux-runner.service.d \
      --write "/etc/systemd/system/linux-runner.service.d/session.conf:[Service]
TimeoutStartSec=$arm_window" \
      --write "/etc/honeypot-sandbox-user:$arm_user" \
      --write "/etc/honeypot-sandbox-windows-mode:$windows_mode" \
      --write "/etc/honeypot-sandbox-network-mode:$network_mode" \
      "${run_config_args[@]}" \
      "${tools_args[@]}" \
      --truncate /etc/machine-id
  else
    virt-customize -a "$overlay" \
      --mkdir /opt/honeypot/input \
      --copy-in "$sample:/opt/honeypot/input" \
      --copy-in "$script_dir/guest-runner.sh:/usr/local/sbin" \
      --copy-in "$script_dir/guest-pe-forensics.py:/usr/local/sbin" \
      --copy-in "$script_dir/guest-payload-classifier.py:/usr/local/sbin" \
      --copy-in "$script_dir/guest-clean-strings.py:/usr/local/sbin" \
      --copy-in "$script_dir/guest-interact.py:/usr/local/sbin" \
      --copy-in "$runner_unit:/etc/systemd/system" \
      --run-command "mv '/opt/honeypot/input/$(basename "$sample")' /opt/honeypot/input/sample" \
      --run-command 'chmod 0700 /usr/local/sbin/guest-runner.sh && mv /usr/local/sbin/guest-runner.sh /usr/local/sbin/honeypot-guest-runner' \
      --run-command 'chmod 0500 /usr/local/sbin/guest-pe-forensics.py && mv /usr/local/sbin/guest-pe-forensics.py /usr/local/sbin/honeypot-pe-forensics' \
      --run-command 'chmod 0500 /usr/local/sbin/guest-payload-classifier.py && mv /usr/local/sbin/guest-payload-classifier.py /usr/local/sbin/honeypot-payload-classifier' \
      --run-command 'chmod 0500 /usr/local/sbin/guest-clean-strings.py && mv /usr/local/sbin/guest-clean-strings.py /usr/local/sbin/honeypot-clean-strings' \
      --run-command 'chmod 0500 /usr/local/sbin/guest-interact.py && mv /usr/local/sbin/guest-interact.py /usr/local/sbin/honeypot-interact' \
      --write "/etc/honeypot-sandbox-windows-mode:$windows_mode" \
      --write "/etc/honeypot-sandbox-network-mode:$network_mode" \
      "${run_config_args[@]}" \
      "${tools_args[@]}" \
      "${live_args[@]}" \
      --run-command "ln -sf /etc/systemd/system/linux-runner.service /etc/systemd/system/$runner_target.wants/linux-runner.service" \
      --run-command 'rm -f /etc/machine-id && touch /etc/machine-id' \
      --run-command 'rm -rf /var/lib/cloud/instance /var/lib/cloud/instances'
  fi

  # libguestfs may replace the overlay inode during customization, so explicitly
  # restore the narrow per-file ACL after it finishes instead of relying only on
  # the overlay directory's default ACL.
  setfacl -m "u:${qemu_user}:rw" "$overlay"
fi
touch "$result/console.log"
setfacl -m "u:${qemu_user}:rwx" "$result"
setfacl -m "u:${qemu_user}:rw" "$result/console.log"

# Capture on the host bridge, filtered to this job's fixed MAC. The guest never
# receives packet-capture access and cannot alter the root-owned PCAP.
# #3985: bounded too -- 2,000,000 packets (override with SANDBOX_PCAP_MAX_PACKETS) and,
# #5273, 8 GiB (SANDBOX_PCAP_MAX_BYTES). tcpdump then exits cleanly, the file keeps
# everything captured up to the cap and report.json says that it was cut.
tcpdump -i virbr-hpsbx -U -n -s 0 -c "$pcap_max_packets" -w "$result/network.pcap" "ether host $mac" \
  >"$result/tcpdump.log" 2>&1 &
pcap_pid=$!
watch_capture_size "$pcap_pid" "$result/network.pcap" "$pcap_max_bytes" &
pcap_watch_pid=$!
# #4047: a second, raw capture on every interface, filtered to the sandbox
# subnet only, so "zero egress" is something the evidence shows rather than
# something the absence of uplink rules implies. Bounded: 256-byte snaplen
# and 200,000 packets (about 60 MiB) per run. The full frames are already in
# network.pcap above.
egress_cap=200000
tcpdump -i any -U -n -s 256 -c "$egress_cap" -w "$result/egress-any.pcap" "$egress_filter" \
  >"$result/tcpdump-egress.log" 2>&1 &
egress_pid=$!
# #4369: Suricata reads network.pcap as it grows, in a container with no network
# and no capabilities (sbx_ids.py says why it never opens an interface). Started
# here so its rules are loaded while INetSim, the gateway and the guest come up.
if [[ ${SANDBOX_IDS:-1} != 0 && -f $script_dir/ids/sbx_ids.py ]]; then
  ids_t0=$(date +%s%N)
  python3 -I "$script_dir/ids/sbx_ids.py" follow --pcap "$result/network.pcap" --out "$result/ids" \
    --home-net 198.18.0.2 --name "$job" --route linux-sandbox >"$result/ids-follow.json" 2>"$result/ids-follow.log" &
  ids_pid=$!
  ids_spawn_ms=$((($(date +%s%N) - ids_t0) / 1000000))
fi
sleep 1
kill -0 "$pcap_pid" 2>/dev/null || {
  cat "$result/tcpdump.log" >&2; exit 1
}
kill -0 "$egress_pid" 2>/dev/null || {
  cat "$result/tcpdump-egress.log" >&2; exit 1
}

# #4041: INetSim answers the guest's DNS and HTTP/S at 198.18.0.1 for this job
# only. It runs on an internal macvlan over virbr-hpsbx (no route anywhere),
# and its logs land in this job's result directory.
if [[ $fake_internet == inetsim ]]; then
  printf 'starting-inetsim\n' >"$result/host-phase.txt"
  install -d -m 0700 -o root -g root "$result/inetsim"
  # A container left behind by a killed run would hold 198.18.0.1.
  INETSIM_LOG_DIR=/nonexistent docker compose -p honeypot-linux-inetsim -f "$inetsim_compose" down --timeout 5 >/dev/null 2>&1 || true
  INETSIM_LOG_DIR="$result/inetsim" docker compose -p honeypot-linux-inetsim \
    -f "$inetsim_compose" up -d >"$result/inetsim-compose.log" 2>&1 || {
      cat "$result/inetsim-compose.log" >&2
      exit 1
    }
  inetsim_up=true
  sleep 3
  [[ $(docker inspect -f '{{.State.Running}}' sbx-linux-inetsim 2>/dev/null) == true ]] || {
    docker logs sbx-linux-inetsim >>"$result/inetsim-compose.log" 2>&1 || true
    echo "INetSim did not start; see $result/inetsim-compose.log" >&2
    exit 1
  }
fi

if [[ $run_net != isolated ]]; then
  printf 'starting-gateway\n' >"$result/host-phase.txt"
  # #4641: the worker holds a real-network job back while the Windows route holds the
  # egress gateway; the wait here only covers the two starting at the same moment.
  gateway_args=(up linux --mode "$run_net" --job "$job" --result-dir "$result" --cap-seconds 330 --wait-busy 600)
  [[ $run_tls == true ]] && gateway_args+=(--tls-intercept)
  $netgw_probe && gateway_args+=(--allow-unproven)
  [[ $run_net == tor ]] && gateway_args+=(--tor-country "$run_tor_country")
  python3 -I "$netgw_py" "${gateway_args[@]}" >"$result/netgw-up.log" 2>&1 || {
    cat "$result/netgw-up.log" >&2
    echo "the $run_net gateway did not come up (see $result/netgw-up.log); refusing to boot a guest" >&2
    exit 1
  }
  gateway_up=true
fi

# #4220: a display only when the run asked for live video: VNC on loopback
# (the live bridge is the only client), a plain VGA head for the console.
# #4338: a manual or hybrid session runs up to its cap; the host deadline follows.
host_window=240
((live_window + 120 > host_window)) && host_window=$((live_window + 120))
# #4182: the desktop needs about a minute for firmware, boot and the session
# before the window starts.
if [[ $guest_kind == desktop ]]; then
  ((${duration:-120} + 180 > host_window)) && host_window=$((${duration:-120} + 180))
  ((live_window + 180 > host_window)) && host_window=$((live_window + 180))
fi
# #4182: TCG (no KVM for arm64) boots the firmware, kernel and systemd in about
# two minutes before the window starts.
if [[ $guest_kind == arm64 ]]; then
  ((${duration:-120} + 300 > host_window)) && host_window=$((${duration:-120} + 300))
fi
# #4182: the Android guest boots in about a minute; install and collection add two.
if [[ $guest_kind == android ]]; then
  ((${duration:-120} + 300 > host_window)) && host_window=$((${duration:-120} + 300))
fi
graphics_args=(--graphics none --video none)
$live_video && graphics_args=(--graphics "vnc,listen=127.0.0.1" --video vga)
printf 'starting-guest\n' >"$result/host-phase.txt"
domain_xml=
if [[ $guest_kind == desktop ]]; then
  # #4182: the persona's hardware (SMBIOS, disk model, e1000e with a Dell
  # OUI, KVM signature and hypervisor bit hidden), UEFI boot from the disk.
  # VNC on loopback only for live video; the USB tablet only with analyst
  # control. Same network, nwfilter, serial log and watchdog as below.
  render="$script_dir/linux-desktop/render-linux-domain.py"
  [[ -f $render ]] || render="$script_dir/render-linux-domain.py"
  # #4182: SMBIOS type 0 as a binary table (no "virtual machine" BIOS bit), in
  # a usr_t directory QEMU may read.
  render_args=(--persona "$desktop_persona" --name "$vm" --disk "$overlay" --mac "$mac" --network honeypot-sandbox
    --filterref honeypot-sandbox-strict --console "$result/console.log" --memory-mib "$memory_mb"
    --type0-file /usr/local/share/apiary-sandbox/smbios/ubuntu-desktop-type0.bin)
  $live_video && render_args+=(--vnc)
  ((live_interactive)) && render_args+=(--tablet)
  domain_xml=$(mktemp /run/honeypot-sandbox-domain.XXXXXX.xml)
  python3 -I "$render" "${render_args[@]}" >"$domain_xml"
  cp -- "$domain_xml" "$result/domain-rendered.xml"
  virsh create "$domain_xml" >/dev/null
elif [[ $guest_kind == android ]]; then
  # #4182: the emulator in its own network namespace, whose only link is a
  # veth port on this bridge with the guest's address and this job's MAC.
  bash "$script_dir/linux-android/android-guest.sh" run --job "$job" --mac "$mac" --sample "$sample" --result "$result" \
    --duration "${duration:-120}" --interactivity "${interactivity:-default}" ${run_id:+--run-id "$run_id"} \
    ${recording_expires_at:+--expires-at "$recording_expires_at"} "${android_probe_args[@]}" >"$result/android-guest.log" 2>&1 &
  android_pid=$!
  for _ in $(seq 1 30); do
    ip -o link show "hpv$android_short" >/dev/null 2>&1 && break
    sleep 1
  done
elif [[ $guest_kind == arm64 ]]; then
  # #4182: the persona's Ampere Altra identity, SATA disk, e1000e with the
  # persona's OUI on the same network and nwfilter, PL011 console log.
  render="$script_dir/linux-arm/render-arm-domain.py"
  domain_xml=$(mktemp /run/honeypot-sandbox-domain.XXXXXX.xml)
  python3 -I "$render" --persona "$arm_persona" --name "$vm" --disk "$overlay" --mac "$mac" --network honeypot-sandbox \
    --filterref honeypot-sandbox-strict --console "$result/console.log" --memory-mib "$memory_mb" \
    --type0-file /usr/local/share/apiary-sandbox/smbios/debian-arm64-type0.bin >"$domain_xml"
  cp -- "$domain_xml" "$result/domain-rendered.xml"
  virsh create "$domain_xml" >/dev/null
else
  virt-install --name "$vm" --import --transient --noautoconsole \
    --memory "$memory_mb" --vcpus 2 --cpu host-model,disable=vmx --osinfo ubuntu24.04 \
    --boot "kernel=$kernel,initrd=$initrd,kernel_args=root=LABEL=cloudimg-rootfs ro console=tty1 console=ttyS0" \
    --disk "path=$overlay,format=qcow2,bus=sata,cache=none" \
    --network "network=honeypot-sandbox,model=virtio,mac=$mac,filterref.filter=honeypot-sandbox-strict" \
    "${graphics_args[@]}" --sound none \
    --channel none --controller usb,model=none --memballoon none --rng none \
    --features vmport.state=off \
    --watchdog itco,action=poweroff --events on_reboot=destroy,on_crash=destroy \
    --serial "file,path=$result/console.log"
fi
# #4047: no device the guest does not need. --channel none drops the
# org.qemu.guest_agent.0 virtio-serial port virt-install adds by default (a
# guest-writable channel into libvirtd); no USB controller, balloon, vmport
# or virtio-rng (the 6.8 guest kernel seeds its CRNG from RDRAND/RDSEED: "crng
# init done" at 0.02 s). The q35 chipset's iTCO watchdog and PS/2 controller
# cannot be removed; the watchdog powers the guest off instead of resetting
# it, and a guest-initiated reboot or crash ends the job instead of re-running.
# Captured first: under pipefail, `virsh | awk '...; exit'` dies on SIGPIPE and
# set -e would end the job right here.
iflist=$(virsh domiflist "$vm" 2>/dev/null || true)
guest_tap=$(awk '$3 == "honeypot-sandbox" {print $1; exit}' <<<"$iflist")
[[ $guest_kind == android ]] && guest_tap="hpv$android_short"
ip -o link show >"$result/interfaces-at-boot.txt" 2>/dev/null || true
# #4568: the guest's CPU and memory every 2 s for the replay's timeline, on every
# run (android-guest.sh samples the emulator's processes itself).
if [[ $guest_kind != android && -f $live_dir/live_feed.py ]]; then
  python3 -I "$live_dir/live_feed.py" stats --domain "$vm" --out "$result/stats.jsonl" >/dev/null 2>"$result/stats.log" &
  stats_pid=$!
fi

if $live_video && [[ -f $live_dir/recorder.py ]]; then
  python3 -I "$live_dir/recorder.py" run --domain "$vm" --out "$result/screen.webm" \
    --max-seconds $(((live_window > duration ? live_window : duration) + 120)) --job "$job" --run-id "$run_id" \
    ${recording_expires_at:+--expires-at "$recording_expires_at"} >"$result/recording-run.json" 2>"$result/recording.log" &
  recorder_pid=$!
  if [[ -n $run_id ]]; then
    # #4338: the live sources live_feed.py reads, and the control facts.
    mitm_flows=
    [[ $run_net == mitm || $run_tls == true ]] && mitm_flows="$result/netgw/mitm/flows.jsonl"
    feeds_json=$(jq -cn --arg pcap "$result/network.pcap" --arg console "$result/console.log" --arg mitm "$mitm_flows" \
      --arg actions "$result/actions.jsonl" --arg domain "$vm" --arg eve "${ids_pid:+$result/ids/eve.json}" \
      '{pcap: $pcap, console: $console, mitm: $mitm, actions: $actions, stats_domain: $domain, guest_net: "198.18.0.2", eve: $eve}')
    control_json=$(jq -cn --arg mode "$control_mode" --argjson duration "$duration" --argjson extend "$extend_max" \
      --argjson idle "$idle_fallback" --argjson boot "$boot_allowance" --argjson started "$(date +%s)" \
      '{control_mode: $mode, duration: $duration, extend_max: $extend, idle_fallback: $idle, boot_allowance: $boot, started: $started}')
    python3 -I "$live_dir/live_common.py" publish --route linux-sandbox --run-id "$run_id" --job "$job" \
      --domain "$vm" --interactive "$live_interactive" --ends-by $(($(date +%s) + host_window)) \
      --feeds-json "$feeds_json" --control-json "$control_json" && live_published=true
    if $live_published && [[ -f $live_dir/live_control.py ]]; then
      python3 -I "$live_dir/live_control.py" serve --route linux-sandbox --run-id "$run_id" --domain "$vm" \
        --control-mode "$control_mode" --duration "$duration" --extend-max "$extend_max" \
        --idle-fallback "$idle_fallback" --boot-allowance "$boot_allowance" --actions "$result/actions.jsonl" \
        >"$result/live-control.log" 2>&1 &
      control_pid=$!
    fi
  fi
elif $live_video; then
  echo "live video requested but the live view is not installed ($live_dir)" >"$result/recording.log"
fi

printf 'waiting-for-guest\n' >"$result/host-phase.txt"
deadline=$((SECONDS + host_window))
guest_alive() {
  if [[ $guest_kind == android ]]; then kill -0 "$android_pid" 2>/dev/null; else virsh domstate "$vm" >/dev/null 2>&1; fi
}
while guest_alive && ((SECONDS < deadline)); do
  sleep 2
done
if [[ $guest_kind == android ]] && guest_alive; then
  echo "Android guest exceeded host deadline; stopping it" >"$result/host-timeout.txt"
  printf 'host-timeout\n' >"$result/host-phase.txt"
  kill -TERM "$android_pid" 2>/dev/null || true
  wait "$android_pid" 2>/dev/null || true
elif [[ $guest_kind == android ]]; then
  wait "$android_pid" 2>/dev/null || true
fi
android_pid=
if [[ $guest_kind != android ]] && virsh domstate "$vm" >/dev/null 2>&1; then
  echo "VM exceeded host deadline; forcing shutdown" >"$result/host-timeout.txt"
  virsh domstate "$vm" --reason >"$result/domain-state.txt" 2>&1 || true
  virsh dominfo "$vm" >"$result/domain-info.txt" 2>&1 || true
  virsh dumpxml "$vm" >"$result/domain.xml" 2>&1 || true
  virsh qemu-monitor-command "$vm" --hmp "info status" >"$result/qemu-status.txt" 2>&1 || true
  printf 'host-timeout\n' >"$result/host-phase.txt"
  virsh destroy "$vm" >/dev/null
fi
stop_live
stop_capture
stop_gateway
stop_inetsim
stop_ids
summarize_egress

if [[ -f /var/log/libvirt/qemu/$vm.log ]]; then
  tail -c 65536 "/var/log/libvirt/qemu/$vm.log" >"$result/qemu.log" 2>/dev/null || true
fi

# #87: the Windows sandbox gets Zeek's conn/dns/http/ssl/files logs (albeit
# live, on the bridge, via docker-compose.sandbox.yml -- see #510 for why
# that path is currently unwired); the Linux/Wine sandbox produced pcap and
# nothing else, so the two sandboxes gave different evidence for the same
# sample class. Offline zeek on the finished network.pcap fits this script's
# own "nothing touches the job while it runs" design better than a live
# sniffer container would, and needs no extra NET_ADMIN/NET_RAW grant.
# JSON logging (not Zeek's tab-separated default) matches what this
# repo's other Zeek consumer (generate_report.py's read_jsonl()) already
# expects, so a future dashboard-side reader doesn't have to special-case
# format per sandbox. Best-effort: a missing docker daemon or a corrupt
# pcap must not fail an otherwise-complete detonation over one derived
# artifact -- report.json below has nothing that depends on this.
mkdir -p "$result/zeek_logs"
if command -v docker >/dev/null 2>&1 && [[ -s $result/network.pcap ]]; then
  docker run --rm --ulimit "fsize=$zeek_max_bytes" -v "$result:/data" zeek/zeek:9.0.1@sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0 \
    zeek -r /data/network.pcap \
    -e 'redef Log::default_logdir = "/data/zeek_logs"; redef LogAscii::use_json = T;' \
    local >"$result/zeek.log" 2>&1 || echo "zeek offline processing failed" >&2
fi

if [[ $guest_kind != android ]]; then
  virt-copy-out -a "$overlay" /var/lib/honeypot-result "$result"
  mv "$result/honeypot-result"/* "$result"/ 2>/dev/null || true
  rmdir "$result/honeypot-result" 2>/dev/null || true
fi
printf '%s  %s\n' "$hash" "$(basename "$sample")" >"$result/submitted.sha256"
# #4568: the sources the run's replay is recorded from (sandbox/live/linux_replay.py,
# called by worker.sh after the export): only files of this result directory.
replay_feeds='{}'
for pair in pcap:network.pcap eve:ids/eve.json mitm:netgw/mitm/flows.jsonl actions:actions.jsonl stats_log:stats.jsonl; do
  [[ -f $result/${pair#*:} && ! -L $result/${pair#*:} ]] || continue
  replay_feeds=$(jq -c --arg k "${pair%%:*}" --arg v "$result/${pair#*:}" '. + {($k): $v}' <<<"$replay_feeds")
done
# The serial console carries the guest monitor's events only when the run had live video.
if $live_video && [[ -f $result/console.log ]]; then
  replay_feeds=$(jq -c --arg v "$result/console.log" '. + {console: $v}' <<<"$replay_feeds")
fi
jq -n --arg run_id "$run_id" --arg job "$job" --argjson interactive "$live_interactive" --arg control_mode "$control_mode" \
  --argjson feeds "$replay_feeds" \
  '{version: 1, route: "linux-sandbox", run_id: $run_id, job: $job, interactive: ($interactive == 1), control: {control_mode: $control_mode}, feeds: $feeds}' \
  >"$result/replay-state.json" || true
jq -n \
  --arg job "$job" --arg sha256 "$hash" --arg sample "$(basename "$sample")" \
  --arg completed_at "$(date -u +%FT%TZ)" \
  --arg exit_status "$(if [[ -f $result/host-timeout.txt ]]; then printf host-timeout; else cat "$result/exit-status.txt" 2>/dev/null || printf guest-no-result; fi)" \
  --arg network "$network_mode" --arg fake_internet "$fake_internet" --arg run_net "$run_net" --arg guest_kind "$guest_kind" \
  --slurpfile egress "$result/egress-summary.json" \
  --argjson evidence_cut "$(evidence_cut)" \
  '{version:1,evidence_cut:$evidence_cut,job:$job,sha256:$sha256,sample:$sample,completed_at:$completed_at,exit_status:$exit_status,network:$network,network_mode:$run_net,fake_internet:$fake_internet,guest_image:(if $guest_kind == "desktop" then "ubuntu-desktop" elif $guest_kind == "arm64" then "debian-arm64" elif $guest_kind == "android" then "android14" else "ubuntu-noble" end),overlay_destroyed:true,egress:$egress[0]}' \
  >"$result/report.json"
setfacl -b "$result" "$result/console.log" 2>/dev/null || true
chmod -R go-rwx "$result"
echo "Analysis complete: $result"
echo "RESULT_DIR=$result"
