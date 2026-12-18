#!/usr/bin/env bash
set -uo pipefail

result=/var/lib/honeypot-result
sample=/opt/honeypot/input/sample
pcap_pid=
stop_instrumentation() {
  if [[ -n ${pcap_pid:-} ]]; then
    kill -INT "$pcap_pid" >/dev/null 2>&1 || true
    wait "$pcap_pid" 2>/dev/null || true
  fi
}
trap stop_instrumentation EXIT
mkdir -p "$result"
chmod 0700 "$result"
install -d -m 0700 -o 0 -g 0 "$result/trace"
exec >"$result/runner.log" 2>&1

date -u +%FT%TZ >"$result/started-at.txt"
# #4182: on the desktop image the sample's user is the persona lightdm logs in
# (uid 1000 with a real name), not the console image's uid 1500 "sandbox".
desktop=false
sbx_user=sandbox
sbx_uid=1500
sbx_home=/home/sandbox
# #4182: a headless persona image (the Debian ARM server) names its user in
# /etc/honeypot-sandbox-user (written by the host per run); the sample runs as
# that account instead of a "sandbox" user.
persona_user=$(head -n 1 /etc/honeypot-sandbox-user 2>/dev/null | tr -cd 'a-z0-9_-')
if [[ -n $persona_user ]] && id -u "$persona_user" >/dev/null 2>&1; then
  sbx_user=$persona_user
  sbx_uid=$(id -u "$persona_user")
  sbx_home=$(getent passwd "$persona_user" | cut -d: -f6)
fi
autologin=$(sed -n 's/^autologin-user=//p' /etc/lightdm/lightdm.conf.d/*.conf 2>/dev/null | head -n 1)
if [[ -n $autologin ]] && id -u "$autologin" >/dev/null 2>&1; then
  desktop=true
  sbx_user=$autologin
  sbx_uid=$(id -u "$autologin")
  sbx_home=$(getent passwd "$autologin" | cut -d: -f6)
fi
iface=$(ip -o link show | awk -F': ' '$2 != "lo" {sub(/@.*/, "", $2); print $2; exit}')
# On the desktop NetworkManager brings the wired profile up (198.18.0.2/24,
# gateway and DNS 198.18.0.1, the same addresses as below); the runner only
# steps in when it has not done so within 30 s.
if $desktop && systemctl is-active --quiet NetworkManager; then
  for _ in $(seq 1 30); do
    ip -o -4 address show dev "$iface" 2>/dev/null | grep -q ' 198\.18\.0\.2/' && break
    sleep 1
  done
  ip -o -4 address show dev "$iface" 2>/dev/null | grep -q ' 198\.18\.0\.2/' && iface=
fi
if [[ -n $iface ]]; then
  ip link set "$iface" up
  ip address flush dev "$iface"
  ip address add 198.18.0.2/24 dev "$iface"
  # #4041: in isolated mode INetSim owns 198.18.0.1. A default route to it
  # puts a sample's direct-IP connection attempts on the wire, where the host
  # capture records them; INetSim's namespace has no route onward, so they
  # end there. Controlled mode keeps its existing proxy-only setup.
  if [[ $(cat /etc/honeypot-sandbox-network-mode 2>/dev/null || printf isolated) != controlled ]]; then
    ip route replace default via 198.18.0.1 dev "$iface"
  fi
fi
if ! $desktop || [[ -n $iface ]]; then
  rm -f /etc/resolv.conf
  printf 'nameserver 198.18.0.1\noptions attempts:1 timeout:2\n' >/etc/resolv.conf
fi
# #4182: the sample starts once the persona's desktop session is up.
gui_env=()
if $desktop; then
  for _ in $(seq 1 120); do
    [[ -S /tmp/.X11-unix/X0 ]] && pgrep -u "$sbx_uid" -x xfce4-session >/dev/null && break
    sleep 1
  done
  if pgrep -u "$sbx_uid" -x xfce4-session >/dev/null; then
    date -u +%FT%TZ >"$result/session-ready.txt"
    sleep 5 # panel, desktop and autostart settle
  else
    echo "desktop session of $sbx_user did not start" >"$result/session-ready.txt"
  fi
  gui_env=(DISPLAY=:0 XAUTHORITY="$sbx_home/.Xauthority" XDG_RUNTIME_DIR="/run/user/$sbx_uid"
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$sbx_uid/bus" XDG_SESSION_TYPE=x11 XDG_CURRENT_DESKTOP=XFCE)
fi
tcpdump -i any -U -n -s 0 -w "$result/guest-network.pcap" \
  >"$result/guest-tcpdump.log" 2>&1 &
pcap_pid=$!
sleep 1
sha256sum "$sample" >"$result/sample.sha256"
file -b "$sample" >"$result/file-type.txt"
md5sum "$sample" >"$result/sample.md5"
sha1sum "$sample" >"$result/sample.sha1"
uname -a >"$result/kernel.txt"
find /etc /home /opt /tmp /var/tmp -xdev -printf '%p\t%s\t%T@\n' 2>/dev/null | sort >"$result/files-before.tsv"
ps auxww >"$result/processes-before.txt"
ss -H -t -u -n -a -p >"$result/sockets-before.txt" 2>&1 || true

chown "$sbx_uid:$sbx_uid" "$sample"
file_type=$(cat "$result/file-type.txt")
python3 /usr/local/sbin/honeypot-payload-classifier "$sample" >"$result/classification.json" \
  2>"$result/classification-error.txt" || true
kind=$(jq -r '.code // "binary"' "$result/classification.json" 2>/dev/null || printf binary)
platform=$(jq -r '.platform // "Unknown"' "$result/classification.json" 2>/dev/null || printf Unknown)
analysis_path=$(jq -r '.analysis_path // "Static metadata"' "$result/classification.json" 2>/dev/null || printf 'Static metadata')
printf '%s\n' "$platform" >"$result/platform.txt"
printf '%s\n' "$analysis_path" >"$result/analysis-path.txt"

# Baseline static collection applies to every type, not only PE files.
chmod 0400 "$sample"
# #530: honeypot-clean-strings (guest-clean-strings.py) filters out
# punctuation-only fragments GNU `strings -a` lets through -- see its own
# header comment. -n 4 matches dashboard/payload_analysis.go's own minLen so
# the two independently-run extractors stay in sync (was -n 5 here, -n 4
# there).
timeout 30s strings -a -n 4 "$sample" 2>/dev/null | honeypot-clean-strings | head -n 4000 >"$result/strings-ascii.txt" || true
timeout 30s strings -a -e l -n 4 "$sample" 2>/dev/null | honeypot-clean-strings | head -n 4000 >"$result/strings-utf16le.txt" || true
timeout 30s exiftool "$sample" >"$result/exiftool.txt" 2>&1 || true

# #4102: run options written by run-linux-sample.sh. Absent means the defaults
# this runner always used (120 s window, the sample as uid 1500 at its own path).
run_config=/etc/honeypot-sandbox-run.json
has_run_config=false
window=120
start_location=home
change_extension=false
hide_source=false
elevate=false
command_line=""
locale=default
capture_name=""
interactivity=default
target_kind=file
target_url=
target_browser=
if [[ -r $run_config ]] && jq -e '.version == 1' "$run_config" >/dev/null 2>&1; then
  has_run_config=true
  window=$(jq -r '.duration_seconds // 120' "$run_config")
  # run-linux-sample.sh already bounds it (200 s, 360 s for the netgw gate's probe, #4543):
  # a lower cap here silently turned the gate's 300 s window into 120 s.
  [[ $window =~ ^[0-9]+$ ]] && ((window >= 30 && window <= 360)) || window=120
  start_location=$(jq -r '.start_location // "home"' "$run_config")
  change_extension=$(jq -r '.change_extension // false' "$run_config")
  hide_source=$(jq -r '.hide_source // false' "$run_config")
  elevate=$(jq -r '.elevate // false' "$run_config")
  command_line=$(jq -r '.command_line // ""' "$run_config")
  locale=$(jq -r '.locale // "default"' "$run_config")
  capture_name=$(jq -r '.capture_name // ""' "$run_config")
  interactivity=$(jq -r '.interactivity // "default"' "$run_config")
  # #4221/#4182: a URL run opens the URL in the desktop's browser.
  target_kind=$(jq -r '.target.kind // "file"' "$run_config")
  target_url=$(jq -r '.target.url // ""' "$run_config")
  target_browser=$(jq -r '.target.browser // "firefox"' "$run_config")
  # #4338: the run's automation profile, for the desktop interaction.
  jq -e '.automation | type == "object"' "$run_config" >/dev/null 2>&1 &&
    jq -c '.automation' "$run_config" >/run/honeypot-automation.json
  # #4338: manual and hybrid runs: the window is the session cap (duration
  # plus the most time the analyst may add); the host ends it earlier with
  # the stop key, which the monitor turns into the end of the sample window.
  control_mode=$(jq -r '.control_mode // ""' "$run_config")
  live_window=$(jq -r '.live_window_seconds // 0' "$run_config")
  if [[ $control_mode == manual || $control_mode == hybrid ]] && [[ $live_window =~ ^[0-9]+$ ]] && ((live_window >= 30 && live_window <= 900)); then
    window=$live_window
  fi
fi
control_mode=${control_mode:-}
windows_mode=$(cat /etc/honeypot-sandbox-windows-mode 2>/dev/null || printf static)
network_mode=$(cat /etc/honeypot-sandbox-network-mode 2>/dev/null || printf isolated)
[[ $windows_mode == static || $windows_mode == wine ]] || windows_mode=static
[[ $network_mode == isolated || $network_mode == controlled ]] || network_mode=isolated
proxy_env=()
if [[ $network_mode == controlled ]]; then
  proxy_env=(
    HTTP_PROXY=http://198.18.0.1:3128 HTTPS_PROXY=http://198.18.0.1:3128
    http_proxy=http://198.18.0.1:3128 https_proxy=http://198.18.0.1:3128
    NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
  )
fi

configure_wine_proxy() {
  [[ $network_mode == controlled ]] || return 0
  setpriv --reuid="$sbx_uid" --regid="$sbx_uid" --init-groups --no-new-privs \
    env HOME="$sbx_home" WINEPREFIX="$sbx_home/.wine" WINEDEBUG=-all \
    wine reg add 'HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings' \
    /v ProxyEnable /t REG_DWORD /d 1 /f >/dev/null 2>&1 || true
  setpriv --reuid="$sbx_uid" --regid="$sbx_uid" --init-groups --no-new-privs \
    env HOME="$sbx_home" WINEPREFIX="$sbx_home/.wine" WINEDEBUG=-all \
    wine reg add 'HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings' \
    /v ProxyServer /t REG_SZ /d 198.18.0.1:3128 /f >/dev/null 2>&1 || true
}

if [[ $kind == pe-exe || $kind == pe-dll ]]; then
  timeout 30s python3 /usr/local/sbin/honeypot-pe-forensics "$sample" \
    >"$result/pe-forensics.json" 2>"$result/pe-forensics-error.txt" || true
  timeout 30s objdump -x "$sample" 2>&1 | head -c 262144 >"$result/pe-objdump.txt" || true
  timeout 30s osslsigncode verify -in "$sample" >"$result/authenticode.txt" 2>&1 || true
fi

# #4102: where the sample runs from, and the name it runs under.
run_dir=/opt/honeypot/input
run_uid=$sbx_uid
run_user=$sbx_user
run_home=$sbx_home
sample_name=$(basename "$sample")
extension_changed=false
# #4182: a document the desktop opens in LibreOffice needs its own extension
# (the classifier names it from the package's parts).
doc_ext=$(jq -r '.extension // ""' "$result/classification.json" 2>/dev/null || true)
[[ $doc_ext =~ ^\.[a-z]{3,4}$ ]] || doc_ext=
if $desktop && [[ $kind == odf || $kind == ooxml ]] && ! $has_run_config; then
  # Without run options a document lands where a browser would have saved it.
  install -d -o "$sbx_uid" -g "$sbx_uid" "$sbx_home/Downloads"
  install -m 0644 -o "$sbx_uid" -g "$sbx_uid" "$sample" "$sbx_home/Downloads/document$doc_ext"
  sample="$sbx_home/Downloads/document$doc_ext"
  run_dir="$sbx_home/Downloads"
  cd "$run_dir" || true
fi
if $has_run_config && [[ $target_kind != url ]]; then
  case $start_location in
    home) start_dir=$sbx_home ;;
    desktop) start_dir=$sbx_home/Desktop ;;
    downloads) start_dir=$sbx_home/Downloads ;;
    appdata) start_dir=$sbx_home/.config ;;
    temp) start_dir=/tmp ;;
    system) start_dir=/usr/local/bin ;;
    root) start_dir=/ ;;
    *) start_dir=$sbx_home ;;
  esac
  case $kind in
    elf-exe) ext=.elf ;;
    shell) ext=.sh ;;
    python) ext=.py ;;
    javascript | jscript) ext=.js ;;
    php) ext=.php ;;
    pe-exe) ext=.exe ;;
    pe-dll) ext=.dll ;;
    vbscript) ext=.vbs ;;
    batch) ext=.bat ;;
    powershell) ext=.ps1 ;;
    odf | ooxml) ext=$doc_ext ;;
    *) ext= ;;
  esac
  stem=$capture_name
  if [[ -n $capture_name && $capture_name == *.* && ${capture_name%.*} != "" ]]; then
    stem=${capture_name%.*}
  fi
  if [[ $hide_source == true ]]; then
    sample_name="sample$ext"
  elif [[ $change_extension == true ]]; then
    sample_name="${stem:-sample}$ext"
  else
    sample_name=${capture_name:-sample}
  fi
  sample_name=$(printf '%s' "$sample_name" | tr -cd 'A-Za-z0-9._-' | cut -c1-128)
  [[ -n $sample_name && $sample_name != .* ]] || sample_name=sample
  extension_changed=false
  [[ $change_extension == true && -n $ext ]] && extension_changed=true
  if [[ $elevate == true ]]; then
    run_uid=0
    run_user=root
    run_home=/root
  fi
  if [[ ! -d $start_dir ]]; then
    mkdir -p "$start_dir"
    chown "$sbx_uid:$sbx_uid" "$start_dir"
  fi
  run_dir=$start_dir
  # The copy is the sample the run executes. The original stays where the
  # host put it, root-only.
  if [[ $elevate == true ]]; then
    install -m 0500 -o 0 -g 0 "$sample" "$run_dir/$sample_name"
  else
    install -m 0500 -o "$sbx_uid" -g "$sbx_uid" "$sample" "$run_dir/$sample_name"
  fi
  sample="$run_dir/$sample_name"
  cd "$run_dir" || true
fi

# #4102: the command line as argv, split the way the host validated it (shlex,
# no shell). Empty when no command line was given.
argv=()
argv_json='[]'
if [[ -n $command_line ]]; then
  argv_json=$(python3 -I -c 'import json, shlex, sys; print(json.dumps(shlex.split(sys.argv[1])))' "$command_line") || argv_json='[]'
  mapfile -t argv < <(python3 -I -c 'import shlex, sys; print("\n".join(shlex.split(sys.argv[1])))' "$command_line")
fi

runner=()
wine_route=false
gui_app=false
# #4221/#4182: a URL run: the browser opens the URL; there is no sample to run.
if [[ $target_kind == url && $target_url =~ ^https?:// ]] && $desktop; then
  case $target_browser in
    chrome)
      runner=(google-chrome --no-default-browser-check --new-window "$target_url")
      printf 'browser-chrome\n' >"$result/execution-mode.txt"
      ;;
    *)
      runner=(firefox --new-window "$target_url")
      printf 'browser-firefox\n' >"$result/execution-mode.txt"
      ;;
  esac
  printf '%s\n' "$target_url" >"$result/target-url.txt"
  gui_app=true
  kind=url
fi
wine_sample='Z:\opt\honeypot\input\sample'
case "$kind" in
  url) ;;
  odf | ooxml)
    if $desktop; then
      # #4182: the document opens in LibreOffice in the persona's session; its
      # macros run when the (simulated or live) user enables them.
      runner=(libreoffice --norestore "$sample")
      gui_app=true
      printf 'libreoffice-desktop\n' >"$result/execution-mode.txt"
    else
      printf 'static-policy\n' >"$result/execution-mode.txt"
    fi
    ;;
  pe-exe)
    if [[ $windows_mode == wine ]]; then
      runner=(wine "$sample")
      wine_route=true
      printf 'wine-pe\n' >"$result/execution-mode.txt"
    else
      printf 'static-policy\n' >"$result/execution-mode.txt"
    fi
    ;;
  pe-dll)
    if [[ $windows_mode == wine ]]; then
      dll_entry=$(jq -r '
        ([.exports[]? | select(startswith("ordinal:") | not)] | first) //
        ([.exports[]? | select(startswith("ordinal:")) | sub("^ordinal:"; "#")] | first) //
        "#1"
      ' "$result/pe-forensics.json" 2>/dev/null || printf '#1')
      runner=(wine rundll32.exe "${wine_sample},${dll_entry}")
      wine_route=true
      printf 'wine-pe-dll\n' >"$result/execution-mode.txt"
    else
      printf 'static-policy\n' >"$result/execution-mode.txt"
    fi
    ;;
  vbscript)
    if [[ $windows_mode == wine ]]; then
      runner=(wine cscript.exe //B //NoLogo "$wine_sample")
      wine_route=true
      printf 'wine-vbscript\n' >"$result/execution-mode.txt"
    else
      printf 'static-policy\n' >"$result/execution-mode.txt"
    fi
    ;;
  jscript)
    if [[ $windows_mode == wine ]]; then
      runner=(wine cscript.exe //B //NoLogo //E:JScript "$wine_sample")
      wine_route=true
      printf 'wine-jscript\n' >"$result/execution-mode.txt"
    else
      printf 'static-policy\n' >"$result/execution-mode.txt"
    fi
    ;;
  batch)
    if [[ $windows_mode == wine ]]; then
      runner=(wine cmd.exe /d /c "$wine_sample")
      wine_route=true
      printf 'wine-batch\n' >"$result/execution-mode.txt"
    else
      printf 'static-policy\n' >"$result/execution-mode.txt"
    fi
    ;;
  powershell)
    if [[ $windows_mode == wine ]]; then
      runner=(wine powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$wine_sample")
      wine_route=true
      printf 'wine-powershell\n' >"$result/execution-mode.txt"
    else
      printf 'static-policy\n' >"$result/execution-mode.txt"
    fi
    ;;
  shell)
    runner=(/bin/bash "$sample")
    printf 'bash\n' >"$result/execution-mode.txt"
    ;;
  python)
    runner=(/usr/bin/python3 "$sample")
    printf 'python3\n' >"$result/execution-mode.txt"
    ;;
  javascript)
    runner=(/usr/bin/node "$sample")
    printf 'nodejs\n' >"$result/execution-mode.txt"
    ;;
  php)
    runner=(/usr/bin/php "$sample")
    printf 'php-cli\n' >"$result/execution-mode.txt"
    ;;
  elf-exe)
    chmod 0500 "$sample"
    runner=("$sample")
    # #4041: a non-x86 ELF runs through the base image's qemu-user binfmt
    # handler (still inside this VM, same uid, same strace). Say so.
    # #4182: on the Debian ARM guest an aarch64 ELF is the native one.
    if grep -qE 'x86-64|80386' "$result/file-type.txt" && [[ $(uname -m) == x86_64 ]] ||
      grep -qE 'ARM aarch64' "$result/file-type.txt" && [[ $(uname -m) == aarch64 ]]; then
      printf 'linux-native\n' >"$result/execution-mode.txt"
    else
      printf 'linux-qemu-user\n' >"$result/execution-mode.txt"
    fi
    ;;
  *) printf 'static-unsupported-type\n' >"$result/execution-mode.txt" ;;
esac

if ((${#runner[@]})); then
  # argv is empty unless a run's command line was set above; the defaults keep
  # this tail valid under set -u when it is driven on its own.
  runner+=(${argv[@]+"${argv[@]}"})
  if $wine_route; then
    configure_wine_proxy
    runner=(xvfb-run -a -s '-screen 0 1024x768x24' "${runner[@]}")
  fi
  errexit_was_set=false
  case $- in *e*) errexit_was_set=true ;; esac
  set +e
  # #4227: "automated" interaction: a person at the console (a login on a
  # virtual terminal, typing through a virtual keyboard) for as long as the
  # sample runs. guest-interact.py says in its summary when it could not.
  interact_pid=
  monitor_pid=
  # #4338: the live monitor (processes, files, the host's control keys) on
  # runs with live video; its lines go to the serial console only.
  if [[ -e /etc/honeypot-sandbox-live-monitor && -x /usr/local/sbin/honeypot-monitor ]]; then
    monitor_args=(--out "$result" --sample-pid-file /run/honeypot-sample.pid)
    [[ ${control_mode:-} == manual ]] && monitor_args+=(--start-paused)
    python3 /usr/local/sbin/honeypot-monitor "${monitor_args[@]}" >"$result/monitor-stdout.txt" 2>&1 &
    monitor_pid=$!
    sleep 1
  fi
  # In manual and hybrid runs the interaction module is the automation the
  # analyst hands back to; manual runs start with it paused (the monitor
  # resumes it on the host's F14).
  # #4182: on the desktop a document or URL run gets the simulated user by
  # default (someone has to enable the macros or open the download); "off"
  # turns it off.
  desktop_default=false
  ${desktop:-false} && ${gui_app:-false} && [[ ${interactivity:-default} == default ]] && desktop_default=true
  if { [[ ${interactivity:-default} == automated || ${control_mode:-} == manual || ${control_mode:-} == hybrid ]] && [[ -x /usr/local/sbin/honeypot-interact || ${interactivity:-default} == automated ]]; } || $desktop_default; then
    interact_args=(--seconds "$((${window:-120} - 3))" --out "$result")
    if ${desktop:-false}; then
      interact_args+=(--desktop --user "${sbx_user:-sandbox}")
      [[ -s /run/honeypot-automation.json ]] && interact_args+=(--automation /run/honeypot-automation.json)
    fi
    python3 /usr/local/sbin/honeypot-interact "${interact_args[@]}" \
      >"$result/interaction-stdout.txt" 2>&1 &
    interact_pid=$!
    [[ ${control_mode:-} == manual ]] && kill -STOP "$interact_pid" 2>/dev/null
  fi
  # #4102: the window is the requested duration (120 s when no options), and
  # elevate runs the sample as root instead of uid 1500. no_new_privs stays on.
  drop=(setpriv --reuid="${sbx_uid:-1500}" --regid="${sbx_uid:-1500}" --init-groups --no-new-privs)
  if [[ ${run_uid:-${sbx_uid:-1500}} == 0 ]]; then
    drop=(setpriv --no-new-privs)
  fi
  # #4182: a browser or LibreOffice under full tracing crawls; for them the
  # trace keeps processes, network and the file calls that change things.
  strace_filter=()
  ${gui_app:-false} && strace_filter=(-e 'trace=%process,%network,openat,creat,unlink,unlinkat,rename,renameat,renameat2,chmod,fchmodat,mkdir,mkdirat,symlink,symlinkat')
  # #4568: the moment the sample (or the URL's browser) starts, the t0 of every
  # offset the run view shows.
  date -u +%FT%T.%3NZ >"$result/payload-started-at.txt"
  # #4338: in the background with its pid published, so the monitor can end
  # the window early on the host's stop key; the exit status is the same.
  timeout --signal=TERM --kill-after=10s "${window:-120}s" \
    strace -ff -tt -yy -s 512 ${strace_filter[@]+"${strace_filter[@]}"} -o "$result/trace/strace" -- \
    "${drop[@]}" \
    env HOME="${run_home:-${sbx_home:-/home/sandbox}}" USER="${run_user:-${sbx_user:-sandbox}}" LOGNAME="${run_user:-${sbx_user:-sandbox}}" \
    ${gui_env[@]+"${gui_env[@]}"} "${proxy_env[@]}" WINEPREFIX="${sbx_home:-/home/sandbox}/.wine" WINEDEBUG=-all \
    WINEDLLOVERRIDES=winemenubuilder.exe=d "${runner[@]}" \
    >"$result/stdout.txt" 2>"$result/stderr.txt" &
  sample_window_pid=$!
  printf '%s\n' "$sample_window_pid" >"${sample_pid_file:-/run/honeypot-sample.pid}" 2>/dev/null || true
  wait "$sample_window_pid"
  status=$?
  rm -f "${sample_pid_file:-/run/honeypot-sample.pid}" 2>/dev/null || true
  if [[ -n $interact_pid ]]; then
    kill -CONT "$interact_pid" 2>/dev/null
    kill -TERM "$interact_pid" 2>/dev/null
    wait "$interact_pid" 2>/dev/null
  fi
  if [[ -n $monitor_pid ]]; then
    # A last process scan sees what the sample left running.
    sleep 1
    kill -TERM "$monitor_pid" 2>/dev/null
    wait "$monitor_pid" 2>/dev/null
  fi
  $errexit_was_set && set -e
  if $wine_route; then
    setpriv --reuid="${sbx_uid:-1500}" --regid="${sbx_uid:-1500}" --init-groups --no-new-privs \
      env HOME="${sbx_home:-/home/sandbox}" WINEPREFIX="${sbx_home:-/home/sandbox}/.wine" wineserver -k >/dev/null 2>&1 || true
  fi
else
  : >"$result/stdout.txt"
  printf 'Dynamic execution was not selected for payload type %s (%s). Static collection completed.\n' \
    "$kind" "$analysis_path" >"$result/stderr.txt"
  status=not-executed
fi
printf '%s\n' "$status" >"$result/exit-status.txt"

ps auxww >"$result/processes-after.txt"
ss -H -t -u -n -a -p >"$result/sockets-after.txt" 2>&1 || true
find /etc /home /opt /tmp /var/tmp -xdev -printf '%p\t%s\t%T@\n' 2>/dev/null | sort >"$result/files-after.tsv"
comm -13 "$result/files-before.tsv" "$result/files-after.tsv" >"$result/files-created-or-changed.tsv" || true
# #4182: what the run wrote, from the guest itself. The report's stdout gets the first bytes of
# each small text file the run created or changed under /home and /tmp (browser, desktop and
# cache noise left out), so the results show the content of a marker file, not only its path.
{
  echo
  echo "## files written by the run (small text files, first 256 bytes)"
  shown=0
  while IFS=$'\t' read -r fpath fsize _; do
    case $fpath in /home/* | /tmp/*) ;; *) continue ;; esac
    case $fpath in */.cache/* | */.mozilla/* | */.config/* | */.local/* | */.thumbnails/* | */.dbus/* | /tmp/.X11-unix/* | /tmp/.ICE-unix/* | /tmp/systemd-private-*) continue ;; esac
    [[ $fsize =~ ^[0-9]+$ ]] && ((fsize > 0 && fsize <= 4096)) || continue
    [[ -f $fpath && ! -L $fpath ]] || continue
    LC_ALL=C grep -Iq . "$fpath" 2>/dev/null || continue
    printf '%s (%s bytes): %s\n' "$fpath" "$fsize" "$(head -c 256 -- "$fpath" 2>/dev/null | tr '\n\r' '  ')"
    shown=$((shown + 1))
    ((shown >= 40)) && break
  done <"$result/files-created-or-changed.tsv"
  ((shown > 0)) || echo "(none)"
} >>"$result/stdout.txt" 2>/dev/null || true
stop_instrumentation
pcap_pid=
date -u +%FT%TZ >"$result/finished-at.txt"
# #4102: what the guest did with the options, for the run record and the report.
if ${has_run_config:-false}; then
  jq -n --argjson window "$window" --arg start_dir "$run_dir" --arg sample_path "$sample" \
    --arg sample_name "$sample_name" --argjson argv "$argv_json" \
    --argjson uid "$run_uid" --arg user "$run_user" --argjson elevate "$([[ $run_uid == 0 ]] && echo true || echo false)" \
    --argjson extension_changed "$extension_changed" --arg locale "$locale" \
    --arg started "$(cat "$result/started-at.txt" 2>/dev/null)" --arg finished "$(cat "$result/finished-at.txt")" \
    --arg interactivity "${interactivity:-default}" --arg control_mode "${control_mode:-}" \
    --arg target_kind "${target_kind:-file}" --arg browser "${target_browser:-}" --arg desktop_user "$(${desktop:-false} && printf %s "${sbx_user:-sandbox}")" \
    --argjson interaction "$(jq -c . "$result/interaction-summary.json" 2>/dev/null || printf null)" \
    '{version: 1, applied: {target: $target_kind, browser: (if $target_kind == "url" then $browser else "" end), desktop_user: $desktop_user, control_mode: $control_mode, interactivity: $interactivity, interaction: $interaction, window_seconds: $window, start_dir: $start_dir, sample_path: $sample_path,
      sample_name: $sample_name, command_line_argv: $argv, uid: $uid, user: $user, elevate: $elevate,
      extension_changed: $extension_changed, locale: $locale, started_at: $started, finished_at: $finished}}' \
    >"$result/applied-run-options.json" || true
fi
sync
systemctl poweroff --no-wall --force
