#!/usr/bin/env bash
# install-run-targets.sh: host files for the run dialog's URL targets, uploads,
# tools collection, run-level purge and image inventory (#4221-#4226).
#
# Installs, each with a timestamped backup of a file it replaces
# (<file>.bak-runtargets-<UTC stamp>):
#   * /var/lib/apiary-uploads/{samples,tools,run-downloads}: the backend's
#     /uploads mounts (uid 65534 writes samples and tools; the Windows runner
#     writes run-downloads; the payload inventory reads samples and
#     run-downloads), SELinux type container_file_t;
#   * /var/lib/apiary-image-inventory: build-time image inventories;
#   * the Linux runner (run-linux-sample.sh, process-web-requests.sh,
#     honeypot-sandbox-submit) and the run-level purge
#     (honeypot-sandbox-purge.py + its service);
#   * the Windows runner (orchestrate/*.py, process-windows-web-requests.sh);
#   * image-inventory.py, and the CAPE worker (upload root);
#   * #4859: windows/setup/render-domain.py (the Windows guests' domain renderer);
#   * #4338: the guest runner and monitor, the Linux export, and the Windows
#     version 3 guest orchestrator (live workspace, automation profiles);
#   * #4338 addendum 2: the web-page analysis (webpage.py, webpage_mitm.py,
#     webtech.py); its fingerprints come from install-webtech.sh;
#   * #4568: the Linux route's recorded replay (live/linux_replay.py), the
#     recorder and worker.sh;
#   * #4369: sandbox/ids (Suricata over each run's capture) and, when none is
#     active yet, its first ruleset release (the daily update is
#     scripts/apiary-feeds-run.sh).
# Does not touch firewalld, networks, the base image seal or any guest image.
# `--check` compares the installed copies with this checkout.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
libexec=/usr/local/libexec/honeypot-sandbox
stamp="$(date -u +%Y%m%dT%H%M%SZ)"

pairs=(
  "$here/run-linux-sample.sh:$libexec/run-linux-sample.sh"
  "$here/process-web-requests.sh:$libexec/process-web-requests.sh"
  "$here/submit-capture.sh:/usr/local/sbin/honeypot-sandbox-submit"
  "$here/honeypot-sandbox-purge.py:$libexec/honeypot-sandbox-purge.py"
  "$here/image-inventory.py:$libexec/image-inventory.py"
  "$here/windows/process-windows-web-requests.sh:$libexec/windows/process-windows-web-requests.sh"
  "$here/windows/orchestrate/winsbx.py:$libexec/windows/orchestrate/winsbx.py"
  "$here/windows/orchestrate/run_sample.py:$libexec/windows/orchestrate/run_sample.py"
  "$here/windows/orchestrate/export_result.py:$libexec/windows/orchestrate/export_result.py"
  # #4369: report.html's Suricata section reads the run's ids/eve.json.
  "$here/windows/orchestrate/generate_report.py:$libexec/windows/orchestrate/generate_report.py"
  # #4338 addendum 2: the web-page analysis of URL runs (webpage_mitm.py runs inside the gateway image).
  "$here/windows/orchestrate/webpage.py:$libexec/windows/orchestrate/webpage.py"
  "$here/windows/orchestrate/webpage_mitm.py:$libexec/windows/orchestrate/webpage_mitm.py"
  "$here/windows/orchestrate/webtech.py:$libexec/windows/orchestrate/webtech.py"
  "$here/windows/golden-image-status.sh:$libexec/windows/golden-image-status.sh"
  # #4859: the Windows guests' libvirt domain renderer (rebuild and re-render
  # steps run it); a hand-copied install fell behind #4435/#4620 unnoticed.
  "$here/windows/setup/render-domain.py:$libexec/windows/setup/render-domain.py"
  "$here/cape/worker/cape-worker.py:/opt/honeypot-cape/worker/cape-worker.py"
  # #4338: the guest side of the live workspace and the Linux export of its action log.
  "$here/guest-runner.sh:$libexec/guest-runner.sh"
  "$here/guest-monitor.py:$libexec/guest-monitor.py"
  "$here/guest-interact.py:$libexec/guest-interact.py"
  "$here/export-result.py:$libexec/export-result.py"
  "$here/windows/orchestrate/guest-orchestrator.ps1:$libexec/windows/orchestrate/guest-orchestrator.ps1"
  # #4370: the Windows guest's live telemetry collector and its host side.
  "$here/windows/orchestrate/guest-telemetry.cs:$libexec/windows/orchestrate/guest-telemetry.cs"
  # #4370 (full capture): the run's Sysmon configuration; #4400: the per-image baselines and their generator.
  "$here/windows/orchestrate/sysmon-full.xml:$libexec/windows/orchestrate/sysmon-full.xml"
  "$here/windows/orchestrate/make_baseline.py:$libexec/windows/orchestrate/make_baseline.py"
  "$here/windows/orchestrate/extract_iocs.py:$libexec/windows/orchestrate/extract_iocs.py"
  "$here/windows/orchestrate/baseline/win11.json:$libexec/windows/orchestrate/baseline/win11.json"
  "$here/windows/orchestrate/baseline/win10.json:$libexec/windows/orchestrate/baseline/win10.json"
  "$here/windows/orchestrate/baseline/server2025.json:$libexec/windows/orchestrate/baseline/server2025.json"
  "$here/live/guest_telemetry.py:$libexec/live/guest_telemetry.py"
  "$here/live/live_feed.py:$libexec/live/live_feed.py"
  "$here/live/live_common.py:$libexec/live/live_common.py"
  # #4370: the CAPE task's live behaviour feed, its live session and control.
  "$here/live/cape_monitor.py:$libexec/live/cape_monitor.py"
  # #4568: the Linux route's recorded replay (worker.sh calls it after the export),
  # the recorder (Android frames over adb) and the worker itself.
  "$here/live/linux_replay.py:$libexec/live/linux_replay.py"
  "$here/live/recorder.py:$libexec/live/recorder.py"
  "$here/worker.sh:$libexec/worker.sh"
  # #5002: worker.sh sources it to find the running Arkime capture task.
  "$here/../scripts/lib/task-container.sh:$libexec/task-container.sh"
  "$here/live/live_session.py:$libexec/live/live_session.py"
  "$here/live/live_control.py:$libexec/live/live_control.py"
  # #4182: the Linux desktop guest (documents, URL runs, the persona's hardware).
  "$here/guest-payload-classifier.py:$libexec/guest-payload-classifier.py"
  "$here/seal-linux-base.sh:$libexec/seal-linux-base.sh"
  "$here/linux-desktop/render-linux-domain.py:$libexec/linux-desktop/render-linux-domain.py"
  "$here/linux-desktop/linux-runner.service:$libexec/linux-desktop/linux-runner.service"
  "$here/linux-desktop/guest/files/blacklist-hypervisor.conf:$libexec/linux-desktop/blacklist-hypervisor.conf"
  # #4182: the Linux route's Debian ARM (QEMU aarch64) and Android 14 (AOSP emulator) guests.
  "$here/linux-arm/render-arm-domain.py:$libexec/linux-arm/render-arm-domain.py"
  "$here/linux-android/android-guest.sh:$libexec/linux-android/android-guest.sh"
  # #4369: Suricata over each run's capture (live Threats tab + report) and its daily ruleset.
  "$here/ids/sbx_ids.py:$libexec/ids/sbx_ids.py"
  "$here/ids/suricata-sandbox.yaml:$libexec/ids/suricata-sandbox.yaml"
  "$here/ids/sandbox.rules:$libexec/ids/sandbox.rules"
  "$here/ids/disable.conf:$libexec/ids/disable.conf"
)
units=(honeypot-sandbox-purge.service windows/honeypot-windows-golden-image-status.service)
# #4370: APIARY's module in CAPE's analyzer (the host pauses/resumes CAPE's human
# module in manual and hybrid runs) and the conf that enables it, when CAPE is here.
cape_pairs=(
  "$here/cape/capev2-overrides/analyzer/windows/modules/auxiliary/apiary_hostkeys.py:/opt/CAPEv2/analyzer/windows/modules/auxiliary/apiary_hostkeys.py"
  "$here/cape/capev2-overrides/conf/auxiliary.conf.d/60-apiary-hostkeys.conf:/opt/CAPEv2/conf/auxiliary.conf.d/60-apiary-hostkeys.conf"
  # #4182: the dialog and click watcher (real mouse input) and its conf.
  "$here/cape/capev2-overrides/analyzer/windows/modules/auxiliary/apiary_clicker.py:/opt/CAPEv2/analyzer/windows/modules/auxiliary/apiary_clicker.py"
  "$here/cape/capev2-overrides/conf/auxiliary.conf.d/61-apiary-clicker.conf:/opt/CAPEv2/conf/auxiliary.conf.d/61-apiary-clicker.conf"
)

check() {
  local rc=0 pair src dst
  for pair in "${pairs[@]}"; do
    src=${pair%%:*}
    dst=${pair#*:}
    if cmp -s "$src" "$dst"; then echo "$dst current"; else
      echo "$dst differs or missing"
      rc=1
    fi
  done
  for unit in "${units[@]}"; do
    cmp -s "$here/$unit" "/etc/systemd/system/$(basename "$unit")" && echo "$unit current" || {
      echo "$unit differs"
      rc=1
    }
  done
  for d in samples tools run-downloads; do
    [[ -d /var/lib/apiary-uploads/$d ]] && stat -c "%n %U %a %C" "/var/lib/apiary-uploads/$d" || {
      echo "/var/lib/apiary-uploads/$d missing"
      rc=1
    }
  done
  [[ -d /var/lib/apiary-image-inventory ]] && echo "/var/lib/apiary-image-inventory present" || {
    echo "inventory dir missing"
    rc=1
  }
  if [[ -d /opt/CAPEv2/conf ]]; then
    cmp -s "$here/cape/capev2-overrides/conf/api.conf.d/50-apiary.conf" /opt/CAPEv2/conf/api.conf.d/50-apiary.conf && echo "CAPE taskdelete override current" || {
      echo "CAPE taskdelete override differs"
      rc=1
    }
    for pair in "${cape_pairs[@]}"; do
      src=${pair%%:*}
      dst=${pair#*:}
      cmp -s "$src" "$dst" && echo "$dst current" || {
        echo "$dst differs or missing"
        rc=1
      }
    done
  fi
  return $rc
}

if [[ ${1:-} == --check ]]; then
  check
  exit $?
fi
[[ $EUID -eq 0 ]] || {
  echo "run as root" >&2; exit 1
}

install -d -m 0755 -o root -g root /var/lib/apiary-uploads
install -d -m 0750 -o 65534 -g 65534 /var/lib/apiary-uploads/samples /var/lib/apiary-uploads/tools
install -d -m 0755 -o root -g root /var/lib/apiary-uploads/run-downloads
# The payload inventory (uid 65534) reads the downloads the runner (root) writes.
setfacl -m u:65534:rx,d:u:65534:r /var/lib/apiary-uploads/run-downloads 2>/dev/null || true
if command -v semanage >/dev/null 2>&1; then
  semanage fcontext -a -t container_file_t '/var/lib/apiary-uploads(/.*)?' 2>/dev/null ||
    semanage fcontext -m -t container_file_t '/var/lib/apiary-uploads(/.*)?' 2>/dev/null || true
  restorecon -R /var/lib/apiary-uploads 2>/dev/null || true
elif command -v chcon >/dev/null 2>&1; then
  chcon -R -t container_file_t /var/lib/apiary-uploads 2>/dev/null || true
fi
install -d -m 0700 -o root -g root /var/lib/apiary-image-inventory

for pair in "${pairs[@]}"; do
  src=${pair%%:*}
  dst=${pair#*:}
  install -d -m 0755 "$(dirname "$dst")"
  if [[ -f $dst ]] && ! cmp -s "$src" "$dst"; then
    cp -a "$dst" "$dst.bak-runtargets-$stamp"
  fi
  install -m 0755 -o root -g root "$src" "$dst"
done
for unit in "${units[@]}"; do
  name=$(basename "$unit")
  if [[ -f /etc/systemd/system/$name ]] && ! cmp -s "$here/$unit" "/etc/systemd/system/$name"; then
    cp -a "/etc/systemd/system/$name" "/etc/systemd/system/$name.bak-runtargets-$stamp"
  fi
  install -m 0644 -o root -g root "$here/$unit" "/etc/systemd/system/$(basename "$unit")"
done
# #4226: CAPE's task deletion API (for the run-level purge), when CAPE is here.
cape_conf=/opt/CAPEv2/conf/api.conf.d/50-apiary.conf
if [[ -d /opt/CAPEv2/conf ]] && ! cmp -s "$here/cape/capev2-overrides/conf/api.conf.d/50-apiary.conf" "$cape_conf"; then
  [[ -f $cape_conf ]] && cp -a "$cape_conf" "$cape_conf.bak-runtargets-$stamp"
  install -d -m 0755 -o cape -g cape /opt/CAPEv2/conf/api.conf.d
  install -m 0644 -o cape -g cape "$here/cape/capev2-overrides/conf/api.conf.d/50-apiary.conf" "$cape_conf"
  systemctl try-restart cape-web.service
fi
# #4370: CAPE's analyzer is uploaded into the guest with every analysis and the
# conf is read when CAPE's scheduler starts, so the scheduler restarts only when
# the conf changed and no task is running (else on the next idle install).
if [[ -d /opt/CAPEv2/analyzer/windows/modules/auxiliary ]]; then
  conf_changed=0
  for pair in "${cape_pairs[@]}"; do
    src=${pair%%:*}
    dst=${pair#*:}
    cmp -s "$src" "$dst" && continue
    [[ -f $dst ]] && cp -a "$dst" "$dst.bak-runtargets-$stamp"
    install -m 0644 -o cape -g cape "$src" "$dst"
    [[ $dst == *.conf ]] && conf_changed=1
  done
  if ((conf_changed)); then
    if pgrep -f "[c]ape-worker.py" >/dev/null || virsh -c qemu:///system domstate win11-cape 2>/dev/null | grep -q running; then
      echo "warning: CAPE is analysing; restart cape.service when idle to load the new auxiliary conf" >&2
    else
      systemctl try-restart cape.service
    fi
  fi
fi
# #4369: the sandbox Suricata's first ruleset release, when none is active yet
# (later ones come from the daily feeds run). A failure leaves runs without an
# IDS pass (their ids record says no-ruleset); it does not fail the install.
if ! python3 -I "$libexec/ids/sbx_ids.py" ruleset | grep -q '"version"'; then
  python3 -I "$libexec/ids/sbx_ids.py" update-rules || echo "warning: no sandbox Suricata ruleset yet; rerun: python3 -I $libexec/ids/sbx_ids.py update-rules" >&2
fi
command -v restorecon >/dev/null && restorecon -R "$libexec" /usr/local/sbin/honeypot-sandbox-submit /etc/systemd/system/honeypot-sandbox-purge.service 2>/dev/null || true
systemctl daemon-reload
check
