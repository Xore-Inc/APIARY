#!/usr/bin/env bash
# antivm-check.sh: the Linux equivalent of a pafish run (#4182). Runs as root
# inside a throwaway overlay of the desktop image (antivm-compare.sh) and
# prints one line per check: "TRACED <check>: <evidence>" or "clean <check>".
# The checks are the ones Linux malware and VM-detection tools use:
# systemd-detect-virt, virt-what, the CPUID hypervisor bit and vendor leaf,
# DMI/SMBIOS strings, PCI vendors, NIC MAC OUI, disk model, input devices,
# ACPI table OEM ids, the kernel's own "Hypervisor detected" line, the
# clocksource, paravirt kernel modules and /sys/hypervisor.
set -u
traced=0
report() { # status check evidence
  if [[ $1 == TRACED ]]; then traced=$((traced + 1)); fi
  printf '%s %s: %s\n' "$1" "$2" "${3:-}"
}
check() { # name evidence-if-nonempty
  if [[ -n $2 ]]; then report TRACED "$1" "$(head -c 300 <<<"$2" | tr '\n' ' ')"; else report clean "$1"; fi
}

out=$(systemd-detect-virt 2>/dev/null)
[[ $out == none || -z $out ]] && check systemd-detect-virt "" || check systemd-detect-virt "$out"
if command -v virt-what >/dev/null; then check virt-what "$(virt-what 2>/dev/null)"; else report skip virt-what "not installed"; fi
check cpuinfo-hypervisor-flag "$(grep -m1 -ow hypervisor /proc/cpuinfo)"
if command -v cpuid >/dev/null; then
  check cpuid-hypervisor-vendor "$(
    cpuid -1 -l 0x40000000 -r 2>/dev/null | grep -i -E 'ebx=0x4b4d564b|ebx=0x4d566572|KVMKVM|Microsoft Hv|VMwareVMware|TCGTCG'
    cpuid -1 2>/dev/null | grep -i 'hypervisor guest status' | grep -i true
  )"
else report skip cpuid-hypervisor-vendor "cpuid not installed"; fi
check cpuinfo-model-qemu "$(grep -m1 -i -E 'model name.*(qemu|kvm|virtual)' /proc/cpuinfo)"
dmi=$(cat /sys/class/dmi/id/{sys_vendor,product_name,product_version,board_vendor,board_name,bios_vendor,bios_version,chassis_vendor} 2>/dev/null)
check dmi-strings "$(grep -i -E 'qemu|kvm|bochs|seabios|virtual|vmware|innotek|xen|red hat|edk ii|standard pc' <<<"$dmi")"
check dmidecode-type1 "$(dmidecode -t 1 2>/dev/null | grep -i -E 'qemu|kvm|bochs|virtual|standard pc')"
check pci-vendors "$(lspci -nn 2>/dev/null | grep -i -E '\[1af4:|\[1b36:|\[1234:|qemu|virtio|red hat|bochs|vmware|virtualbox')"
check pci-subsystem-qemu "$(lspci -vnn 2>/dev/null | grep -i 'Subsystem: Red Hat, Inc. QEMU' | sort -u)"
check mac-oui "$(ip -o link 2>/dev/null | grep -i -E 'link/ether (52:54:00|08:00:27|00:0c:29|00:50:56|00:16:3e|00:1c:42)')"
check disk-model "$(cat /sys/block/*/device/model 2>/dev/null | grep -i -E 'qemu|vbox|virtual|vmware')"
check input-devices "$(grep -i -E 'Name=.*(qemu|virtualps2|vmmouse|virtualbox|spice)' /proc/bus/input/devices)"
check acpi-oem "$(for t in /sys/firmware/acpi/tables/*; do
  head -c 16 "$t" 2>/dev/null | tail -c 6
  echo
done | grep -i -E 'BOCHS|BXPC|QEMU|VBOX|VMWARE' | sort -u)"
check dmesg-hypervisor "$(dmesg 2>/dev/null | grep -i -E 'hypervisor detected|booting paravirtualized kernel on (kvm|xen)|kvm-clock')"
check clocksource "$(grep -i -E 'kvm|xen|hyperv|tsc_early' /sys/devices/system/clocksource/clocksource0/current_clocksource)"
check kernel-modules "$(lsmod 2>/dev/null | awk '{print $1}' | grep -E '^(virtio|vmw_|vboxguest|xen|hv_|qxl|bochs|kvm_clock)' | tr '\n' ' ')"
check sys-hypervisor "$(cat /sys/hypervisor/type 2>/dev/null)"
check scsi-proc "$(cat /proc/scsi/scsi 2>/dev/null | grep -i -E 'qemu|vbox|vmware')"
check gpu-drm "$(cat /sys/class/drm/card*/device/vendor 2>/dev/null | grep -i -E '0x1234|0x1af4|0x1b36|0x15ad|0x80ee')"
# #4182: the sizes and times a sandbox check compares with an office PC.
cpus=$(nproc --all 2>/dev/null || echo 0)
((cpus < 4)) && check cpu-count "$cpus CPUs" || check cpu-count ""
mem_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
((mem_kb < 7500000)) && check ram-size "$((mem_kb / 1024)) MiB" || check ram-size ""
disk_gb=$(lsblk -bdno SIZE,TYPE 2>/dev/null | awk '$2 == "disk" {s += $1} END {printf "%d", s / 1e9}')
((disk_gb < 100)) && check disk-size "${disk_gb} GB of disks" || check disk-size ""
up=$(cut -d. -f1 /proc/uptime)
((up < 1800)) && check uptime "$((up / 60)) minutes" || check uptime ""
modes=$(cat /sys/class/drm/card*-*/modes 2>/dev/null | head -1)
printf 'info hardware: %s CPUs, %s MiB RAM, %s GB disks, first display mode %s, drm %s\n' "$cpus" "$((mem_kb / 1024))" "$disk_gb" "${modes:-none}" "$(ls /sys/class/drm 2>/dev/null | tr '\n' ' ')"
printf 'SUMMARY traced=%s\n' "$traced"
