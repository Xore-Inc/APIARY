#!/usr/bin/env python3
"""render-linux-domain.py: the libvirt domain of one Linux desktop sandbox guest
(#4182), rendered from the image's persona (realism/generate_persona.py --os ubuntu).

    render-linux-domain.py --persona persona.json --name NAME --disk OVERLAY \
        [--mac MAC] [--network honeypot-sandbox] [--filterref honeypot-sandbox-strict] \
        [--console FILE] [--vnc] [--tablet] [--clock-offset SECONDS] [--memory-mib N] [--plain]

The hardware identity is the persona's: SMBIOS BIOS/system/baseboard/chassis
strings (a Dell Precision), the SATA disk's model and serial (the IDENTIFY
model is set with a qemu -global, libvirt has no element for it on SATA), an
e1000e NIC with a Dell OUI. KVM's CPUID signature is hidden, the CPUID
hypervisor bit cleared, VMware's backdoor port off; there is no balloon, guest
agent channel, virtio device or RNG. UEFI firmware (OVMF, no Secure Boot keys:
Ubuntu's shim boots either way). The guest always has a display adapter (the
X server needs one); VNC is attached on loopback only when the run asked for
live video, and the USB tablet only when the analyst gets control (its USB
strings name QEMU, so automated runs go without it).

#4182 (remaining tells): ACPI OEM ID/table ID of the firmware vendor
(x-oem-id; the kernel's ACPI table headers said BOCHS/BXPC), SMBIOS type 4
and 17 without RHEL QEMU's "Red Hat" manufacturer (virt-what's "redhat"),
SMBIOS type 0 as a binary table without the "virtual machine" BIOS
characteristic (systemd-detect-virt's "vm-other"; --type0-file), at least
4 vCPUs as one socket, and --video ramfb (no PCI display adapter: QEMU's
VGA is PCI 1234:1111 with a Red Hat subsystem, the "bochs" DRM driver).

--plain renders the same guest with QEMU's default identity (no SMBIOS, QEMU
disk model, KVM signature and hypervisor bit visible, virtio NIC, 52:54:00
MAC): the "before" side of the anti-VM comparison (docs/sandbox/linux-desktop.md).

--network none renders a guest without a NIC (the build's realism boots).
--clock-offset runs the guest clock that many seconds behind (negative) or
ahead of the host (the realism boots date the persona's first logins back).
"""

import argparse
import hashlib
import json
import os
import re
import struct
import sys
from xml.sax.saxutils import escape as x

OVMF_CODE = "/usr/share/edk2/ovmf/OVMF_CODE.fd"
OVMF_VARS = "/usr/share/edk2/ovmf/OVMF_VARS.fd"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


OEM_IDS = {
    "Dell Inc.": ("DELL", "CBX3"),
    "American Megatrends Inc.": ("ALASKA", "A M I"),
    "LENOVO": ("LENOVO", "CB-01"),
    "HP": ("HPQOEM", "SLIC-BPC"),
}
MIN_VCPUS = 4


def qarg(value: str) -> str:
    return value.replace(",", ",,")


def host_cpu() -> tuple:
    vendor, model = "GenuineIntel", ""
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as handle:
            for line in handle:
                key, _, value = line.partition(":")
                if key.strip() == "vendor_id" and not model:
                    vendor = value.strip()
                if key.strip() == "model name":
                    model = re.sub(r"\s+", " ", value.strip())
                    break
    except OSError:
        pass
    maker = "Advanced Micro Devices, Inc." if vendor == "AuthenticAMD" else "Intel(R) Corporation"
    return maker, model or "Intel(R) Core(TM) i7-12700 CPU @ 2.10GHz"


def smbios_type0(bios: dict) -> bytes:
    """SMBIOS type 0 without the "virtual machine" characteristic (extension
    byte 2 bit 4) QEMU's own type 0 sets; same layout as the Windows renderer's."""
    nums = [int(n) for n in re.findall(r"\d+", bios.get("version", ""))[:2]]
    major, minor = (nums + [0xFF, 0xFF])[:2] if nums else (0xFF, 0xFF)
    chars = sum(1 << bit for bit in (7, 9, 11, 12, 15, 16, 19, 26, 27, 28, 29, 30))
    head = struct.pack(
        "<BBHBBHBBQBBBBBBH",
        0,
        0x1A,
        0,
        1,
        2,
        0xE800,
        3,
        0xFF,
        chars,
        0x03,
        0x0D,
        min(major, 0xFF),
        min(minor, 0xFF),
        0xFF,
        0xFF,
        0x0020,
    )
    strings = b"".join(
        str(v).encode("ascii", "replace") + b"\0"
        for v in (bios["vendor"], bios["version"], bios["date"])
    )
    return head + strings + b"\0"


def identity_args(hw: dict, type0_file: str) -> list:
    oem, table = OEM_IDS.get(hw["bios"]["vendor"], OEM_IDS["American Megatrends Inc."])
    maker, model = host_cpu()
    seed = hashlib.sha256(hw["system"]["uuid"].encode()).hexdigest().upper()
    args = [
        # space-padded like real firmware (QEMU pads a shorter value with NULs)
        "-machine",
        f"x-oem-id={qarg(oem.ljust(6))},x-oem-table-id={qarg(table.ljust(8))}",
        "-smbios",
        f"type=4,sock_pfx=SOCKET,manufacturer={qarg(maker)},version={qarg(model)}",
        "-smbios",
        f"type=17,loc_pfx=DIMM,bank=BANK,manufacturer=SK Hynix,part=HMA82GU6CJR8N-XN,serial={seed[:8]},asset=Not Specified,speed=3200",
    ]
    if type0_file:
        args += ["-smbios", f"file={qarg(type0_file)}"]
    return args


def render(persona: dict, args) -> str:
    hw = persona["hardware"]
    plain = args.plain
    mem_mib = args.memory_mib or int(hw.get("memory_gib", 4)) * 1024
    vcpus = int(hw.get("vcpus", 2)) if plain else max(int(hw.get("vcpus", 2)), MIN_VCPUS)
    s, b, bb = hw["system"], hw["bios"], hw["baseboard"]
    type0 = "" if plain else args.type0_file
    bios_block = (
        ""
        if type0
        else f"""
    <bios>
      <entry name='vendor'>{x(b["vendor"])}</entry>
      <entry name='version'>{x(b["version"])}</entry>
      <entry name='date'>{x(b["date"])}</entry>
    </bios>"""
    )
    sysinfo = (
        ""
        if plain
        else f"""
  <sysinfo type='smbios'>{bios_block}
    <system>
      <entry name='manufacturer'>{x(s["manufacturer"])}</entry>
      <entry name='product'>{x(s["product"])}</entry>
      <entry name='version'>{x(s.get("version", "Not Specified"))}</entry>
      <entry name='serial'>{x(s["serial"])}</entry>
      <entry name='uuid'>{x(s["uuid"])}</entry>
      <entry name='sku'>{x(s.get("sku", ""))}</entry>
      <entry name='family'>{x(s["family"])}</entry>
    </system>
    <baseBoard>
      <entry name='manufacturer'>{x(bb["manufacturer"])}</entry>
      <entry name='product'>{x(bb["product"])}</entry>
      <entry name='version'>{x(bb["version"])}</entry>
      <entry name='serial'>{x(bb["serial"])}</entry>
    </baseBoard>
    <chassis>
      <entry name='manufacturer'>{x(hw["chassis"]["manufacturer"])}</entry>
      <entry name='version'>Not Specified</entry>
      <entry name='serial'>{x(s["serial"])}</entry>
      <entry name='asset'>Not Specified</entry>
    </chassis>
  </sysinfo>"""
    )
    uuid = "" if plain else f"\n  <uuid>{x(s['uuid'])}</uuid>"
    smbios = "" if plain else "\n    <smbios mode='sysinfo'/>"
    kvm = "" if plain else "\n    <kvm>\n      <hidden state='on'/>\n    </kvm>"
    cpu = (
        "<cpu mode='host-passthrough' check='none' migratable='off'>\n    <feature policy='disable' name='vmx'/>\n  </cpu>"
        if plain
        else "<cpu mode='host-passthrough' check='none' migratable='off'>\n"
        f"    <topology sockets='1' dies='1' clusters='1' cores='{vcpus}' threads='1'/>\n"
        "    <feature policy='disable' name='vmx'/>\n"
        "    <feature policy='disable' name='hypervisor'/>\n  </cpu>"
    )
    serial = "" if plain else f"\n      <serial>{x(hw['disk']['serial'])}</serial>"
    extra = "".join(f"\n    <qemu:arg value='{x(a)}'/>" for a in identity_args(hw, type0))
    qemu_args = (
        ""
        if plain
        else f"""
  <qemu:commandline>
    <qemu:arg value='-global'/>
    <qemu:arg value='driver=ide-hd,property=model,value={x(hw["disk"]["model"])}'/>{extra}
  </qemu:commandline>"""
    )
    clock = (
        f"<clock offset='variable' adjustment='{int(args.clock_offset)}' basis='utc'>"
        if args.clock_offset
        else "<clock offset='utc'>"
    )
    nic = ""
    if args.network != "none":
        model = "virtio" if plain else hw.get("nic_model", "e1000e")
        filterref = f"\n      <filterref filter='{x(args.filterref)}'/>" if args.filterref else ""
        nic = f"""
    <interface type='network'>
      <mac address='{x(args.mac)}'/>
      <source network='{x(args.network)}'/>
      <model type='{model}'/>{filterref}
    </interface>"""
    console = (
        f"""
    <serial type='file'>
      <source path='{x(args.console)}'/>
      <target port='0'/>
    </serial>"""
        if args.console
        else ""
    )
    graphics = (
        """
    <graphics type='vnc' port='-1' autoport='yes' listen='127.0.0.1'>
      <listen type='address' address='127.0.0.1'/>
    </graphics>"""
        if args.vnc
        else ""
    )
    usb = (
        "<controller type='usb' index='0' model='qemu-xhci' ports='4'/>\n    <input type='tablet' bus='usb'/>"
        if args.tablet
        else "<controller type='usb' index='0' model='none'/>"
    )
    width, height = (int(v) for v in hw.get("screen", "1280x800").split("x"))
    if args.video == "ramfb" and not plain:
        video = """<video>
      <model type='ramfb' heads='1' primary='yes'/>
    </video>"""
    else:
        video = f"""<video>
      <model type='vga' vram='16384' heads='1' primary='yes'>
        <resolution x='{width}' y='{height}'/>
      </model>
    </video>"""
    return f"""<domain type='kvm' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>
  <name>{x(args.name)}</name>{uuid}
  <description>Linux desktop sandbox guest, persona seed {persona["seed"]}{" (plain identity, anti-VM baseline)" if plain else ""}. Rendered by sandbox/linux-desktop/render-linux-domain.py.</description>
  <memory unit='MiB'>{mem_mib}</memory>
  <currentMemory unit='MiB'>{mem_mib}</currentMemory>
  <vcpu placement='static'>{vcpus}</vcpu>{sysinfo}
  <os>
    <type arch='x86_64' machine='q35'>hvm</type>
    <loader readonly='yes' type='pflash' format='raw'>{OVMF_CODE}</loader>
    <nvram template='{OVMF_VARS}' templateFormat='raw' format='raw'>/var/lib/libvirt/qemu/nvram/{x(args.name)}_VARS.fd</nvram>
    <boot dev='hd'/>{smbios}
  </os>
  <features>
    <acpi/>
    <apic/>{kvm}
    <vmport state='off'/>
  </features>
  {cpu}
  {clock}
    <timer name='rtc' tickpolicy='catchup'/>
    <timer name='pit' tickpolicy='delay'/>
    <timer name='hpet' present='no'/>
  </clock>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>destroy</on_reboot>
  <on_crash>destroy</on_crash>
  <pm>
    <suspend-to-mem enabled='no'/>
    <suspend-to-disk enabled='no'/>
  </pm>
  <devices>
    <emulator>/usr/libexec/qemu-kvm</emulator>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' cache='none' discard='unmap'/>
      <source file='{x(args.disk)}'/>
      <target dev='sda' bus='sata'/>{serial}
    </disk>
    <controller type='sata' index='0'/>
    <controller type='pci' index='0' model='pcie-root'/>
    {usb}{nic}
    <input type='keyboard' bus='ps2'/>
    <input type='mouse' bus='ps2'/>{console}{graphics}
    <audio id='1' type='none'/>
    {video}
    <watchdog model='itco' action='poweroff'/>
    <memballoon model='none'/>
  </devices>{qemu_args}
</domain>
"""


def qemu_readable(path: str) -> None:
    """Owned by QEMU's account (qemu on EL, libvirt-qemu on Debian), mode 0400:
    only QEMU (and root) read it, nobody writes it."""
    import pwd

    for name in ("qemu", "libvirt-qemu"):
        try:
            os.chown(path, pwd.getpwnam(name).pw_uid, 0)
            break
        except (KeyError, PermissionError):
            continue
    os.chmod(path, 0o400)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--persona", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--disk", required=True)
    ap.add_argument("--mac", default="")
    ap.add_argument("--network", default="honeypot-sandbox")
    ap.add_argument("--filterref", default="honeypot-sandbox-strict")
    ap.add_argument("--console", default="")
    ap.add_argument("--vnc", action="store_true")
    ap.add_argument("--tablet", action="store_true")
    ap.add_argument("--clock-offset", type=int, default=0)
    ap.add_argument("--memory-mib", type=int, default=0)
    ap.add_argument("--plain", action="store_true")
    ap.add_argument(
        "--type0-file",
        default="",
        help="write SMBIOS type 0 here (readable by QEMU) and pass it as a binary table",
    )
    ap.add_argument("--video", choices=("vga", "ramfb"), default="vga")
    args = ap.parse_args(argv)
    if not NAME_RE.match(args.name):
        ap.error("bad domain name")
    if args.network != "none" and not NAME_RE.match(args.network):
        ap.error("bad network name")
    if args.network != "none" and not MAC_RE.match(args.mac):
        ap.error("--mac must be a lowercase MAC address")
    if args.memory_mib and not 2048 <= args.memory_mib <= 8192:
        ap.error("--memory-mib must be 2048..8192")
    with open(args.persona, encoding="utf-8") as handle:
        persona = json.load(handle)
    if args.type0_file and not args.plain:
        if not os.path.isabs(args.type0_file) or "," in args.type0_file:
            ap.error("--type0-file must be an absolute path without commas")
        blob = smbios_type0(persona["hardware"]["bios"])
        try:
            with open(args.type0_file, "rb") as handle:
                same = handle.read() == blob
        except OSError:
            same = False
        if not same:
            os.makedirs(os.path.dirname(args.type0_file), mode=0o755, exist_ok=True)
            tmp = f"{args.type0_file}.{os.getpid()}.tmp"
            with open(tmp, "wb") as handle:
                handle.write(blob)
            qemu_readable(tmp)
            os.replace(tmp, args.type0_file)
    sys.stdout.write(render(persona, args))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
