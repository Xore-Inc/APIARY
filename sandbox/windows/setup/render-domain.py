#!/usr/bin/env python3
"""render-domain.py: the libvirt domain of one Windows sandbox guest image
(#4227, #4182), rendered from the image's persona (generate_persona.py).

    render-domain.py --persona persona.json --name win11-sandbox [--plain] > domain.xml

The hardware identity is the persona's: SMBIOS system/BIOS/baseboard/chassis
strings, the disk's model and serial (the SATA IDENTIFY model is set with a
qemu -global, libvirt has no element for it on SATA), RAM and vCPUs, the
display resolution. The NIC is e1000e with the fixed MAC of the virbr-sandbox
DHCP reservation (OUI 00:1A:A0, Dell). KVM's signature is hidden, VMware's
backdoor port is off, there is no balloon, guest agent channel or virtio
device, and the CPUID hypervisor bit is cleared.

#4370: COM1 is an ordinary 16550 UART (isa-serial, ACPI PNP0501, the inbox
serial.sys driver) whose output QEMU hands to a unix socket on the host
(TELEMETRY_SOCKET, bound by QEMU, read by sandbox/live/guest_telemetry.py).
It is the guest's one-way live telemetry line: the guest's collector only
writes to it and the host never writes back. A serial port, not virtio-serial:
a virtio device (Red Hat PCI vendor 1AF4) and its driver are a VM tell, and a
COM port is common PC hardware. It is not a network device and has no address.

#4182 (remaining tells): the ACPI table OEM ID and OEM table ID are the
firmware vendor's (QEMU's x-oem-id/x-oem-table-id; Windows shows them as
SystemBiosVersion and as the key names under HKLM HARDWARE/ACPI/DSDT, FADT and
RSDT, pafish's
Bochs check), SMBIOS type 4 (processor socket, manufacturer, version) and
type 17 (memory manufacturer, part, serial) no longer carry RHEL QEMU's
"Red Hat"/"CPU 0" defaults, the chassis version is set, the vCPUs are one
socket with N cores (Windows client editions use at most two sockets, so
four single-core sockets showed as two CPUs), and there is no optical drive
(QEMU's ATAPI INQUIRY data says "QEMU DVD-ROM" whatever the IDENTIFY model).
--type0-file PATH writes SMBIOS type 0 as a binary table (QEMU's own type 0
sets the "virtual machine" BIOS characteristic) and hands it to QEMU in place
of the <bios> sysinfo entries; PATH must be readable by QEMU (usr_t, e.g.
/usr/local/share/apiary-sandbox/smbios/).

--plain renders the same guest with QEMU's default identity (no SMBIOS, QEMU
disk/CD model strings, KVM signature and hypervisor bit visible): the "before"
side of the anti-VM comparison (docs/sandbox/windows/decoy-realism.md).

Firmware paths are EL's (edk2-ovmf); the golden was installed with the same
q35 + OVMF + TPM + SATA + e1000e hardware (win11-sandbox.pkr.hcl).
"""

import argparse
import hashlib
import json
import os
import re
import struct
import sys
from xml.sax.saxutils import escape as x

MAC = "00:1a:a0:3c:4d:5e"
TELEMETRY_SOCKET = "/var/lib/libvirt/qemu/apiary-telemetry-{name}.sock"
# The guest's RTC runs in the persona's own time zone (Windows reads the RTC as
# local time); host-local time would put the guest hours off.
IANA = {
    "Eastern Standard Time": "America/New_York",
    "Central Standard Time": "America/Chicago",
    "Mountain Standard Time": "America/Denver",
    "Pacific Standard Time": "America/Los_Angeles",
}


# ACPI table header OEM ID / OEM table ID per firmware vendor (#4182): what
# that vendor's real boards carry. Anything else falls back to AMI's.
OEM_IDS = {
    "Dell Inc.": ("DELL", "CBX3"),
    "American Megatrends Inc.": ("ALASKA", "A M I"),
    "LENOVO": ("LENOVO", "CB-01"),
    "HP": ("HPQOEM", "SLIC-BPC"),
}


def qarg(value: str) -> str:
    """A value inside a QEMU -smbios/-machine option (commas doubled)."""
    return value.replace(",", ",,")


def host_cpu() -> tuple[str, str]:
    """(manufacturer, brand string) of the host CPU; the guest sees the same
    CPUID through host-passthrough, so SMBIOS type 4 must agree with it."""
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
    """SMBIOS 3.x type 0 (BIOS information) without the "virtual machine"
    characteristic (extension byte 2 bit 4) that QEMU's own type 0 sets:
    PCI, PnP, flash upgradeable, shadowing, CD and selectable boot, EDD,
    8042/serial/printer services; ACPI, USB legacy; BBS, targeted content
    distribution, UEFI."""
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


def identity_args(hw: dict, uuid: str, type0_file: str) -> str:
    """The qemu:commandline args of the hardware identity beyond libvirt's sysinfo."""
    oem, table = OEM_IDS.get(hw["bios"]["vendor"], OEM_IDS["American Megatrends Inc."])
    maker, model = host_cpu()
    seed = hashlib.sha256(uuid.encode()).hexdigest().upper()
    mem = hw.get("memory_module", {})
    args = [
        # space-padded like real firmware (QEMU pads a shorter value with NULs)
        "-machine",
        f"x-oem-id={qarg(oem.ljust(6))},x-oem-table-id={qarg(table.ljust(8))}",
        "-smbios",
        f"type=4,sock_pfx=SOCKET,manufacturer={qarg(maker)},version={qarg(model)}",
        "-smbios",
        "type=17,loc_pfx=DIMM,bank=BANK,manufacturer="
        + qarg(mem.get("manufacturer", "SK Hynix"))
        + ",part="
        + qarg(mem.get("part", "HMA82GU6CJR8N-XN"))
        + f",serial={seed[:8]},asset=Not Specified,speed=3200",
    ]
    if type0_file:
        args += ["-smbios", f"file={qarg(type0_file)}"]
    return "".join(f"\n    <qemu:arg value='{x(a)}'/>" for a in args)


def render(persona: dict, name: str, plain: bool, disk_path: str, type0_file: str = "") -> str:
    hw = persona["hardware"]
    width, height = (int(v) for v in hw.get("screen", "1920x1080").split("x"))
    mem_mib = int(hw.get("memory_gib", 8)) * 1024
    vcpus = int(hw.get("vcpus", 4))
    s, b, bb = hw["system"], hw["bios"], hw["baseboard"]
    bios_block = (
        ""
        if type0_file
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
    uuid = f"\n  <uuid>{x(s['uuid'])}</uuid>"  # one domain identity; --plain swaps only what the guest reads as VM tells
    smbios = "" if plain else "\n    <smbios mode='sysinfo'/>"
    kvm = "" if plain else "\n    <kvm>\n      <hidden state='on'/>\n    </kvm>"
    topology = f"\n    <topology sockets='1' dies='1' clusters='1' cores='{vcpus}' threads='1'/>"
    cpu = (
        "<cpu mode='host-passthrough' check='none' migratable='off'/>"
        if plain
        else f"<cpu mode='host-passthrough' check='none' migratable='off'>{topology}\n    <feature policy='disable' name='hypervisor'/>\n  </cpu>"
    )
    serial = "" if plain else f"\n      <serial>{x(hw['disk']['serial'])}</serial>"
    # --plain keeps QEMU's optical drive (the "before" side); the persona has none.
    cdrom = (
        """    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <target dev='sdb' bus='sata'/>
      <readonly/>
    </disk>
"""
        if plain
        else ""
    )
    qemu_args = (
        ""
        if plain
        else f"""
  <qemu:commandline>
    <qemu:arg value='-global'/>
    <qemu:arg value='driver=ide-hd,property=model,value={x(hw["disk"]["model"])}'/>
{identity_args(hw, s["uuid"], type0_file)}
  </qemu:commandline>"""
    )
    return f"""<domain type='kvm' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>
  <name>{x(name)}</name>{uuid}
  <description>Windows sandbox guest ({x(persona["os"])}), persona seed {persona["seed"]}{" (plain identity, anti-VM baseline)" if plain else ""}. Rendered by sandbox/windows/setup/render-domain.py.</description>
  <memory unit='MiB'>{mem_mib}</memory>
  <currentMemory unit='MiB'>{mem_mib}</currentMemory>
  <vcpu placement='static'>{vcpus}</vcpu>{sysinfo}
  <os firmware='efi'>
    <type arch='x86_64' machine='q35'>hvm</type>
    <firmware>
      <feature enabled='yes' name='enrolled-keys'/>
      <feature enabled='yes' name='secure-boot'/>
    </firmware>
    <loader readonly='yes' secure='yes' type='pflash' format='raw'>/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd</loader>
    <nvram template='/usr/share/edk2/ovmf/OVMF_VARS.secboot.fd' templateFormat='raw' format='raw'>/var/lib/libvirt/qemu/nvram/{x(name)}_VARS.fd</nvram>
    <boot dev='hd'/>{smbios}
  </os>
  <features>
    <acpi/>
    <apic/>{kvm}
    <vmport state='off'/>
    <smm state='on'/>
  </features>
  {cpu}
  <clock offset='timezone' timezone='{IANA.get(persona.get("timezone", ""), "America/New_York")}'>
    <timer name='rtc' tickpolicy='catchup'/>
    <timer name='pit' tickpolicy='delay'/>
    <timer name='hpet' present='no'/>
  </clock>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>restart</on_reboot>
  <on_crash>destroy</on_crash>
  <pm>
    <suspend-to-mem enabled='no'/>
    <suspend-to-disk enabled='no'/>
  </pm>
  <devices>
    <emulator>/usr/libexec/qemu-kvm</emulator>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' cache='none' io='native' discard='unmap'/>
      <source file='{x(disk_path)}'/>
      <target dev='sda' bus='sata'/>{serial}
    </disk>
{cdrom}    <controller type='sata' index='0'/>
    <controller type='pci' index='0' model='pcie-root'/>
    <controller type='pci' index='1' model='pcie-root-port'><model name='ioh3420'/></controller>
    <controller type='pci' index='2' model='pcie-root-port'><model name='ioh3420'/></controller>
    <controller type='pci' index='3' model='pcie-root-port'><model name='ioh3420'/></controller>
    <controller type='usb' index='0' model='nec-xhci' ports='8'/>
    <interface type='network'>
      <mac address='{MAC}'/>
      <source network='sandbox'/>
      <model type='e1000e'/>
      <filterref filter='honeypot-sandbox-strict'/>
    </interface>
    <input type='tablet' bus='usb'/>
    <input type='keyboard' bus='ps2'/>
    <input type='mouse' bus='ps2'/>
    <tpm model='tpm-tis'>
      <backend type='emulator' version='2.0'/>
    </tpm>
    <graphics type='vnc' port='-1' autoport='yes' listen='127.0.0.1'>
      <listen type='address' address='127.0.0.1'/>
    </graphics>
    <audio id='1' type='none'/>
    <video>
      <model type='vga' vram='16384' heads='1' primary='yes'>
        <resolution x='{width}' y='{height}'/>
      </model>
    </video>
    <serial type='unix'>
      <source mode='bind' path='{x(TELEMETRY_SOCKET.format(name=name))}'/>
      <target type='isa-serial' port='0'>
        <model name='isa-serial'/>
      </target>
    </serial>
    <watchdog model='itco' action='none'/>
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
    parser = argparse.ArgumentParser()
    parser.add_argument("--persona", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--disk", default="")
    parser.add_argument("--plain", action="store_true")
    parser.add_argument(
        "--type0-file",
        default="",
        help="write SMBIOS type 0 here and pass it to QEMU as a binary table",
    )
    args = parser.parse_args(argv)
    with open(args.persona, encoding="utf-8") as handle:
        persona = json.load(handle)
    disk = args.disk or f"/var/dockge/sandbox/vms/{args.name}.qcow2"
    type0 = "" if args.plain else args.type0_file
    if type0:
        if not os.path.isabs(type0) or "," in type0:
            parser.error("--type0-file must be an absolute path without commas")
        os.makedirs(os.path.dirname(type0), mode=0o755, exist_ok=True)
        blob = smbios_type0(persona["hardware"]["bios"])
        tmp = type0 + ".tmp"
        with open(tmp, "wb") as handle:
            handle.write(blob)
        qemu_readable(tmp)
        os.replace(tmp, type0)
    sys.stdout.write(render(persona, args.name, args.plain, disk, type0))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
