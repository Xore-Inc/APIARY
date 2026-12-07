#!/usr/bin/env python3
"""render-arm-domain.py: the libvirt domain of one Debian ARM (arm64) sandbox
guest (#4182), rendered from the image's persona (generate_persona.py --os debian-arm64).

    render-arm-domain.py --persona persona.json --name NAME --disk OVERLAY \
        [--mac MAC] [--network honeypot-sandbox] [--filterref honeypot-sandbox-strict] \
        [--console FILE] [--memory-mib N] [--type0-file PATH] [--plain]

The guest is QEMU's arm64 "virt" board emulated by TCG (this x86 host has no
KVM for arm64), so the domain type is "qemu" and its emulator is the one
build-qemu-aarch64.sh installs. The persona's hardware: an Ampere Altra server
(Neoverse N1 cores, one socket), its SMBIOS system/baseboard/chassis strings,
type 0 as a binary table (QEMU's own type 0 sets the "virtual machine" BIOS
characteristic), type 4/17 with the persona's processor and memory, ACPI OEM
ids of the vendor, a virtio-blk disk with the persona's serial (the arm64 UEFI firmware has no AHCI driver), an
e1000e NIC with a Dell OUI on the detonation bridge with the same nwfilter as
the x86 guests. No graphics, no balloon, no RNG; the PL011
UART writes the console log. UEFI firmware is Rocky's edk2-aarch64.

--plain renders the same guest with QEMU's defaults (no SMBIOS, virtio disk and
NIC; same CPU model): the "before" side of the anti-VM comparison.
"""

import argparse
import hashlib
import json
import os
import re
import struct
import sys
from xml.sax.saxutils import escape as x

EMULATOR = os.environ.get("SANDBOX_ARM_QEMU", "/opt/apiary-qemu-aarch64/bin/qemu-system-aarch64")
FW_CODE = "/usr/share/edk2/aarch64/QEMU_EFI-silent-pflash.raw"
FW_VARS = "/usr/share/edk2/aarch64/vars-template-pflash.raw"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
OEM_IDS = {"GIGABYTE": ("GBT", "GBTUACPI")}


def qarg(value: str) -> str:
    return value.replace(",", ",,")


def smbios_type0(bios: dict) -> bytes:
    """SMBIOS type 0 without the "virtual machine" characteristic; same layout
    as the x86 renderers' (UEFI supported, no legacy BIOS services)."""
    nums = [int(n) for n in re.findall(r"\d+", bios.get("version", ""))[:2]]
    major, minor = (nums + [0xFF, 0xFF])[:2] if nums else (0xFF, 0xFF)
    chars = sum(1 << bit for bit in (7, 11, 12, 15, 16))
    head = struct.pack(
        "<BBHBBHBBQBBBBBBH",
        0,
        0x1A,
        0,
        1,
        2,
        0,
        3,
        0xFF,
        chars,
        0x01,
        0x0C,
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


def render(persona: dict, args) -> str:
    hw = persona["hardware"]
    plain = args.plain
    mem_mib = args.memory_mib or int(hw.get("memory_gib", 8)) * 1024
    vcpus = int(hw.get("vcpus", 4))
    s, b, bb, cpu = hw["system"], hw["bios"], hw["baseboard"], hw.get("cpu", {})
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
    # --plain keeps the Neoverse N1 model: with QEMU's "max" CPU the firmware never hands over to the OS under TCG
    model = cpu.get("model", "neoverse-n1")
    # The arm64 UEFI firmware (ArmVirtQemu) has no AHCI driver: the disk is
    # virtio-blk, the arm64 virt board's own disk, with the persona's serial.
    disk_bus, disk_dev = "virtio", "vda"
    serial = "" if plain else f"\n      <serial>{x(hw['disk']['serial'][:20])}</serial>"
    sata = ""
    nic = ""
    if args.network != "none":
        filterref = f"\n      <filterref filter='{x(args.filterref)}'/>" if args.filterref else ""
        nic = f"""
    <interface type='network'>
      <mac address='{x(args.mac)}'/>
      <source network='{x(args.network)}'/>
      <model type='{"virtio" if plain else hw.get("nic_model", "e1000e")}'/>{filterref}
    </interface>"""
    console = (
        f"""
    <serial type='file'>
      <source path='{x(args.console)}'/>
      <target type='system-serial' port='0'>
        <model name='pl011'/>
      </target>
    </serial>"""
        if args.console
        else ""
    )
    qemu_args = ""
    if not plain:
        oem, table = OEM_IDS.get(b["vendor"], ("GBT", "GBTUACPI"))
        serial_seed = hashlib.sha256(s["uuid"].encode()).hexdigest().upper()
        extra = [
            "-machine",
            f"x-oem-id={qarg(oem.ljust(6))},x-oem-table-id={qarg(table.ljust(8))}",
            "-smbios",
            "type=4,sock_pfx=CPU,manufacturer="
            + qarg(cpu.get("manufacturer", "Ampere(R)"))
            + ",version="
            + qarg(cpu.get("version", "Ampere(R) Altra(R) Processor")),
            "-smbios",
            f"type=17,loc_pfx=DIMM,bank=BANK,manufacturer=Samsung,part=M393A1K43DB2-CWE,serial={serial_seed[:8]},asset=Not Specified,speed=3200",
        ]
        if type0:
            extra += ["-smbios", f"file={qarg(type0)}"]
        qemu_args = (
            "\n  <qemu:commandline>"
            + "".join(f"\n    <qemu:arg value='{x(a)}'/>" for a in extra)
            + "\n  </qemu:commandline>"
        )
    return f"""<domain type='qemu' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>
  <name>{x(args.name)}</name>{uuid}
  <description>Debian ARM sandbox guest, persona seed {persona["seed"]}{" (plain identity, anti-VM baseline)" if plain else ""}. Rendered by sandbox/linux-arm/render-arm-domain.py.</description>
  <memory unit='MiB'>{mem_mib}</memory>
  <currentMemory unit='MiB'>{mem_mib}</currentMemory>
  <vcpu placement='static'>{vcpus}</vcpu>{sysinfo}
  <os>
    <type arch='aarch64' machine='virt'>hvm</type>
    <loader readonly='yes' type='pflash' format='raw'>{FW_CODE}</loader>
    <nvram template='{FW_VARS}' templateFormat='raw' format='raw'>/var/lib/libvirt/qemu/nvram/{x(args.name)}_VARS.fd</nvram>
    <boot dev='hd'/>{smbios}
  </os>
  <features>
    <acpi/>
    <gic version='3'/>
  </features>
  <cpu mode='custom' match='exact' check='none'>
    <model fallback='forbid'>{model}</model>
    <topology sockets='1' dies='1' clusters='1' cores='{vcpus}' threads='1'/>
  </cpu>
  <clock offset='utc'/>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>destroy</on_reboot>
  <on_crash>destroy</on_crash>
  <devices>
    <emulator>{EMULATOR}</emulator>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' cache='unsafe'/>
      <source file='{x(args.disk)}'/>
      <target dev='{disk_dev}' bus='{disk_bus}'/>{serial}
    </disk>{sata}
    <controller type='usb' index='0' model='none'/>{nic}{console}
    <audio id='1' type='none'/>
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
    ap.add_argument("--memory-mib", type=int, default=0)
    ap.add_argument("--type0-file", default="")
    ap.add_argument("--plain", action="store_true")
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
