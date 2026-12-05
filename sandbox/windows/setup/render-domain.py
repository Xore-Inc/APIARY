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

--plain renders the same guest with QEMU's default identity (no SMBIOS, QEMU
disk/CD model strings, KVM signature and hypervisor bit visible): the "before"
side of the anti-VM comparison (docs/sandbox/windows/decoy-realism.md).

Firmware paths are EL's (edk2-ovmf); the golden was installed with the same
q35 + OVMF + TPM + SATA + e1000e hardware (win11-sandbox.pkr.hcl).
"""

import argparse
import json
import sys
from xml.sax.saxutils import escape as x

MAC = "00:1a:a0:3c:4d:5e"
TELEMETRY_SOCKET = "/var/lib/libvirt/qemu/apiary-telemetry-{name}.sock"
# The guest's RTC runs in the persona's own time zone (Windows reads the RTC as
# local time); host-local time would put the guest hours off.
IANA = {"Eastern Standard Time": "America/New_York", "Central Standard Time": "America/Chicago",
        "Mountain Standard Time": "America/Denver", "Pacific Standard Time": "America/Los_Angeles"}


def render(persona: dict, name: str, plain: bool, disk_path: str) -> str:
    hw = persona["hardware"]
    width, height = (int(v) for v in hw.get("screen", "1920x1080").split("x"))
    mem_mib = int(hw.get("memory_gib", 8)) * 1024
    vcpus = int(hw.get("vcpus", 4))
    s, b, bb = hw["system"], hw["bios"], hw["baseboard"]
    sysinfo = "" if plain else f"""
  <sysinfo type='smbios'>
    <bios>
      <entry name='vendor'>{x(b['vendor'])}</entry>
      <entry name='version'>{x(b['version'])}</entry>
      <entry name='date'>{x(b['date'])}</entry>
    </bios>
    <system>
      <entry name='manufacturer'>{x(s['manufacturer'])}</entry>
      <entry name='product'>{x(s['product'])}</entry>
      <entry name='version'>{x(s.get('version', 'Not Specified'))}</entry>
      <entry name='serial'>{x(s['serial'])}</entry>
      <entry name='uuid'>{x(s['uuid'])}</entry>
      <entry name='sku'>{x(s.get('sku', ''))}</entry>
      <entry name='family'>{x(s['family'])}</entry>
    </system>
    <baseBoard>
      <entry name='manufacturer'>{x(bb['manufacturer'])}</entry>
      <entry name='product'>{x(bb['product'])}</entry>
      <entry name='version'>{x(bb['version'])}</entry>
      <entry name='serial'>{x(bb['serial'])}</entry>
    </baseBoard>
    <chassis>
      <entry name='manufacturer'>{x(hw['chassis']['manufacturer'])}</entry>
      <entry name='serial'>{x(s['serial'])}</entry>
    </chassis>
  </sysinfo>"""
    uuid = f"\n  <uuid>{x(s['uuid'])}</uuid>"  # one domain identity; --plain swaps only what the guest reads as VM tells
    smbios = "" if plain else "\n    <smbios mode='sysinfo'/>"
    kvm = "" if plain else "\n    <kvm>\n      <hidden state='on'/>\n    </kvm>"
    cpu = ("<cpu mode='host-passthrough' check='none' migratable='off'/>" if plain else
           "<cpu mode='host-passthrough' check='none' migratable='off'>\n    <feature policy='disable' name='hypervisor'/>\n  </cpu>")
    serial = "" if plain else f"\n      <serial>{x(hw['disk']['serial'])}</serial>"
    qemu_args = "" if plain else f"""
  <qemu:commandline>
    <qemu:arg value='-global'/>
    <qemu:arg value='driver=ide-hd,property=model,value={x(hw['disk']['model'])}'/>
    <qemu:arg value='-global'/>
    <qemu:arg value='driver=ide-cd,property=model,value=HL-DT-ST DVD+-RW GU90N'/>
  </qemu:commandline>"""
    return f"""<domain type='kvm' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>
  <name>{x(name)}</name>{uuid}
  <description>Windows sandbox guest ({x(persona['os'])}), persona seed {persona['seed']}{' (plain identity, anti-VM baseline)' if plain else ''}. Rendered by sandbox/windows/setup/render-domain.py.</description>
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
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <target dev='sdb' bus='sata'/>
      <readonly/>
    </disk>
    <controller type='sata' index='0'/>
    <controller type='pci' index='0' model='pcie-root'/>
    <controller type='usb' index='0' model='qemu-xhci' ports='8'/>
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


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--persona", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--disk", default="")
    parser.add_argument("--plain", action="store_true")
    args = parser.parse_args(argv)
    with open(args.persona, encoding="utf-8") as handle:
        persona = json.load(handle)
    disk = args.disk or f"/var/dockge/sandbox/vms/{args.name}.qcow2"
    sys.stdout.write(render(persona, args.name, args.plain, disk))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
