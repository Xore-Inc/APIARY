#!/usr/bin/env python3
"""golden-history.py: the install date and the USB history of a Windows sandbox image (#4182).

A golden image's OS install date is the day it was built and no USB storage was ever
attached, two things a sample can read in one registry query. patch-golden.sh calls this
to write a .reg that it merges into a copy of the image, offline:

  * HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion InstallDate and InstallTime moved
    back by the machine's age, so they agree with the weeks of event-log and prefetch history
    the build simulated;
  * one removable USB flash drive that was plugged in some weeks after the install, with the
    Enum\\USBSTOR and Enum\\USB keys and the first-install timestamps Windows keeps for it.

The vendor, serial and dates come from --seed, so a new golden version gets a new profile.
Nothing here is real data: the serial is random and the drive is a common retail model.

  golden-history.py --build-date <unix seconds> --seed <text> [--age-days N]
"""

import argparse
import hashlib
import random
import sys

NT = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
ENUM = r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Enum"
DISK_CLASS = "{4d36e967-e325-11ce-bfc1-08002be10318}"
EPOCH_DIFF = 11644473600  # seconds from 1601-01-01 to 1970-01-01

# (vendor, product, revision, USB vid, USB pid, friendly name)
DRIVES = [
    ("SanDisk", "Cruzer_Blade", "1.27", "0781", "5567", "SanDisk Cruzer Blade USB Device"),
    (
        "Kingston",
        "DataTraveler_3.0",
        "PMAP",
        "0951",
        "1666",
        "Kingston DataTraveler 3.0 USB Device",
    ),
    ("Verbatim", "STORE_N_GO", "1.00", "18A5", "0302", "Verbatim STORE N GO USB Device"),
    ("Generic", "Flash_Disk", "8.07", "058F", "6387", "Generic Flash Disk USB Device"),
]


def age_days(seed: str) -> int:
    """The machine's age when --age-days is not given: between five and fourteen weeks."""
    return 35 + int(hashlib.sha256(seed.encode()).hexdigest(), 16) % 64


def _hex(data: bytes) -> str:
    return ",".join(f"{b:02x}" for b in data)


def _multi_sz(*items: str) -> str:
    return "hex(7):" + _hex(("\0".join(items) + "\0\0").encode("utf-16-le"))


def _filetime(unix: int) -> str:
    return "hex(10):" + _hex(((unix + EPOCH_DIFF) * 10_000_000).to_bytes(8, "little"))


def _with_parents(lines: list[str]) -> list[str]:
    """Add an empty section for every missing parent below ENUM: the offline merge will not
    create a key whose parent is absent, and USBSTOR is missing on an image that never saw one."""
    out: list[str] = []
    seen: set[str] = set()
    for line in lines:
        if line.startswith("[") and line.endswith("]"):
            path = line[1:-1]
            if path.startswith(ENUM + "\\"):
                parts = path[len(ENUM) :].strip("\\").split("\\")
                for i in range(len(parts) - 1):
                    parent = ENUM + "\\" + "\\".join(parts[: i + 1])
                    if parent not in seen:
                        seen.add(parent)
                        out += [f"[{parent}]", ""]
            seen.add(path)
        out.append(line)
    return out


def render(build_date: int, seed: str, days: int | None = None) -> str:
    rng = random.Random(seed)
    age = days if days is not None else age_days(seed)
    install = build_date - age * 86400 - rng.randrange(0, 86400)
    vendor, product, rev, vid, pid, friendly = DRIVES[rng.randrange(len(DRIVES))]
    serial = "".join(rng.choice("0123456789ABCDEF") for _ in range(16))
    # plugged in between a fifth and four fifths of the way from the install to the build
    first = install + int((build_date - install) * rng.uniform(0.2, 0.8))
    usbstor = f"{ENUM}\\USBSTOR\\Disk&Ven_{vendor}&Prod_{product}&Rev_{rev}\\{serial}&0"
    usb = f"{ENUM}\\USB\\VID_{vid}&PID_{pid}\\{serial}"
    hwid = (
        f"USBSTOR\\Disk{vendor:_<8}{product:_<16}{rev:_<4}"[:60],
        f"USBSTOR\\Disk{vendor:_<8}{product:_<16}",
        f"USBSTOR\\{vendor}{product}"[:31],
        "USBSTOR\\GenDisk",
        "GenDisk",
    )
    compat = _multi_sz("USBSTOR\\Disk", "USBSTOR\\RAW", "GenDisk")
    usb_hwid = _multi_sz(f"USB\\VID_{vid}&PID_{pid}&REV_0100", f"USB\\VID_{vid}&PID_{pid}")
    lines = [
        "Windows Registry Editor Version 5.00",
        "",
        f"[{NT}]",
        f'"InstallDate"=dword:{install:08x}',
        f'"InstallTime"=hex(b):{_hex(((install + EPOCH_DIFF) * 10_000_000).to_bytes(8, "little"))}',
        "",
        f"[{usbstor}]",
        '"DeviceDesc"="@disk.inf,%disk_devdesc%;Disk drive"',
        '"Class"="DiskDrive"',
        f'"ClassGUID"="{DISK_CLASS}"',
        '"Service"="disk"',
        '"Mfg"="@disk.inf,%genmanufacturer%;(Standard disk drives)"',
        f'"FriendlyName"="{friendly}"',
        f'"HardwareID"={_multi_sz(*hwid)}',
        f'"CompatibleIDs"={compat}',
        "",
        f"[{usbstor}\\Properties\\{{83da6326-97a6-4088-9453-a1923f573b29}}\\0064]",
        f"@={_filetime(first)}",
        "",
        f"[{usbstor}\\Properties\\{{83da6326-97a6-4088-9453-a1923f573b29}}\\0066]",
        f"@={_filetime(first + 1)}",
        "",
        f"[{usb}]",
        '"DeviceDesc"="USB Mass Storage Device"',
        '"Class"="USB"',
        '"ClassGUID"="{36fc9e60-c465-11cf-8056-444553540000}"',
        '"Service"="USBSTOR"',
        '"Mfg"="@usb.inf,%generic.mfg%;(Generic USB Storage)"',
        f'"HardwareID"={usb_hwid}',
        "",
        f"[{usb}\\Properties\\{{83da6326-97a6-4088-9453-a1923f573b29}}\\0064]",
        f"@={_filetime(first)}",
        "",
    ]
    return "\r\n".join(_with_parents(lines))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--build-date", type=int, required=True, help="InstallDate now, unix seconds")
    ap.add_argument("--seed", required=True)
    ap.add_argument("--age-days", type=int)
    args = ap.parse_args(argv)
    sys.stdout.write(render(args.build_date, args.seed, args.age_days))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
