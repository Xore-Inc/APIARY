"""#4182: the guests' hardware identity (renderers) and the new personas."""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SANDBOX = HERE.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


persona_mod = load("generate_persona", HERE / "generate_persona.py")
win = load("render_domain", SANDBOX / "windows" / "setup" / "render-domain.py")
lin = load("render_linux_domain", SANDBOX / "linux-desktop" / "render-linux-domain.py")
arm = load("render_arm_domain", SANDBOX / "linux-arm" / "render-arm-domain.py")


def gen(os_name, seed):
    out = Path(tempfile.mkdtemp())
    subprocess.run(
        [
            sys.executable,
            "-I",
            str(HERE / "generate_persona.py"),
            "--seed",
            str(seed),
            "--os",
            os_name,
            "--out",
            str(out / "p"),
        ],
        check=True,
        capture_output=True,
    )
    return out / "p"


class Type0(unittest.TestCase):
    def test_type0_has_no_vm_characteristic_and_parses(self):
        for module in (win, lin):
            blob = module.smbios_type0(
                {"vendor": "Dell Inc.", "version": "1.8.2", "date": "03/04/2024"}
            )
            self.assertEqual(blob[0], 0)
            self.assertEqual(blob[1], 0x1A)
            self.assertEqual(
                blob[0x13] & 0x10, 0, "extension byte 2 bit 4 (virtual machine) must be clear"
            )
            self.assertTrue(blob[0x13] & 0x08, "UEFI supported")
            self.assertEqual((blob[0x14], blob[0x15]), (1, 8))
            self.assertTrue(blob.endswith(b"03/04/2024\0\0"))
        blob = arm.smbios_type0({"vendor": "GIGABYTE", "version": "F31", "date": "01/02/2025"})
        self.assertEqual(blob[0x13] & 0x10, 0)


class Renderers(unittest.TestCase):
    def test_windows_domain_identity(self):
        p = json.loads((gen("win11", 4182) / "persona.json").read_text())
        xml = win.render(
            p, "win11-sandbox", False, "/x.qcow2", "/usr/local/share/apiary-sandbox/smbios/w.bin"
        )
        self.assertIn("x-oem-id=DELL  ,x-oem-table-id=CBX3    ", xml)
        self.assertIn("topology sockets='1'", xml)
        self.assertIn("type=17,loc_pfx=DIMM", xml)
        self.assertIn("file=/usr/local/share/apiary-sandbox/smbios/w.bin", xml)
        self.assertNotIn("<bios>", xml)
        self.assertNotIn("device='cdrom'", xml)
        # Intel root ports and an NEC xHCI instead of Red Hat's 1B36:000C/000D.
        self.assertEqual(xml.count("<model name='ioh3420'/>"), 3)
        self.assertIn("model='nec-xhci'", xml)
        self.assertNotIn("qemu-xhci", xml)
        plain = win.render(p, "win11-sandbox", True, "/x.qcow2")
        self.assertIn("device='cdrom'", plain)
        self.assertNotIn("x-oem-id", plain)

    def test_linux_desktop_has_four_cpus_and_ramfb_option(self):
        p = json.loads((gen("ubuntu", 4190) / "persona.json").read_text())
        args = lin.argparse.Namespace(
            plain=False,
            memory_mib=8192,
            network="none",
            mac="",
            filterref="",
            console="",
            vnc=False,
            tablet=False,
            clock_offset=0,
            name="t",
            disk="/d.qcow2",
            type0_file="/t0.bin",
            video="ramfb",
        )
        xml = lin.render(p, args)
        self.assertIn("cores='4'", xml)
        self.assertIn("type='ramfb'", xml)
        self.assertIn("x-oem-id=DELL", xml)

    def test_arm_domain(self):
        d = gen("debian-arm64", 4192)
        p = json.loads((d / "persona.json").read_text())
        args = arm.argparse.Namespace(
            plain=False,
            memory_mib=0,
            network="honeypot-sandbox",
            mac="00:1a:a0:01:02:03",
            filterref="honeypot-sandbox-strict",
            console="/c.log",
            name="t",
            disk="/d.qcow2",
            type0_file="/t0.bin",
        )
        xml = arm.render(p, args)
        self.assertIn("<domain type='qemu'", xml)
        self.assertIn("arch='aarch64' machine='virt'", xml)
        self.assertIn("<model fallback='forbid'>neoverse-n1</model>", xml)
        self.assertIn("bus='virtio'", xml)  # ArmVirtQemu has no AHCI driver
        self.assertIn("model type='e1000e'", xml)
        self.assertIn("honeypot-sandbox-strict", xml)


class Personas(unittest.TestCase):
    def test_new_personas_are_reproducible_and_clean(self):
        for os_name, seed, extra in (
            ("debian-arm64", 4192, "rootfs.tar"),
            ("android14", 4194, "media"),
        ):
            a, b = gen(os_name, seed), gen(os_name, seed)
            self.assertEqual(
                (a / "persona.json").read_bytes(), (b / "persona.json").read_bytes(), os_name
            )
            self.assertTrue((a / extra).exists(), os_name)
            blob = (a / "persona.json").read_text().lower()
            for word in persona_mod.FORBIDDEN:
                self.assertNotIn(word, blob, f"{os_name}: {word}")
        p = json.loads((gen("android14", 4194) / "persona.json").read_text())
        self.assertGreaterEqual(len(p["contacts"]), 30)
        self.assertTrue(all(c["phone"].startswith("+1") for c in p["contacts"]))


if __name__ == "__main__":
    unittest.main()
